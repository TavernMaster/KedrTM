use super::{
    Action, FAILOVER_ATTEMPT, Flow, Instant, Key, Packet, REPLY_CHECK_WAIT, Route, RuntimePlan,
    Target, UdpMatchCursor, Upstream, fallback_allowed, io, open_session, time,
};

const DISCOVERY_SIZE: usize = 74;
type DiscoveryReply = [u8; DISCOVERY_SIZE];

pub(super) fn is_discovery(data: &[u8]) -> bool {
    // Discord IP Discovery carries a four-byte SSRC and a zeroed address and port in requests.
    data.len() == DISCOVERY_SIZE
        && data.starts_with(&[0, 1, 0, 70])
        && data[8..].iter().all(|&byte| byte == 0)
}

pub(super) struct Discovery<'a> {
    state: &'a RuntimePlan,
    key: &'a Key,
    target: &'a Target,
    flow: &'a Flow,
    matching: Option<UdpMatchCursor>,
    primary: &'a Route,
    reserves: Vec<Route>,
    packet: &'a Packet,
}

impl<'a> Discovery<'a> {
    pub fn new(
        state: &'a RuntimePlan,
        key: &'a Key,
        target: &'a Target,
        flow: &'a Flow,
        primary: &'a Route,
        mut matching: Option<UdpMatchCursor>,
        packet: &'a Packet,
    ) -> Option<Self> {
        let published = state.published_routes();
        let decision = published.udp_decision(flow, &mut matching);
        let Action::Chain { candidates, .. } = decision.action else {
            return None;
        };
        if !super::fallback_permitted(&decision, primary) {
            return None;
        }
        let group = decision
            .probe_group
            .and_then(|id| published.snapshot.probes.get(id));
        let reserves: Vec<_> = candidates
            .iter()
            .filter(|&method| {
                method != &primary.method
                    && group.is_none_or(|group| group.udp_reserve_available(method))
            })
            .map(|method| Route {
                method: method.clone(),
                resolver: decision.resolver.cloned(),
                zapret_mark: decision.zapret_mark(method),
            })
            .collect();
        (!reserves.is_empty()).then_some(Self {
            state,
            key,
            target,
            flow,
            matching,
            primary,
            reserves,
            packet,
        })
    }

    pub async fn run(self, deadline: Instant) -> io::Result<(Upstream, DiscoveryReply)> {
        // Keep listening on the original association while testing the reserves.
        let started = std::time::Instant::now();
        let primary = self.exchange(self.primary, deadline);
        tokio::pin!(primary);
        let early = tokio::select! {
            biased;
            result = &mut primary => match result {
                Ok(result) => return Ok(result),
                Err(error) => Some(error),
            },
            _ = time::sleep(REPLY_CHECK_WAIT) => None,
        };
        let Ok(_descriptors) = self.state.udp_limits.traffic_fds.try_acquire_many(2) else {
            return match early {
                Some(error) => Err(error),
                None => primary.await,
            };
        };
        let reserve = async {
            for route in &self.reserves {
                if Instant::now() >= deadline {
                    break;
                }
                let until = deadline.min(Instant::now() + FAILOVER_ATTEMPT);
                if let Ok(result) = self.exchange(route, until).await {
                    // A valid discovery reply confirms that the unanswered primary lost.
                    let published = self.state.published_routes();
                    let mut matching = self.matching;
                    let decision = published.udp_decision(self.flow, &mut matching);
                    if let Some(group) = decision
                        .probe_group
                        .and_then(|id| published.snapshot.probes.get(id))
                    {
                        group.record_path(
                            &self.state.stability,
                            self.target,
                            &self.primary.method,
                            true,
                            started,
                        );
                        group.record_path(
                            &self.state.stability,
                            self.target,
                            &route.method,
                            false,
                            std::time::Instant::now(),
                        );
                    }
                    return Some(result);
                }
            }
            None
        };
        tokio::pin!(reserve);
        if let Some(error) = early {
            return reserve.await.ok_or(error);
        }
        tokio::select! {
            biased;
            result = &mut primary => match result {
                Ok(result) => Ok(result),
                Err(error) => reserve.await.ok_or(error),
            },
            result = &mut reserve => match result {
                Some(result) => Ok(result),
                None => primary.await,
            }
        }
    }

    async fn exchange(
        &self,
        route: &Route,
        deadline: Instant,
    ) -> io::Result<(Upstream, DiscoveryReply)> {
        let mut matching = self.matching;
        let (remote, recorded) = open_session(
            self.state,
            self.key,
            self.target,
            self.flow,
            route,
            &mut matching,
            deadline,
        )
        .await?;
        if !fallback_allowed(self.state, self.flow, route, matching) {
            return Err(super::rejected());
        }
        let mut session = Upstream {
            route: route.clone(),
            preferred: route.clone(),
            remote,
            recorded: recorded.map(std::sync::Arc::new),
            traffic: None,
            reply_watch: Default::default(),
            dns_check: None,
            last_send: None,
            voice_discovered: true,
        };
        session.refresh_probe(self.state, self.flow, &mut matching);
        let result = time::timeout_at(deadline, async {
            let mut unsent = std::slice::from_ref(self.packet);
            loop {
                let socket = session.remote.sender().0;
                socket.writable().await?;
                match session
                    .remote
                    .try_send(&mut unsent, session.recorded.as_deref())
                {
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                    result => break result?,
                }
            }
            session.sent(Instant::now());
            // A SOCKS UDP header and a Discord discovery reply fit in this buffer.
            let mut buffer = [0; 512];
            loop {
                let payload = session
                    .remote
                    .receive(&mut buffer, &self.state.udp_limits)
                    .await?;
                let data = &buffer[payload];
                if let Ok(response) = <&DiscoveryReply>::try_from(data)
                    && response.starts_with(&[0, 2, 0, 70])
                    && response[4..8] == self.packet.data[4..8]
                    && valid_endpoint(response)
                {
                    return Ok::<_, io::Error>(*response);
                }
            }
        })
        .await
        .map_err(io::Error::from)
        .and_then(|result| result);
        match result {
            Ok(response) => {
                session.received_reply(self.state, self.target);
                Ok((session, response))
            }
            Err(error) => {
                session.report_first_outcome(self.state, self.target, true);
                if let Some(recorded) = &session.recorded {
                    recorded.failed(&error);
                }
                Err(error)
            }
        }
    }
}

fn valid_endpoint(response: &DiscoveryReply) -> bool {
    let address = &response[8..72];
    address
        .iter()
        .position(|&byte| byte == 0)
        .is_some_and(|end| {
            std::str::from_utf8(&address[..end])
                .is_ok_and(|value| value.parse::<std::net::IpAddr>().is_ok())
        })
        && response[72..] != [0, 0]
}
