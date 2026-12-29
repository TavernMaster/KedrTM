use super::{Flow, Packet, RuntimePlan, Target, UdpMatchCursor, time};
use crate::routing::ProbeTarget;
use crate::runtime::{dial_method, flow, selected_route, socks, stability::Key};
use rustls::pki_types::ServerName;
use std::net::SocketAddr;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite};

const UNANSWERED: Duration = Duration::from_secs(2);
const VERIFY_WAIT: Duration = Duration::from_secs(4);

// Only an Initial can start a new QUIC connection. Validate the public part of
// the long header, including the two variable-length fields before the payload.
fn initial(packet: &[u8]) -> bool {
    if packet.len() < 1200 {
        return false;
    }
    let version = u32::from_be_bytes(packet[1..5].try_into().unwrap());
    if !matches!((version, packet[0] & 0xf0), (1, 0xc0) | (0x6b33_43cf, 0xd0)) {
        return false;
    }
    let dcid = usize::from(packet[5]);
    if !(8..=20).contains(&dcid) {
        return false;
    }
    let scid = usize::from(packet[6 + dcid]);
    if scid > 20 {
        return false;
    }
    let mut body = &packet[7 + dcid + scid..];
    let Some(token) = varint(&mut body) else {
        return false;
    };
    let Some(mut body) = body.get(token..) else {
        return false;
    };
    varint(&mut body).is_some_and(|len| (20..=body.len()).contains(&len))
}

fn varint(bytes: &mut &[u8]) -> Option<usize> {
    let (&first, _) = bytes.split_first()?;
    let (value, rest) = bytes.split_at_checked(1 << (first >> 6))?;
    *bytes = rest;
    let number = value[1..]
        .iter()
        .fold(u64::from(first & 63), |n, b| n << 8 | u64::from(*b));
    number.try_into().ok()
}

// Filter the initial batch before opening a relay, then check again on upload
// for policies learned while this association was already open.
pub(super) fn filter(
    state: &RuntimePlan,
    target: &Target,
    flow: &Flow,
    matching: &mut Option<UdpMatchCursor>,
    packets: &mut Vec<Packet>,
) -> Option<(usize, Key)> {
    if target.port() != 443 {
        return None;
    }
    let index = packets.iter().position(|p| initial(&p.data))?;
    let key = address(state, target, flow, matching)?;
    if state.stability.blocked(&key) {
        packets.retain(|p| !initial(&p.data));
        None
    } else {
        Some((index, key))
    }
}

fn address(
    state: &RuntimePlan,
    target: &Target,
    flow: &Flow,
    matching: &mut Option<UdpMatchCursor>,
) -> Option<Key> {
    let published = state.published_routes();
    let decision = published.udp_decision(flow, matching);
    let group = published.snapshot.probes.get(decision.probe_group?)?;
    decision.auto_quic.then(|| group.scope.key(target))
}

// This future lives in the UDP relay. A reply, closed session or route change
// cancels it, including any outstanding TLS or HTTP/2 exchange.
pub(super) async fn check(
    state: &RuntimePlan,
    peer: SocketAddr,
    target: &Target,
    udp: &Flow,
    key: Key,
    sent: Instant,
) {
    time::sleep_until((sent + UNANSWERED).into()).await;
    let Ok(_slot) = state.stability.checks.try_acquire() else {
        return;
    };
    let Some(ticket) = state.stability.begin_check(&key, sent) else {
        return;
    };
    let mut changes = state.policy_changes();
    let mut udp_changes = state.udp_changes();
    let verify = verify(state, peer, target, udp, &key);
    tokio::select! {
        biased;
        _ = changes.changed() => (),
        _ = udp_changes.changed() => (),
        result = time::timeout(VERIFY_WAIT, verify) => {
            if matches!(result, Ok(Some(())))
                && !changes.has_changed().unwrap_or(true)
                && !udp_changes.has_changed().unwrap_or(true)
            {
                state.stability.h2_confirmed(&key, ticket);
            }
        }
    }
}

async fn verify(
    state: &RuntimePlan,
    peer: SocketAddr,
    target: &Target,
    udp: &Flow,
    key: &Key,
) -> Option<()> {
    ProbeTarget::new(target.domain(), target.ip(), target.port())?;
    if address(state, target, udp, &mut None).as_ref() != Some(key) {
        return None;
    }
    let mut tcp = flow(state, peer, target, "tcp");
    tcp.vpn_proxy = udp.vpn_proxy.clone();
    let snapshot = state.committed();
    let decision = snapshot.plan.decide(&tcp);
    if decision.catalog != snapshot.plan.decide(udp).catalog {
        return None;
    }
    let group = snapshot.probes.get(decision.probe_group?)?;
    let preferred = group.preferred(&state.stability, target, |_| true);
    let route = selected_route(&decision, Some(group), true, None, preferred)?;
    if route.method == "direct" {
        return None;
    }
    let host = if tcp.domain.is_empty() {
        tcp.destination?.to_string()
    } else {
        tcp.domain
    };
    let name = ServerName::try_from(host.clone()).ok()?;
    let authority = if host.contains(':') {
        format!("[{host}]")
    } else {
        host
    };
    let _descriptors = state.udp_limits.reserve_descriptors(1).await;
    let stream = dial_method(
        state,
        &route.method,
        route.resolver.as_ref(),
        target,
        route.zapret_mark,
        socks::FAILOVER_CONNECT_WAIT,
    )
    .await
    .ok()?;
    let stream = state.dns().https().connect(name, stream).await.ok()?;
    if stream.get_ref().1.alpn_protocol() != Some(b"h2") {
        return None;
    }
    head(stream, &authority).await
}

async fn head(stream: impl AsyncRead + AsyncWrite + Unpin, authority: &str) -> Option<()> {
    let request = http::Request::head(format!("https://{authority}/"))
        .body(())
        .ok()?;
    let (mut client, connection) = h2::client::Builder::new()
        .max_header_list_size(16 << 10)
        .handshake::<_, bytes::Bytes>(stream)
        .await
        .ok()?;
    let (reply, _) = client.send_request(request, true).ok()?;
    tokio::pin!(reply);
    let response = tokio::select! {
        biased;
        response = &mut reply => response,
        _ = connection => reply.await,
    }
    .ok()?;
    let status = response.status();
    (status.is_success() || status.is_redirection()).then_some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_long_initials_with_valid_lengths_can_start_learning() {
        let mut wire = [0; 1200];
        wire[0] = 0xc3;
        wire[4] = 1;
        wire[5] = 8;
        wire[16..18].copy_from_slice(&0x449eu16.to_be_bytes());
        assert!(initial(&wire));
        assert!(!initial(&wire[..1199]));
        wire[0] = 0xd3;
        assert!(!initial(&wire));
        wire[1..5].copy_from_slice(&0x6b3343cfu32.to_be_bytes());
        assert!(initial(&wire));
        wire[15] = 0xff;
        assert!(!initial(&wire));
        wire[15] = 0;
        wire[16] = 0xff;
        assert!(!initial(&wire));
        assert!(!initial(&[0; 1200]));
    }

    #[tokio::test]
    async fn requires_a_successful_http2_response() {
        for status in [200, 302, 503] {
            let (client, server) = tokio::io::duplex(8192);
            let serve = async {
                let mut connection = h2::server::handshake(server).await.unwrap();
                let (request, mut respond) = connection.accept().await.unwrap().unwrap();
                assert_eq!(request.method(), http::Method::HEAD);
                assert_eq!(request.uri(), "https://one.example/");
                respond
                    .send_response(
                        http::Response::builder().status(status).body(()).unwrap(),
                        true,
                    )
                    .unwrap();
                let _ = connection.accept().await;
            };
            let (result, _) = time::timeout(Duration::from_secs(2), async {
                tokio::join!(head(client, "one.example"), serve)
            })
            .await
            .unwrap();
            assert_eq!(result.is_some(), status < 400);
        }
    }
}
