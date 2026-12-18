use super::{
    Action, ConnectedTcp, Route, RuntimePlan, TCP_RESERVE_ATTEMPT, TcpDial, dial_method,
    on_tcp_route, probe, retryable_transport_error, route_after, socks,
};
use std::collections::HashSet;
use std::io;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio::time;

const MAX_RESERVES: usize = 8;
const HELLO_LIMIT: usize = 16 << 10;
const HELLO_ASSEMBLY_WAIT: Duration = Duration::from_millis(250);
const HANDSHAKE_RECORD: u8 = 22;
const CLIENT_HELLO: u8 = 1;
const EARLY_DATA: u16 = 42;

#[derive(Clone, Copy)]
enum Retry {
    Unsent,
    ClientHello { can_still_reply: bool },
}

pub(super) async fn prepare<'a>(
    inbound: &mut (impl AsyncRead + Unpin),
    primary: &mut ConnectedTcp<'a>,
    state: &'a RuntimePlan,
    changes: &watch::Receiver<()>,
    request: &TcpDial,
) -> io::Result<()> {
    if retry_route(state, request, &primary.3.method, &HashSet::new()).is_none() {
        return Ok(());
    }

    let mut hello = Vec::new();
    let mut primary_changes = changes.clone();
    let retry = on_tcp_route(
        state,
        &mut primary_changes,
        &request.flow,
        &primary.3,
        async {
            let replayable = read_hello(inbound, &primary.0, &mut hello).await?;
            let mut unsent = hello.as_slice();
            let sent = send_prefix(&primary.0, primary.1.as_ref(), primary.2.as_ref(), &mut unsent).await;
            if !replayable {
                // A failed first write with zero accepted bytes can still move to a
                // new socket. Even one accepted application byte forbids replay.
                if let Err(error) = sent {
                    if let Some(observer) = &primary.1 {
                        observer.dial_failed(&error);
                    }
                    if unsent.len() == hello.len() && !hello.is_empty() {
                        return Ok(Some((error, Retry::Unsent)));
                    }
                    return Err(error);
                }
                return Ok(None);
            }
            let hello_sent = sent.is_ok();
            let mut client_byte = [0];
            let reply = match sent {
                Ok(()) => tokio::select! {
                    biased;
                    reply = wait_for_byte(&primary.0) => reply,
                    read = inbound.read(&mut client_byte) => {
                        let read = read?;
                        send_prefix(&primary.0, primary.1.as_ref(), primary.2.as_ref(), &mut &client_byte[..read]).await?;
                        return Ok(None);
                    }
                },
                Err(error) => Err(error),
            };
            Ok(reply.err().map(|error| {
                let can_still_reply = hello_sent && error.kind() == io::ErrorKind::TimedOut;
                (error, Retry::ClientHello { can_still_reply })
            }))
        },
    )
    .await?;
    let Some((error, retry)) = retry else {
        return Ok(());
    };
    if !retryable_transport_error(&error) {
        return Err(error);
    }
    let can_still_reply = match retry {
        Retry::Unsent => false,
        Retry::ClientHello { can_still_reply } => {
            if let Some(observer) = &primary.1 {
                observer.tls_attempt_failed(&error);
            }
            can_still_reply
        }
    };
    let mut closed = (!can_still_reply).then_some(error);
    let Some(route) = retry_route(state, request, &primary.3.method, &HashSet::new()) else {
        return closed.map_or(Ok(()), Err);
    };
    let replay = matches!(retry, Retry::ClientHello { .. }).then(|| std::mem::take(&mut hello));
    let primary_method = primary.3.method.clone();
    let reserve = async {
        let mut attempted = HashSet::new();
        let mut next = route;
        loop {
            attempted.insert(next.method.clone());
            let result =
                try_reserve(state, request, changes.clone(), next, replay.as_deref()).await;
            if !result.as_ref().is_err_and(retryable_transport_error)
                || attempted.len() >= MAX_RESERVES
            {
                return result;
            }
            let Some(route) = retry_route(state, request, &primary_method, &attempted) else {
                return result;
            };
            next = route;
        }
    };
    let reserve = async { time::timeout(super::HANDSHAKE, reserve).await? };
    tokio::pin!(reserve);
    let mut client_byte = [0];
    let mut buffered = false;
    let winner = loop {
        let late_reply = on_tcp_route(
            state,
            &mut primary_changes,
            &request.flow,
            &primary.3,
            first_byte(&primary.0),
        );
        tokio::select! {
            biased;
            reply = late_reply, if closed.is_none() => match reply {
                Ok(()) => return Ok(()),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => return Err(error),
                Err(error) => closed = Some(error),
            },
            read = inbound.read(&mut client_byte), if !buffered => {
                let read = read?;
                // While no bytes have been sent, queued payload belongs to the
                // same request. Leave the rest in the client socket for relay.
                if matches!(retry, Retry::Unsent) && read != 0 {
                    hello.push(client_byte[0]);
                    buffered = true;
                    continue;
                }
                if let Some(error) = closed {
                    return Err(error);
                }
                return send_prefix(&primary.0, primary.1.as_ref(), primary.2.as_ref(), &mut &client_byte[..read]).await;
            }
            result = &mut reserve => break result,
        }
    };
    if let Ok(winner) = winner {
        if let Some(recorded) = &primary.2 {
            recorded.failed(&closed.unwrap_or_else(|| io::ErrorKind::TimedOut.into()));
        }
        *primary = winner;
        if matches!(retry, Retry::Unsent) {
            // Send application bytes only after choosing the winning connection.
            let mut unsent = hello.as_slice();
            let send = send_prefix(
                &primary.0,
                primary.1.as_ref(),
                primary.2.as_ref(),
                &mut unsent,
            );
            if let Err(error) =
                on_tcp_route(state, &mut primary_changes, &request.flow, &primary.3, send).await
            {
                if let Some(observer) = &primary.1 {
                    observer.dial_failed(&error);
                }
                return Err(error);
            }
        }
        Ok(())
    } else {
        closed.map_or(Ok(()), Err)
    }
}

fn retry_route(
    state: &RuntimePlan,
    request: &TcpDial,
    primary: &str,
    attempted: &HashSet<String>,
) -> Option<Route> {
    let snapshot = state.committed();
    let decision = snapshot.plan.decide(&request.flow);
    let Action::Chain { candidates, .. } = decision.action else {
        return None;
    };
    let eligible = |id: &str| id != primary && id != "direct" && !attempted.contains(id);
    let group = decision.probe_group.and_then(|id| snapshot.probes.get(id));
    if !attempted.is_empty() && !group.is_some_and(|group| group.auto_balance()) {
        return None;
    }
    let method = group
        .and_then(|group| group.preferred(&state.stability, &request.target, eligible))
        .or_else(|| {
            group?
                .confirmed_tcp_reserve(primary, eligible)
                .map(|(method, _)| method)
        })
        .or_else(|| {
            candidates
                .iter()
                .enumerate()
                .find(|(i, id)| eligible(id) && group.is_none_or(|g| g.tcp_reserve_available(*i)))
                .map(|(_, id)| id.as_str())
        })?;
    Some(Route {
        method: method.to_owned(),
        resolver: decision.resolver.cloned(),
        zapret_mark: decision.zapret_mark(method),
    })
}

async fn try_reserve<'a>(
    state: &'a RuntimePlan,
    request: &TcpDial,
    mut changes: watch::Receiver<()>,
    route: Route,
    hello: Option<&[u8]>,
) -> io::Result<ConnectedTcp<'a>> {
    let snapshot = state.committed();
    let decision = snapshot.plan.decide(&request.flow);
    if route_after(state, &request.flow, Some(&route.method)).as_ref() != Some(&route) {
        return Err(io::ErrorKind::Interrupted.into());
    }
    let group = decision.probe_group.and_then(|id| snapshot.probes.get(id));
    let observer = probe::Client::observe(
        state,
        group,
        &route.method,
        &request.target,
        &request.flow.domain,
        Instant::now(),
    );
    let recorded = request.record(state, &decision, &route.method);
    let attempt = async {
        let (outbound, _descriptors, _slot) = match time::timeout(TCP_RESERVE_ATTEMPT, async {
            let slot = state
                .tcp_reserve_slots
                .acquire()
                .await
                .map_err(|_| io::ErrorKind::Interrupted)?;
            let descriptors = state.udp_limits.reserve_descriptors(1).await;
            let stream = dial_method(
                state,
                &route.method,
                route.resolver.as_ref(),
                &request.target,
                route.zapret_mark,
                socks::FAILOVER_CONNECT_WAIT,
            )
            .await?;
            Ok::<_, io::Error>((stream, descriptors, slot))
        })
        .await
        .map_err(io::Error::from)
        .and_then(|result| result)
        {
            Ok(pair) => pair,
            Err(error) => {
                if let Some(observer) = &observer {
                    observer.dial_failed(&error);
                }
                return Err(error);
            }
        };
        if let Some(recorded) = &recorded {
            recorded.connected();
        }
        outbound.set_nodelay(true)?;
        let Some(mut hello) = hello else {
            return Ok(outbound);
        };
        let reply = async {
            send_prefix(&outbound, observer.as_ref(), recorded.as_ref(), &mut hello).await?;
            wait_for_byte(&outbound).await
        }
        .await;
        if let Err(error) = &reply
            && let Some(observer) = &observer
        {
            observer.tls_attempt_failed(error);
        }
        reply?;
        Ok(outbound)
    };
    let result = on_tcp_route(state, &mut changes, &request.flow, &route, attempt).await;
    match result {
        Ok(outbound) => Ok((outbound, observer, recorded, route)),
        Err(error) => {
            if let Some(recorded) = &recorded {
                recorded.failed(&error);
            }
            Err(error)
        }
    }
}

async fn read_hello(
    inbound: &mut (impl AsyncRead + Unpin),
    outbound: &TcpStream,
    wire: &mut Vec<u8>,
) -> io::Result<bool> {
    let mut parser = ClientHello::default();
    let mut deadline = None;
    let mut server_closed = false;
    let mut input = [0; 2048];
    let mut server_byte = [0];
    loop {
        let limit = input.len().min(HELLO_LIMIT - wire.len());
        let expiry = async {
            if let Some(deadline) = deadline {
                time::sleep_until(deadline).await;
            } else {
                std::future::pending::<()>().await;
            }
        };
        let read = tokio::select! {
            biased;
            reply = outbound.peek(&mut server_byte), if !server_closed => {
                if matches!(reply, Ok(1)) {
                    return Ok(false);
                }
                server_closed = true;
                deadline.get_or_insert_with(|| time::Instant::now() + HELLO_ASSEMBLY_WAIT);
                continue;
            }
            _ = expiry => return Ok(false),
            read = inbound.read(&mut input[..limit]) => read?,
        };
        if read == 0 {
            return Ok(false);
        }
        wire.extend_from_slice(&input[..read]);
        if let Some(replayable) = parser.inspect(wire) {
            return Ok(replayable);
        }
        if wire.len() == HELLO_LIMIT {
            return Ok(false);
        }
        deadline.get_or_insert_with(|| time::Instant::now() + HELLO_ASSEMBLY_WAIT);
    }
}

async fn send_prefix(
    outbound: &TcpStream,
    observer: Option<&probe::Client<'_>>,
    recorded: Option<&super::Recorded>,
    bytes: &mut &[u8],
) -> io::Result<()> {
    while !bytes.is_empty() {
        outbound.writable().await?;
        match outbound.try_write(bytes) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(sent) => {
                if let Some(recorded) = recorded {
                    recorded.upload(sent);
                }
                if let Some(observer) = observer {
                    observer.sent(&bytes[..sent]);
                }
                *bytes = &bytes[sent..];
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

async fn first_byte(stream: &TcpStream) -> io::Result<()> {
    match stream.peek(&mut [0]).await? {
        0 => Err(io::ErrorKind::UnexpectedEof.into()),
        _ => Ok(()),
    }
}

async fn wait_for_byte(stream: &TcpStream) -> io::Result<()> {
    time::timeout(probe::TLS_RESPONSE_WAIT, first_byte(stream)).await?
}

#[derive(Default)]
struct ClientHello {
    consumed: usize,
    handshake: Vec<u8>,
}

impl ClientHello {
    // Reassemble only handshake records. Any coalesced bytes outside the first
    // complete ClientHello make this stream ineligible for replay.
    fn inspect(&mut self, wire: &[u8]) -> Option<bool> {
        loop {
            let remaining = &wire[self.consumed..];
            if remaining
                .first()
                .is_some_and(|kind| *kind != HANDSHAKE_RECORD)
            {
                return Some(false);
            }
            let header = remaining.get(..5)?;
            let len = usize::from(u16::from_be_bytes([header[3], header[4]]));
            if header[1] != 3
                || !(1..=3).contains(&header[2])
                || len == 0
                || len + self.consumed + 5 > HELLO_LIMIT
            {
                return Some(false);
            }
            self.handshake.extend_from_slice(remaining.get(5..5 + len)?);
            self.consumed += 5 + len;
            if self.handshake[0] != CLIENT_HELLO {
                return Some(false);
            }
            if let Some(header) = self.handshake.get(..4) {
                let expected =
                    u32::from_be_bytes([0, header[1], header[2], header[3]]) as usize + 4;
                if self.handshake.len() >= expected {
                    return Some(
                        self.handshake.len() == expected
                            && self.consumed == wire.len()
                            && without_early_data(&self.handshake[4..]) == Some(true),
                    );
                }
            }
        }
    }
}

fn without_early_data(mut hello: &[u8]) -> Option<bool> {
    let version = take(&mut hello, 2)?;
    if version[0] != 3 || !(1..=3).contains(&version[1]) {
        return None;
    }
    take(&mut hello, 32)?;
    let session_len = usize::from(take(&mut hello, 1)?[0]);
    take(&mut hello, session_len)?;
    let cipher_len = take_u16(&mut hello)?;
    if session_len > 32 || cipher_len == 0 || cipher_len % 2 != 0 {
        return None;
    }
    take(&mut hello, usize::from(cipher_len))?;
    let compression_len = usize::from(take(&mut hello, 1)?[0]);
    if compression_len == 0 {
        return None;
    }
    take(&mut hello, compression_len)?;
    if hello.is_empty() {
        return Some(true);
    }
    let extension_len = take_u16(&mut hello)?;
    if usize::from(extension_len) != hello.len() {
        return None;
    }
    while !hello.is_empty() {
        let kind = take_u16(&mut hello)?;
        let len = take_u16(&mut hello)?;
        take(&mut hello, usize::from(len))?;
        if kind == EARLY_DATA {
            return Some(false);
        }
    }
    Some(true)
}

fn take<'a>(input: &mut &'a [u8], size: usize) -> Option<&'a [u8]> {
    let (value, rest) = input.split_at_checked(size)?;
    *input = rest;
    Some(value)
}

fn take_u16(input: &mut &[u8]) -> Option<u16> {
    Some(u16::from_be_bytes(take(input, 2)?.try_into().ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(extensions: &[u8]) -> Vec<u8> {
        let mut hello = vec![1, 0, 0, 0, 3, 3];
        hello.extend([0; 32]);
        hello.extend([0, 0, 2, 0x13, 1, 1, 0]);
        hello.extend((extensions.len() as u16).to_be_bytes());
        hello.extend(extensions);
        hello[3] = (hello.len() - 4) as u8;
        hello
    }

    fn record(message: &[u8]) -> Vec<u8> {
        let mut record = vec![22, 3, 1];
        record.extend((message.len() as u16).to_be_bytes());
        record.extend(message);
        record
    }

    #[test]
    fn accepts_only_the_complete_initial_hello_across_tls_and_tcp_fragments() {
        let message = message(&[]);
        let mut wire = record(&message[..3]);
        wire.extend(record(&message[3..]));
        let mut reader = ClientHello::default();
        for size in 0..wire.len() {
            assert_eq!(reader.inspect(&wire[..size]), None);
        }
        assert_eq!(reader.inspect(&wire), Some(true));

        wire.extend([23, 3, 3, 0, 1, 42]);
        assert_eq!(ClientHello::default().inspect(&wire), Some(false));
    }

    #[test]
    fn passes_early_data_and_invalid_hello_through_without_replay() {
        for extensions in [[0, 42, 0, 0], [0, 1, 0, 8]] {
            assert_eq!(
                ClientHello::default().inspect(&record(&message(&extensions))),
                Some(false)
            );
        }
        assert_eq!(ClientHello::default().inspect(b"GET /"), Some(false));
    }
}
