use super::*;
use crate::runtime::{RuntimePlan, dial, socks, transfer_tcp};
use serde_json::json;
use std::io;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[test]
fn scoped_quic_evidence_expires_and_late_replies_cancel_probes() {
    let table = Table::new();
    let scope = Scope::new();
    let destination = Target::Domain("One.example.".into(), 443);
    let key = scope.key(&destination);
    let ticket = table.begin_check(&key, Instant::now()).unwrap();
    assert!(!table.blocked(&key));
    assert!(table.begin_check(&key, Instant::now()).is_none());
    table.h2_confirmed(&key, ticket);
    assert!(table.blocked(&scope.key(&Target::Domain("one.example".into(), 443))));
    assert!(!table.blocked(&scope.key(&Target::Domain("two.example".into(), 443))));
    assert!(!table.blocked(&scope.key(&Target::Domain("one.example".into(), 8443))));
    assert!(!table.blocked(&Scope::new().key(&destination)));
    table.quic_reply(&key);
    table.h2_confirmed(&key, ticket);
    assert!(!table.blocked(&key));
    let mut entries = table.entries.lock().unwrap();
    let entry = entries.get_mut(&key).unwrap();
    entry.checked = Some(Instant::now() - LIFETIME);
    entry.quic_disabled_until = Some(Instant::now());
    drop(entries);
    assert!(!table.blocked(&key));
    assert!(table.begin_check(&key, Instant::now()).is_some());
}

#[test]
fn prefers_confirmed_proxy_and_rotates_after_an_ambiguous_failure() {
    let table = Table::new();
    let scope = Scope::new();
    let key = scope.key(&Target::Address("192.0.2.1:443".parse().unwrap()));
    let old = Instant::now();
    table.outcome(&key, 0, false, old);
    assert!(table.priorities(&key).is_none());
    table.outcome(&key, 0, true, Instant::now());
    let best = || {
        let order = table.priorities(&key).unwrap();
        (0..3).min_by_key(|&i| order.rank(i)).unwrap()
    };
    assert_eq!(best(), 1);
    table.outcome(&key, 2, false, Instant::now());
    assert_eq!(best(), 2);
    table.outcome(&key, 0, false, old);
    assert_eq!(best(), 2);
    table.outcome(&key, 2, true, Instant::now());
    assert_eq!(best(), 1);
    table.outcome(&key, 1, true, Instant::now());
    assert_eq!(best(), 0);
    assert!(
        table
            .priorities(&scope.key(&Target::Address("192.0.2.2:443".parse().unwrap())))
            .is_none()
    );
    table
        .entries
        .lock()
        .unwrap()
        .get_mut(&key)
        .unwrap()
        .priorities
        .changed = Some(Instant::now() - LIFETIME);
    assert!(table.priorities(&key).is_none());
}

#[test]
fn a_late_reply_can_only_retract_its_own_timeout() {
    let table = Table::new();
    let key = Scope::new().key(&Target::Domain("slow.example".into(), 443));
    let attempt = Instant::now();
    table.outcome(&key, 0, true, attempt);
    table.outcome(&key, 0, false, attempt);
    assert_eq!(table.priorities(&key).unwrap().winner, Some(0));
    let retry = Instant::now();
    table.outcome(&key, 0, true, retry);
    table.outcome(&key, 1, false, Instant::now());
    table.outcome(&key, 0, false, retry);
    assert_eq!(table.priorities(&key).unwrap().winner, Some(1));
}

#[test]
fn table_has_one_capacity_limit_across_rules() {
    let table = Table::new();
    for _ in 0..=CAPACITY {
        let key = Scope::new().key(&Target::Domain("one.example".into(), 443));
        table.outcome(&key, 0, true, Instant::now());
    }
    assert_eq!(table.entries.lock().unwrap().len(), CAPACITY);
}

fn runtime(ports: [u16; 2], mode: Option<&str>) -> io::Result<RuntimePlan> {
    let root = tempfile::tempdir()?;
    let rules = root.path().join("rules.json");
    let policy = root.path().join("policy.json");
    let listeners = root.path().join("listeners.json");
    let mut assignment =
        json!({"catalog":"sites","method":"a","failover":["a","b"],"kill_switch":true});
    if let Some(mode) = mode {
        assignment["balance_mode"] = json!(mode);
    }
    std::fs::write(
        &rules,
        json!({"version":3,"rules":[{"domain_suffix":["example.test"]}]}).to_string(),
    )?;
    std::fs::write(&policy, json!({
        "version":1,"network":{"wan":"lo","lan_ipv4":["192.0.2.0/24"]},
        "methods":[
            {"id":"a","kind":"socks","managed":true,"credential_ref":format!("c_{}", "1".repeat(32))},
            {"id":"b","kind":"socks","managed":true,"credential_ref":format!("c_{}", "2".repeat(32))}
        ],
        "catalogs":[{"id":"sites","path":rules,"format":"source"}],
        "assignments":[assignment]
    }).to_string())?;
    std::fs::write(
        &listeners,
        json!({"listeners":{"a":ports[0],"b":ports[1]}}).to_string(),
    )?;
    RuntimePlan::start(serde_json::from_value(json!({
        "generation":"1".repeat(32),"policy":policy,"slots":{"sites":rules},
        "control":"127.0.0.1:0","listeners":listeners
    }))?)
}

#[tokio::test]
async fn auto_retries_connect_but_does_not_duplicate_sent_bytes() -> io::Result<()> {
    for mode in [None, Some("priority")] {
        let first = TcpListener::bind("127.0.0.1:0").await?;
        let second = TcpListener::bind("127.0.0.1:0").await?;
        let state = runtime(
            [first.local_addr()?.port(), second.local_addr()?.port()],
            mode,
        )?;
        let peer = "127.0.0.1:2222".parse().unwrap();
        let site = Target::Domain("one.example.test".into(), 443);
        let other = Target::Domain("two.example.test".into(), 443);
        let serve = async |listener: &TcpListener, target: &Target, refuse: bool, reset: bool| {
            let (mut socket, _) = listener.accept().await?;
            assert!(
                matches!(socks::accept(&mut socket).await?, socks::Incoming::Connect(dest) if &dest == target)
            );
            socks::respond(&mut socket, if refuse { 5 } else { 0 }).await?;
            if !refuse {
                let mut bytes = [0; 4];
                socket.read_exact(&mut bytes).await?;
                assert_eq!(&bytes, b"POST");
                if reset {
                    socket2::SockRef::from(&socket).set_linger(Some(Duration::ZERO))?;
                } else {
                    socket.write_all(b"OK").await?;
                }
            }
            Ok::<_, io::Error>(())
        };
        let request = async |target: &Target, method: &str, reset: bool| {
            let (request, connected) = dial(&state, peer, target.clone()).await?;
            assert_eq!(connected.3.method, method);
            let (mut client, mut inbound) = tokio::io::duplex(128);
            client.write_all(b"POST").await?;
            client.shutdown().await?;
            let result = transfer_tcp(
                &mut inbound,
                connected,
                &state,
                state.policy_changes(),
                &request,
            )
            .await;
            drop(inbound);
            let mut answer = Vec::new();
            client.read_to_end(&mut answer).await?;
            if reset {
                assert!(answer.is_empty());
            } else {
                result?;
                assert_eq!(answer, b"OK");
            }
            Ok::<_, io::Error>(())
        };
        tokio::time::timeout(Duration::from_secs(5), async {
            tokio::try_join!(
                request(&site, "b", false),
                serve(&first, &site, true, false),
                serve(&second, &site, false, false)
            )?;
            tokio::try_join!(
                request(&other, "a", false),
                serve(&first, &other, false, false)
            )?;
            if mode.is_none() {
                tokio::try_join!(
                    request(&site, "b", true),
                    serve(&second, &site, false, true)
                )?;
                assert!(
                    tokio::time::timeout(Duration::from_millis(50), first.accept())
                        .await
                        .is_err()
                );
            }
            tokio::try_join!(
                request(&site, "a", false),
                serve(&first, &site, false, false)
            )?;
            Ok::<_, io::Error>(())
        })
        .await??;
    }
    Ok(())
}

#[tokio::test]
async fn reset_before_first_write_moves_the_unsent_request_to_the_reserve() -> io::Result<()> {
    let first = TcpListener::bind("127.0.0.1:0").await?;
    let second = TcpListener::bind("127.0.0.1:0").await?;
    let state = runtime(
        [first.local_addr()?.port(), second.local_addr()?.port()],
        None,
    )?;
    let site = Target::Domain("reset.example.test".into(), 443);
    let primary = async {
        let (mut socket, _) = first.accept().await?;
        socks::accept(&mut socket).await?;
        socks::respond(&mut socket, 0).await?;
        Ok::<_, io::Error>(socket)
    };
    let peer = "127.0.0.1:2222".parse().unwrap();
    let ((request, connected), socket) = tokio::try_join!(dial(&state, peer, site), primary)?;
    socket2::SockRef::from(&socket).set_linger(Some(Duration::ZERO))?;
    drop(socket);
    connected.0.readable().await?;
    // More than the initial read buffer must survive the route change in order.
    let mut payload = [b'x'; 4096];
    payload[..4].copy_from_slice(b"POST");
    payload[2048] = b'y';
    let (mut client, mut inbound) = tokio::io::duplex(payload.len());
    client.write_all(&payload).await?;
    let server = async {
        let (mut socket, _) = second.accept().await?;
        socks::accept(&mut socket).await?;
        socks::respond(&mut socket, 0).await?;
        let mut bytes = [0; 4096];
        socket.read_exact(&mut bytes).await?;
        assert_eq!(bytes, payload);
        socket.write_all(b"OK").await?;
        client.read_exact(&mut bytes[..2]).await?;
        assert_eq!(&bytes[..2], b"OK");
        client.shutdown().await?;
        Ok::<_, io::Error>(())
    };
    tokio::time::timeout(Duration::from_secs(3), async {
        tokio::try_join!(
            server,
            transfer_tcp(
                &mut inbound,
                connected,
                &state,
                state.policy_changes(),
                &request
            )
        )
    })
    .await??;
    Ok(())
}
