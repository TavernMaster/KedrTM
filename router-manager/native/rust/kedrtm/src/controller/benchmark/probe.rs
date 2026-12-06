use super::plan::{Target, public};
use crate::{
    capture::{BYPASS_MARK, DIRECT_MARK},
    routing::RuleSet,
    runtime::independent_ipv4,
    transport::{egress::connect_tcp_socket, profiles::invalid},
};
use rustls::pki_types::ServerName;
use serde_json::{Value, json};
use socket2::{Domain, Protocol, Socket, Type};
use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::{Instant, timeout_at};
use tokio_rustls::TlsConnector;

pub(super) const BENCHMARK_MARK: u32 = 0x0010_0000;
const MARK: u32 = BYPASS_MARK | DIRECT_MARK | BENCHMARK_MARK;
const HEADER_MAX: usize = 32 * 1024;

pub(super) struct Concrete {
    pub target: Target,
    pub address: Ipv4Addr,
}

impl Concrete {
    pub fn endpoint(&self) -> SocketAddrV4 {
        SocketAddrV4::new(self.address, self.target.port)
    }

    pub async fn resolve(wan: &str, target: &Target, tls: &TlsConnector) -> io::Result<Self> {
        let address = match target.host.parse() {
            Ok(address) => address,
            Err(_) => independent_ipv4(wan, &target.host, tls)
                .await?
                .into_iter()
                .find(|address| public(*address))
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::NotFound,
                        "Benchmark DNS has no public IPv4 answer",
                    )
                })?,
        };
        if !public(address) {
            return Err(invalid("Benchmark target is not a public IPv4 address"));
        }
        Ok(Self {
            target: target.clone(),
            address,
        })
    }

    pub async fn sample(
        &self,
        wan: &str,
        matcher: &RuleSet,
        tls: &TlsConnector,
        until: Instant,
    ) -> Value {
        let start = Instant::now();
        let mut result = json!({
            "host":self.target.host,"address":self.address,"port":self.target.port,
            "protocol":self.target.protocol,"success":false,
        });
        let reason = self.measure(wan, matcher, tls, until, &mut result).await;
        result["reason"] = json!(reason);
        result["duration_ms"] = json!((start.elapsed().as_micros() + 500) / 1000);
        result
    }

    async fn measure(
        &self,
        wan: &str,
        matcher: &RuleSet,
        tls: &TlsConnector,
        until: Instant,
        sample: &mut Value,
    ) -> &'static str {
        let endpoint = self.endpoint();
        let Ok((socket, source)) = source_socket(wan, endpoint) else {
            return "source_failed";
        };
        match matcher.benchmark_match(&self.target.flow(Some(self.address), Some(source))) {
            Some(true) => (),
            Some(false) => return "actual_socket_outside_catalog",
            None => return "rule_membership_unknown",
        }
        let remaining = until.saturating_duration_since(Instant::now());
        let stream = match connect_tcp_socket(socket, endpoint.into(), remaining).await {
            Ok(stream) => stream,
            Err(error) if error.kind() == io::ErrorKind::TimedOut => return "connect_timeout",
            Err(_) => return "connect_failed",
        };
        let status = if self.target.protocol == "tls" {
            let Ok(name) = ServerName::try_from(self.target.host.clone()) else {
                return "tls_failed";
            };
            let mut stream = match timeout_at(until, tls.connect(name, stream)).await {
                Ok(Ok(stream)) => stream,
                Err(_) => return "tls_timeout",
                Ok(Err(error))
                    if error
                        .get_ref()
                        .and_then(|cause| cause.downcast_ref::<rustls::Error>())
                        .is_some_and(|cause| {
                            matches!(cause, rustls::Error::InvalidCertificate(_))
                        }) =>
                {
                    return "tls_certificate";
                }
                Ok(Err(_)) => return "tls_failed",
            };
            sample["certificate_verified"] = json!(true);
            timeout_at(until, response_status(&mut stream, &self.target)).await
        } else {
            let mut stream = stream;
            timeout_at(until, response_status(&mut stream, &self.target)).await
        };
        match status {
            Ok(Ok(status)) => {
                sample["http_status"] = json!(status);
                let success = verified_response(status, self.target.protocol == "tls");
                sample["success"] = json!(success);
                if success {
                    "verified_response"
                } else {
                    "http_status"
                }
            }
            Ok(Err(_)) => "http_failed",
            Err(_) => "http_timeout",
        }
    }
}

fn verified_response(status: u16, tls: bool) -> bool {
    (200..400).contains(&status) || tls && matches!(status, 400 | 401 | 403 | 404 | 405 | 429)
}

fn marked(wan: &str, kind: Type, protocol: Protocol) -> io::Result<Socket> {
    let socket = Socket::new(Domain::IPV4, kind, Some(protocol))?;
    socket.bind_device(Some(wan.as_bytes()))?;
    socket.set_mark(MARK)?;
    Ok(socket)
}

fn source_socket(wan: &str, endpoint: SocketAddrV4) -> io::Result<(Socket, SocketAddrV4)> {
    let endpoint = SocketAddr::V4(endpoint);
    let route = marked(wan, Type::DGRAM, Protocol::UDP)?;
    route.connect(&endpoint.into())?;
    let ip = *route
        .local_addr()?
        .as_socket_ipv4()
        .ok_or_else(|| invalid("No IPv4 route"))?
        .ip();
    let stream = marked(wan, Type::STREAM, Protocol::TCP)?;
    stream.bind(&SocketAddr::from((ip, 0)).into())?;
    let source = stream
        .local_addr()?
        .as_socket_ipv4()
        .ok_or_else(|| invalid("No IPv4 source"))?;
    Ok((stream, source))
}

async fn response_status(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    target: &Target,
) -> io::Result<u16> {
    let host = if target.port == 8443 {
        format!("{}:8443", target.host)
    } else {
        target.host.clone()
    };
    stream.write_all(format!(
        "GET / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: KedrTM-Benchmark/1\r\nConnection: close\r\n\r\n"
    ).as_bytes()).await?;
    let mut header = Vec::new();
    let mut buffer = [0; 2048];
    let mut start = 0;
    while header.len() < HEADER_MAX {
        let limit = buffer.len().min(HEADER_MAX - header.len());
        let read = stream.read(&mut buffer[..limit]).await?;
        if read == 0 {
            break;
        }
        let mut scan = start.max(header.len().saturating_sub(3));
        header.extend_from_slice(&buffer[..read]);
        while let Some(offset) = header[scan..]
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
        {
            let end = scan + offset + 4;
            let line = header[start..end]
                .split(|byte| *byte == b'\n')
                .next()
                .unwrap_or_default();
            let protocol = line.starts_with(b"HTTP/1.0 ") || line.starts_with(b"HTTP/1.1 ");
            if protocol
                && matches!(line.get(12), Some(b' ' | b'\r'))
                && let Some(raw) = line
                    .get(9..12)
                    .filter(|bytes| bytes.iter().all(u8::is_ascii_digit))
                && let Ok(number) = std::str::from_utf8(raw).unwrap().parse()
            {
                if number == 101 || !(100..200).contains(&number) {
                    return Ok(number);
                }
                start = end;
                scan = end;
            } else {
                return Err(invalid("Invalid HTTP benchmark status line"));
            }
        }
    }
    Err(invalid("Invalid HTTP benchmark response header"))
}

pub(super) const RESOLUTION_BUDGET: Duration = Duration::from_secs(12);

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn accepts_large_redirect_headers_and_authenticated_bad_requests() {
        let source = json!({"version":3,"rules":[{"domain":"youtu.be"}]});
        let matcher = RuleSet::compile(&source).unwrap();
        let request = serde_json::from_value(json!({
            "method":"m_0123456789ab","catalog":"youtube","count":1,"timeout":4,"repeats":1
        }))
        .unwrap();
        let plan = super::super::plan::Plan::build(&request, &source, &matcher).unwrap();
        let mut response = Vec::from(
            b"HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\nHTTP/1.1 303 See Other\r\n".as_slice(),
        );
        for _ in 0..12 {
            response.extend_from_slice(format!("X-Test: {}\r\n", "a".repeat(1024)).as_bytes());
        }
        response.extend_from_slice(b"\r\n");
        let (mut client, mut server) = tokio::io::duplex(16 * 1024);
        server.write_all(&response).await.unwrap();
        assert_eq!(
            response_status(&mut client, &plan.targets[0])
                .await
                .unwrap(),
            303
        );
        assert!(verified_response(400, true));
        assert!(!verified_response(400, false));
        let (mut client, mut server) = tokio::io::duplex(128);
        server
            .write_all(b"HTTP/1.1 103 Early Hints\r\n\r\n")
            .await
            .unwrap();
        server.shutdown().await.unwrap();
        assert!(
            response_status(&mut client, &plan.targets[0])
                .await
                .is_err()
        );
    }
}
