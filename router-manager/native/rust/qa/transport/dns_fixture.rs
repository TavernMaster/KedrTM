use super::{dns, ensure, fixtures::HOST};
use hickory_proto::{
    op::{Message, MessageType, Query, ResponseCode},
    rr::{Name, RecordType},
};
use std::{
    collections::BTreeMap,
    io,
    net::{SocketAddr, SocketAddrV4},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, UdpSocket},
    task::JoinHandle,
};
use tokio_rustls::TlsAcceptor;

pub(super) type Respond = Arc<dyn Fn(&[u8], &str) -> io::Result<Vec<u8>> + Send + Sync>;

#[derive(Clone, Default)]
pub(super) struct Counts(Arc<Mutex<BTreeMap<(String, String), usize>>>);

impl Counts {
    pub(super) fn record(&self, request: &[u8], protocol: &str) -> io::Result<String> {
        let request = Message::from_vec(request).map_err(io::Error::other)?;
        let name = request
            .query()
            .ok_or_else(|| io::Error::other("Missing DNS question"))?
            .name()
            .to_ascii()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        *self
            .0
            .lock()
            .unwrap()
            .entry((name.clone(), protocol.into()))
            .or_default() += 1;
        Ok(name)
    }

    pub(super) fn get(&self, name: &str, protocol: &str) -> usize {
        self.0
            .lock()
            .unwrap()
            .get(&(name.into(), protocol.into()))
            .copied()
            .unwrap_or_default()
    }

    pub(super) fn responder(&self) -> Respond {
        let counts = self.clone();
        Arc::new(move |packet, protocol| {
            counts.record(packet, protocol)?;
            dns::resolve(packet, HOST, protocol != "udp")
        })
    }
}

pub(super) struct Server {
    pub(super) address: SocketAddrV4,
    tasks: [JoinHandle<()>; 2],
}

async fn reply(
    mut stream: impl AsyncRead + AsyncWrite + Unpin,
    respond: Respond,
) -> io::Result<()> {
    let size = stream.read_u16().await?;
    let mut packet = vec![0; usize::from(size)];
    stream.read_exact(&mut packet).await?;
    let answer = tokio::task::spawn_blocking(move || respond(&packet, "tcp")).await??;
    stream.write_u16(answer.len() as u16).await?;
    stream.write_all(&answer).await?;
    stream.shutdown().await
}

impl Server {
    pub(super) async fn start(respond: Respond, tls: Option<TlsAcceptor>) -> io::Result<Self> {
        let tcp = TcpListener::bind((HOST, 0)).await?;
        let SocketAddr::V4(address) = tcp.local_addr()? else {
            return Err(io::Error::other("Fixture DNS requires IPv4"));
        };
        let udp = UdpSocket::bind(address).await?;
        let tcp_answers = Arc::clone(&respond);
        let tcp_task = tokio::spawn(async move {
            while let Ok((stream, _)) = tcp.accept().await {
                let answers = Arc::clone(&tcp_answers);
                let tls = tls.clone();
                tokio::spawn(async move {
                    let _ = tokio::time::timeout(Duration::from_secs(7), async {
                        match tls {
                            Some(tls) => reply(tls.accept(stream).await?, answers).await,
                            None => reply(stream, answers).await,
                        }
                    })
                    .await;
                });
            }
        });
        let udp_task = tokio::spawn(async move {
            let mut packet = [0; 65535];
            while let Ok((size, peer)) = udp.recv_from(&mut packet).await {
                let respond = Arc::clone(&respond);
                let request = packet[..size].to_vec();
                if let Ok(Ok(answer)) =
                    tokio::task::spawn_blocking(move || respond(&request, "udp")).await
                {
                    let _ = udp.send_to(&answer, peer).await;
                }
            }
        });
        Ok(Self {
            address,
            tasks: [tcp_task, udp_task],
        })
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

pub(super) fn question(name: &str, kind: RecordType, id: u16) -> io::Result<Message> {
    let mut message = Message::new();
    message
        .set_id(id)
        .set_recursion_desired(true)
        .add_query(Query::query(
            Name::from_ascii(format!("{name}.")).map_err(io::Error::other)?,
            kind,
        ));
    Ok(message)
}

pub(super) fn result(request: &Message, packet: &[u8]) -> io::Result<Message> {
    let response = Message::from_vec(packet).map_err(io::Error::other)?;
    ensure(
        response.id() == request.id()
            && response.message_type() == MessageType::Response
            && response.queries() == request.queries(),
        || format!("DNS reply does not match query: {response:?}"),
    )?;
    Ok(response)
}

pub(super) fn lookup(
    target: SocketAddrV4,
    name: &str,
    kind: RecordType,
    tcp: bool,
    answers: usize,
) -> io::Result<()> {
    let query = question(name, kind, 1337)?;
    let packet = dns::exchange(target, &query.to_vec().map_err(io::Error::other)?, tcp)?;
    let reply = result(&query, &packet)?;
    ensure(
        reply.response_code() == ResponseCode::NoError && reply.answers().len() == answers,
        || format!("Wrong DNS result for {name}: {reply:?}"),
    )
}
