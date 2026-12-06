use hickory_proto::{
    op::{Message, MessageType, Query, ResponseCode},
    rr::{
        Name, RData, Record, RecordType,
        rdata::{A, TXT},
    },
};
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream, UdpSocket};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket as AsyncUdp};

const TIMEOUT: Duration = Duration::from_secs(7);

pub(crate) fn connect(address: SocketAddr, timeout: Duration) -> io::Result<TcpStream> {
    let stream = TcpStream::connect_timeout(&address, timeout)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    Ok(stream)
}

fn read(packet: &[u8]) -> io::Result<Message> {
    Message::from_vec(packet).map_err(io::Error::other)
}

fn wire(message: &Message) -> io::Result<Vec<u8>> {
    message.to_vec().map_err(io::Error::other)
}

fn frame(packet: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(2 + packet.len());
    bytes.extend_from_slice(&(packet.len() as u16).to_be_bytes());
    bytes.extend_from_slice(packet);
    bytes
}

pub(crate) fn resolve(packet: &[u8], answer: Ipv4Addr, tcp: bool) -> io::Result<Vec<u8>> {
    let mut message = read(packet)?;
    let query = message
        .query()
        .ok_or_else(|| io::Error::other("Missing DNS question"))?;
    let name = query.name().clone();
    let kind = query.query_type();
    let canonical = name.to_ascii().to_ascii_lowercase();
    let ttl = if canonical == "expires.test." { 1 } else { 40 };
    let truncate = !tcp && canonical == "truncated.test.";
    message
        .set_message_type(MessageType::Response)
        .set_recursion_available(true)
        .set_truncated(truncate);
    if !truncate {
        match kind {
            RecordType::A => message.add_answer(Record::from_rdata(name, ttl, RData::A(A(answer)))),
            RecordType::TXT => message.add_answer(Record::from_rdata(
                name,
                ttl,
                RData::TXT(TXT::new(vec!["raw".into()])),
            )),
            _ => message.set_response_code(ResponseCode::NXDomain),
        };
    }
    wire(&message)
}

pub(crate) fn check(
    target: SocketAddrV4,
    tcp: bool,
    name: &str,
    answer: Ipv4Addr,
) -> io::Result<()> {
    if tcp {
        let mut stream = connect(target.into(), TIMEOUT)?;
        return check_stream(&mut stream, name, answer);
    }
    check_reply(name, answer, |request| exchange(target, request, tcp))
}

pub(crate) fn check_stream(stream: &mut TcpStream, name: &str, answer: Ipv4Addr) -> io::Result<()> {
    check_reply(name, answer, |request| exchange_stream(stream, request))
}

fn check_reply(
    name: &str,
    answer: Ipv4Addr,
    send: impl FnOnce(&[u8]) -> io::Result<Vec<u8>>,
) -> io::Result<()> {
    let mut query = Message::new();
    query
        .set_id(1337)
        .set_recursion_desired(true)
        .add_query(Query::query(
            Name::from_ascii(format!("{name}.")).map_err(io::Error::other)?,
            RecordType::A,
        ));
    let response = read(&send(&wire(&query)?)?)?;
    if response.id() != query.id()
        || response.message_type() != MessageType::Response
        || response.queries() != query.queries()
        || response.response_code() != ResponseCode::NoError
        || !matches!(response.answers(), [record] if record.data() == &RData::A(A(answer)))
    {
        return Err(io::Error::other(format!(
            "Unexpected DNS reply for {name}: {response:?}"
        )));
    }
    Ok(())
}

pub(crate) fn exchange(target: SocketAddrV4, request: &[u8], tcp: bool) -> io::Result<Vec<u8>> {
    if tcp {
        let mut stream = connect(target.into(), TIMEOUT)?;
        exchange_stream(&mut stream, request)
    } else {
        let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
        socket.set_read_timeout(Some(TIMEOUT))?;
        socket.connect(target)?;
        socket.send(request)?;
        let mut packet = [0; 1024];
        let size = socket.recv(&mut packet)?;
        Ok(packet[..size].to_vec())
    }
}

fn exchange_stream(stream: &mut TcpStream, request: &[u8]) -> io::Result<Vec<u8>> {
    stream.write_all(&frame(request))?;
    let mut size = [0; 2];
    stream.read_exact(&mut size)?;
    let mut packet = vec![0; usize::from(u16::from_be_bytes(size))];
    stream.read_exact(&mut packet)?;
    Ok(packet)
}

pub(crate) async fn tcp(listener: TcpListener, answer: Ipv4Addr) -> io::Result<()> {
    loop {
        let (mut stream, _) = listener.accept().await?;
        tokio::spawn(async move {
            let _ = tokio::time::timeout(TIMEOUT, async {
                let size = stream.read_u16().await?;
                let mut packet = vec![0; usize::from(size)];
                stream.read_exact(&mut packet).await?;
                stream
                    .write_all(&frame(&resolve(&packet, answer, true)?))
                    .await
            })
            .await;
        });
    }
}

pub(crate) async fn udp(socket: AsyncUdp, answer: Ipv4Addr) -> io::Result<()> {
    let mut packet = vec![0; u16::MAX as usize];
    loop {
        let (size, peer) = socket.recv_from(&mut packet).await?;
        if let Ok(reply) = resolve(&packet[..size], answer, false) {
            socket.send_to(&reply, peer).await?;
        }
    }
}
