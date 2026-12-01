use super::SETUP_TIMEOUT;
use crate::transport::profiles::invalid;
use hmac::{Hmac, KeyInit, Mac};
use rustls::ClientConnection;
use rustls::pki_types::ServerName;
use sha1::Sha1;
use std::io::{self, Cursor, Read};
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

const HEADER_SIZE: usize = 5;
const AUTH_SIZE: usize = 8;
const APPLICATION_DATA: u8 = 23;
const MAX_PAYLOAD: usize = 16_384;

pub async fn relay(
    local: TcpStream,
    remote: TcpStream,
    connector: &TlsConnector,
    name: ServerName<'static>,
    password: &str,
) -> io::Result<()> {
    let reader = Transcript {
        socket: remote,
        signer: Hmac::new_from_slice(password.as_bytes())
            .map_err(|_| invalid("Invalid ShadowTLS password"))?,
    };
    let (reader, session) = timeout(SETUP_TIMEOUT, connector.connect(name, reader))
        .await??
        .into_inner();
    let tag = reader.signer.finalize().into_bytes();
    let (local_read, local_write) = local.into_split();
    let (remote_read, remote_write) = reader.socket.into_split();
    tokio::try_join!(
        upload(local_read, remote_write, &tag[..AUTH_SIZE]),
        download(remote_read, local_write, session),
    )?;
    Ok(())
}

struct Transcript {
    socket: TcpStream,
    signer: Hmac<Sha1>,
}

impl AsyncRead for Transcript {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let start = buffer.filled().len();
        let result = Pin::new(&mut self.socket).poll_read(cx, buffer);
        if matches!(result, Poll::Ready(Ok(()))) {
            self.signer.update(&buffer.filled()[start..]);
        }
        result
    }
}

impl AsyncWrite for Transcript {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.socket).poll_write(cx, buffer)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_shutdown(cx)
    }
}

async fn upload(
    mut input: impl AsyncRead + Unpin,
    mut output: impl AsyncWrite + Unpin,
    mut prefix: &[u8],
) -> io::Result<()> {
    let mut record = vec![0; HEADER_SIZE + MAX_PAYLOAD];
    record[..3].copy_from_slice(&[APPLICATION_DATA, 3, 3]);
    loop {
        let start = HEADER_SIZE + prefix.len();
        let size = input.read(&mut record[start..]).await?;
        if size == 0 {
            return output.shutdown().await;
        }
        let length = (size + prefix.len()) as u16;
        record[3..HEADER_SIZE].copy_from_slice(&length.to_be_bytes());
        record[HEADER_SIZE..start].copy_from_slice(prefix);
        output.write_all(&record[..start + size]).await?;
        prefix = &[];
    }
}

async fn download(
    mut input: impl AsyncRead + Unpin,
    mut output: impl AsyncWrite + Unpin,
    mut session: ClientConnection,
) -> io::Result<()> {
    let mut record = vec![0; HEADER_SIZE + MAX_PAYLOAD + 256];
    let mut transitioning = true;
    loop {
        if input.read(&mut record[..1]).await? == 0 {
            return output.shutdown().await;
        }
        input.read_exact(&mut record[1..HEADER_SIZE]).await?;
        let length = u16::from_be_bytes([record[3], record[4]]) as usize;
        let end = HEADER_SIZE + length;
        if end > record.len() {
            return Err(invalid("Oversized ShadowTLS record"));
        }
        input.read_exact(&mut record[HEADER_SIZE..end]).await?;
        if transitioning && cover_record(&mut session, &record[..end])? {
            continue;
        }
        transitioning = false;
        if record[0] != APPLICATION_DATA {
            return Err(invalid("Invalid ShadowTLS application record"));
        }
        output.write_all(&record[HEADER_SIZE..end]).await?;
    }
}

fn cover_record(session: &mut ClientConnection, record: &[u8]) -> io::Result<bool> {
    session.read_tls(&mut Cursor::new(record))?;
    if session.process_new_packets().is_err() {
        return Ok(false);
    }
    let mut discarded = [0; 1024];
    loop {
        match session.reader().read(&mut discarded) {
            Ok(0) => break,
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
            Err(error) => return Err(error),
        }
    }
    Ok(true)
}
