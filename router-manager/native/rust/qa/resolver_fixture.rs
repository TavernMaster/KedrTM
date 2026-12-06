use super::dns;
use std::{
    io,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
};
use tokio::net::{TcpListener, UdpSocket as AsyncUdp};
use tokio::task::JoinHandle;

pub(crate) struct Resolver {
    pub(crate) address: SocketAddrV4,
    task: JoinHandle<io::Result<()>>,
}

impl Resolver {
    pub(crate) async fn start(answer: Ipv4Addr) -> io::Result<Self> {
        let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let SocketAddr::V4(address) = tcp.local_addr()? else {
            return Err(io::Error::other("Fixture resolver requires IPv4"));
        };
        let udp = AsyncUdp::bind(address).await?;
        let task = tokio::spawn(serve(tcp, udp, answer));
        Ok(Self { address, task })
    }
}

pub(crate) async fn serve(tcp: TcpListener, udp: AsyncUdp, answer: Ipv4Addr) -> io::Result<()> {
    tokio::try_join!(dns::tcp(tcp, answer), dns::udp(udp, answer))?;
    Ok(())
}

impl Drop for Resolver {
    fn drop(&mut self) {
        self.task.abort();
    }
}
