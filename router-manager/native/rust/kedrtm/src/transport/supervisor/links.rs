use crate::process::ProcessId;
use crate::transport::profiles::invalid;
use nix::sys::socket::{
    AddressFamily, NetlinkAddr, SockFlag, SockProtocol, SockType, bind, recvfrom, sendto,
    setsockopt, socket, sockopt,
};
use nix::sys::time::TimeVal;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::path::Path;
use std::process::{Command, Stdio};

#[derive(Clone, Deserialize, Serialize)]
pub struct Device {
    pub name: String,
    pub kind: String,
    pub alias: String,
    pub group: Option<u32>,
    pub index: Option<u32>,
}

#[derive(Deserialize)]
struct Link {
    ifindex: u32,
    ifname: String,
    #[serde(default)]
    ifalias: String,
    #[serde(default)]
    group: Value,
    #[serde(default)]
    linkinfo: LinkInfo,
}

#[derive(Default, Deserialize)]
struct LinkInfo {
    #[serde(default)]
    info_kind: String,
}

impl Device {
    pub fn new(id: &str, generation: &str, kind: &str, name: &str) -> io::Result<Self> {
        if name.is_empty()
            || name.len() > 15
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
            || matches!(name, "." | ".." | "lo")
        {
            return Err(invalid("Invalid managed network device"));
        }
        let group = if kind == "amneziawg" {
            let digest = Sha256::digest([id, generation].concat());
            Some(0x4000_0000 | (u32::from_be_bytes(digest[..4].try_into().unwrap()) & 0x3fff_ffff))
        } else {
            None
        };
        Ok(Self {
            name: name.to_owned(),
            kind: kind.to_owned(),
            alias: format!("KedrTM:{id}:{generation}"),
            group,
            index: None,
        })
    }

    pub fn already_present(&self) -> io::Result<bool> {
        Ok(self.link()?.is_some())
    }

    pub fn create_awg(&mut self) -> io::Result<()> {
        let group = self
            .group
            .ok_or_else(|| invalid("Missing AWG ownership group"))?;
        let mut request = ifinfo(0);
        attribute(&mut request, libc::IFLA_IFNAME, &terminated(&self.name));
        attribute(&mut request, libc::IFLA_GROUP, &group.to_ne_bytes());
        let mut info = Vec::new();
        attribute(&mut info, libc::IFLA_INFO_KIND, b"amneziawg\0");
        attribute(&mut request, libc::IFLA_LINKINFO | (1 << 15), &info);
        netlink(
            libc::RTM_NEWLINK,
            (libc::NLM_F_EXCL | libc::NLM_F_CREATE) as u16,
            &request,
        )?;
        let link = self
            .link()?
            .ok_or_else(|| invalid("AWG creation did not return a network device"))?;
        if !self.matches_link(&link, true) {
            return Err(invalid("AWG creation did not retain its ownership group"));
        }
        self.index = Some(link.ifindex);
        set_alias(link.ifindex, &self.alias)
    }

    pub fn create_tun(&mut self) -> io::Result<File> {
        let queue = OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/net/tun")?;
        // The kernel expects a zero-initialized ifreq with a name and flags.
        let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
        for (dest, byte) in request.ifr_name.iter_mut().zip(self.name.bytes()) {
            *dest = byte as libc::c_char;
        }
        request.ifr_ifru.ifru_flags =
            (libc::IFF_TUN | libc::IFF_NO_PI | libc::IFF_TUN_EXCL) as libc::c_short;
        if unsafe { libc::ioctl(queue.as_raw_fd(), libc::TUNSETIFF, &mut request) } < 0 {
            return Err(io::Error::last_os_error());
        }
        let link = self
            .link()?
            .filter(|link| link.linkinfo.info_kind == "tun")
            .ok_or_else(|| invalid("TUN creation did not return a network device"))?;
        // Record ownership before the link can outlive this file descriptor.
        set_alias(link.ifindex, &self.alias)?;
        self.index = Some(link.ifindex);
        if unsafe { libc::ioctl(queue.as_raw_fd(), libc::TUNSETPERSIST, 1) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(queue)
    }

    pub fn tun_attached_to(&self, process: ProcessId) -> io::Result<bool> {
        Ok(self.ready()? && owns_tun(process, &self.name)?)
    }

    pub fn ready(&self) -> io::Result<bool> {
        let Some(expected) = self.index else {
            return Ok(false);
        };
        let path = Path::new("/sys/class/net").join(&self.name);
        let read = || -> io::Result<bool> {
            let index = fs::read_to_string(path.join("ifindex"))?;
            let alias = fs::read_to_string(path.join("ifalias"))?;
            let flags = fs::read_to_string(path.join("flags"))?;
            let up = flags
                .trim()
                .strip_prefix("0x")
                .and_then(|value| u32::from_str_radix(value, 16).ok())
                .is_some_and(|flags| flags & libc::IFF_UP as u32 != 0);
            Ok(index.trim().parse() == Ok(expected) && alias.trim() == self.alias && up)
        };
        match read() {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            outcome => outcome,
        }
    }

    pub fn cleanup(&self) -> io::Result<()> {
        let Some(link) = self.link()? else {
            return Ok(());
        };
        if !self.matches_link(&link, true) {
            return Err(invalid(
                "A different owner replaced the managed network device",
            ));
        }
        let mut request = ifinfo(link.ifindex);
        request[12..].copy_from_slice(&u32::MAX.to_ne_bytes());
        match netlink(libc::RTM_DELLINK, 0, &request) {
            Err(error) if error.raw_os_error() == Some(libc::ENODEV) => {}
            outcome => outcome?,
        }
        if self
            .link()?
            .is_some_and(|link| self.matches_link(&link, true))
        {
            return Err(invalid("Managed network device is still present"));
        }
        Ok(())
    }

    fn matches_link(&self, link: &Link, recover: bool) -> bool {
        let matches_group = self.group.is_none_or(|group| {
            link.group
                .as_u64()
                .or_else(|| link.group.as_str()?.parse().ok())
                == Some(u64::from(group))
        });
        let matches_alias = link.ifalias == self.alias
            || (self.group.is_some() && recover && link.ifalias.is_empty());
        link.ifindex > 1
            && self.index.is_none_or(|index| index == link.ifindex)
            && link.linkinfo.info_kind == self.kind
            && matches_group
            && matches_alias
    }

    fn link(&self) -> io::Result<Option<Link>> {
        let output = Command::new("ip")
            .args(["-d", "-j", "link", "show"])
            .stdin(Stdio::null())
            .output()?;
        if !output.status.success() {
            return Err(io::Error::other("Cannot read network links"));
        }
        let links: Vec<Link> = serde_json::from_slice(&output.stdout)
            .map_err(|_| invalid("Invalid link table from ip"))?;
        Ok(links.into_iter().find(|link| link.ifname == self.name))
    }
}

fn owns_tun(process: ProcessId, device: &str) -> io::Result<bool> {
    if !process.alive() {
        return Ok(false);
    }
    let files = match fs::read_dir(process.file("fdinfo")) {
        Ok(files) => files,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error),
    };
    for entry in files {
        if let Ok(raw) = fs::read_to_string(entry?.path())
            && raw
                .lines()
                .any(|line| line.split_whitespace().eq(["iff:", device]))
        {
            return Ok(process.alive());
        }
    }
    Ok(false)
}

fn terminated(text: &str) -> Vec<u8> {
    let mut bytes = text.as_bytes().to_vec();
    bytes.push(0);
    bytes
}

fn set_alias(index: u32, alias: &str) -> io::Result<()> {
    let mut request = ifinfo(index);
    attribute(&mut request, libc::IFLA_IFALIAS, &terminated(alias));
    netlink(libc::RTM_NEWLINK, 0, &request)
}

fn ifinfo(index: u32) -> Vec<u8> {
    let mut message = vec![0; 16];
    message[4..8].copy_from_slice(&index.to_ne_bytes());
    message
}

fn attribute(message: &mut Vec<u8>, kind: u16, value: &[u8]) {
    let length = value.len() + 4;
    message.extend_from_slice(&(length as u16).to_ne_bytes());
    message.extend_from_slice(&kind.to_ne_bytes());
    message.extend_from_slice(value);
    message.resize(message.len() + ((length + 3) & !3) - length, 0);
}

fn netlink(kind: u16, flags: u16, payload: &[u8]) -> io::Result<()> {
    let fd = socket(
        AddressFamily::Netlink,
        SockType::Raw,
        SockFlag::SOCK_CLOEXEC,
        SockProtocol::NetlinkRoute,
    )?;
    setsockopt(&fd, sockopt::ReceiveTimeout, &TimeVal::new(5, 0))?;
    bind(fd.as_raw_fd(), &NetlinkAddr::new(0, 0))?;
    let flags = flags | (libc::NLM_F_REQUEST | libc::NLM_F_ACK) as u16;
    // A dedicated unicast socket is used for each request.
    let sequence = 1_u32;
    let mut request = Vec::with_capacity(16 + payload.len());
    request.extend_from_slice(&((16 + payload.len()) as u32).to_ne_bytes());
    request.extend_from_slice(&kind.to_ne_bytes());
    request.extend_from_slice(&flags.to_ne_bytes());
    request.extend_from_slice(&sequence.to_ne_bytes());
    request.extend_from_slice(&0_u32.to_ne_bytes());
    request.extend_from_slice(payload);
    sendto(
        fd.as_raw_fd(),
        &request,
        &NetlinkAddr::new(0, 0),
        nix::sys::socket::MsgFlags::empty(),
    )?;

    let mut buffer = [0; 8192];
    loop {
        let (received, peer) = match recvfrom::<NetlinkAddr>(fd.as_raw_fd(), &mut buffer) {
            Err(nix::errno::Errno::EINTR) => continue,
            outcome => outcome?,
        };
        if peer.is_none_or(|peer| peer.pid() != 0)
            || received < 16
            || buffer[8..12] != sequence.to_ne_bytes()
        {
            continue;
        }
        if received < 20
            || u16::from_ne_bytes(buffer[4..6].try_into().unwrap()) != libc::NLMSG_ERROR as u16
            || u32::from_ne_bytes(buffer[..4].try_into().unwrap()) < 20
        {
            return Err(invalid("Unexpected kernel link acknowledgement"));
        }
        let error = i32::from_ne_bytes(buffer[16..20].try_into().unwrap());
        return if error == 0 {
            Ok(())
        } else {
            Err(io::Error::from_raw_os_error(-error))
        };
    }
}
