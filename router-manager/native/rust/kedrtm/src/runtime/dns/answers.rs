use hickory_proto::{
    op::{Message, ResponseCode},
    rr::{DNSClass, Name, RData, RecordType},
};
use std::{
    collections::{HashMap, HashSet},
    io,
    net::{IpAddr, Ipv4Addr},
};

struct Alias<'a> {
    target: &'a Name,
    ttl: u32,
    conflicted: bool,
}

pub(crate) fn records(message: &Message) -> Vec<(IpAddr, u32)> {
    let [question] = message.queries() else {
        return Vec::new();
    };
    if question.query_class() != DNSClass::IN
        || !matches!(question.query_type(), RecordType::A | RecordType::AAAA)
        || message.response_code() != ResponseCode::NoError
        || message.truncated()
    {
        return Vec::new();
    }
    let mut aliases = HashMap::<&Name, Alias>::new();
    for record in message.answers() {
        if let RData::CNAME(target) = record.data()
            && record.dns_class() == DNSClass::IN
        {
            aliases
                .entry(record.name())
                .and_modify(|old| {
                    old.conflicted |= old.target != &target.0;
                    old.ttl = old.ttl.min(record.ttl());
                })
                .or_insert(Alias {
                    target: &target.0,
                    ttl: record.ttl(),
                    conflicted: false,
                });
        }
    }
    let mut owner = question.name();
    let mut seen = HashSet::new();
    let mut ttl = u32::MAX;
    while let Some(alias) = aliases.get(owner) {
        if alias.conflicted || !seen.insert(owner) {
            return Vec::new();
        }
        ttl = ttl.min(alias.ttl);
        owner = alias.target;
    }
    let mut addresses = Vec::<(IpAddr, u32)>::new();
    let mut positions = HashMap::<IpAddr, usize>::new();
    for record in message.answers() {
        if record.name() == owner
            && record.dns_class() == DNSClass::IN
            && record.record_type() == question.query_type()
            && let Some(address) = record.data().ip_addr()
        {
            let expires = ttl.min(record.ttl());
            let address = address.to_canonical();
            if let Some(&index) = positions.get(&address) {
                addresses[index].1 = addresses[index].1.min(expires);
            } else {
                positions.insert(address, addresses.len());
                addresses.push((address, expires));
            }
        }
    }
    addresses
}

pub(super) fn ipv4(message: &Message) -> io::Result<Vec<Ipv4Addr>> {
    let addresses = records(message)
        .into_iter()
        .filter_map(|(address, _)| match address {
            IpAddr::V4(address) => Some(address),
            IpAddr::V6(_) => None,
        })
        .collect::<Vec<_>>();
    if addresses.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "DNS answer contains no IPv4 addresses",
        ));
    }
    Ok(addresses)
}
