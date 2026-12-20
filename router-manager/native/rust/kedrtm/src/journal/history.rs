use super::{
    clash::{Routing, Sample},
    input::Packet,
    model::{Connection, Dns, Health, Tuple, now},
    query::{Options, RETENTION},
};
use crate::{catalog::storage, policy};
use hickory_proto::op::{Message, MessageType};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, VecDeque};
use std::io;
use std::net::IpAddr;
use std::path::Path;

const FLOWS: usize = 6000;
const DNS_ROWS: usize = 4000;
const METADATA: usize = 12000;
const HISTORY_SIZE: u64 = 24 << 20;
const METADATA_RETENTION: f64 = 1800.0;

pub(super) enum Telemetry<'a> {
    Native(io::Result<Option<Vec<Connection>>>),
    Clash(&'a Routing, Sample),
}

type FlowBase = (String, String, u16, u16);

fn flow_base(tuple: &Tuple) -> FlowBase {
    (
        tuple.network.clone(),
        tuple.source_ip.clone(),
        tuple.source_port,
        tuple.destination_port,
    )
}

#[derive(Default)]
pub(super) struct History {
    pub names: BTreeMap<String, String>,
    pub health: Health,
    rows: BTreeMap<String, Connection>,
    dns: BTreeMap<String, Dns>,
    order: VecDeque<String>,
    tcp: BTreeMap<String, Tcp>,
    pending: BTreeMap<DnsKey, String>,
    hosts: BTreeMap<(String, String), BTreeMap<String, f64>>,
}

#[derive(Clone, Default)]
struct Tcp {
    tuple: Tuple,
    first: f64,
    last: f64,
    syn: bool,
    ack: bool,
    reset: bool,
    fin: bool,
    name: String,
}

#[derive(Eq, Ord, PartialEq, PartialOrd)]
struct DnsKey {
    client: String,
    resolver: String,
    network: String,
    port: u16,
    id: u16,
    question: String,
    qtype: u16,
}

#[derive(Default, Deserialize, Serialize)]
#[serde(default)]
struct Snapshot {
    #[serde(alias = "Created")]
    created: f64,
    #[serde(alias = "Rows")]
    rows: Vec<Connection>,
    #[serde(alias = "DNS")]
    dns: Vec<Dns>,
}

impl History {
    pub fn restore(path: &Path, legacy: bool) -> io::Result<Self> {
        let data = match policy::read_regular(path, HISTORY_SIZE) {
            Ok(data) => data,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(error) => return Err(error),
        };
        let value: Snapshot = serde_json::from_slice(&data)?;
        let time = now();
        let mut result = Self::default();
        if value.created > time + 5.0
            || time - value.created >= if legacy { 120.0 } else { RETENTION }
        {
            return Ok(result);
        }
        for mut row in value.rows.into_iter().take(FLOWS) {
            if !row.key.is_empty() && row.last_seen >= time - RETENTION {
                if row.origin == "sing-box" {
                    row.origin = "previous_core".to_owned();
                }
                if row.time_source == "sing-box" {
                    row.time_source = "previous_core".to_owned();
                }
                row.active = false;
                row.upload_rate = 0.0;
                row.download_rate = 0.0;
                result.rows.insert(row.key.clone(), row);
            }
        }
        for row in value
            .dns
            .into_iter()
            .filter(|row| row.time >= time - RETENTION)
            .take(DNS_ROWS)
        {
            if !row.key.is_empty() {
                result.put_dns(row);
            }
        }
        Ok(result)
    }

    pub fn persist(&self, path: &Path) -> io::Result<()> {
        let snapshot = Snapshot {
            created: now(),
            rows: self.rows.values().cloned().collect(),
            dns: self
                .order
                .iter()
                .filter_map(|key| self.dns.get(key).cloned())
                .collect(),
        };
        let bytes = serde_json::to_vec(&snapshot)?;
        if bytes.len() as u64 > HISTORY_SIZE {
            return Err(io::Error::other("Journal history is too large"));
        }
        storage::write(path, &bytes)
    }

    pub fn merge_previous(&mut self, previous: Self) {
        for (key, row) in previous.rows {
            self.rows.entry(key).or_insert(row);
        }
        for (key, row) in previous.dns {
            self.dns.entry(key).or_insert(row);
        }
        let mut dns = self
            .dns
            .values()
            .map(|row| (row.time, row.key.clone()))
            .collect::<Vec<_>>();
        dns.sort_unstable_by(|(a, x), (b, y)| a.total_cmp(b).then_with(|| x.cmp(y)));
        let surplus = dns.len().saturating_sub(DNS_ROWS);
        for (_, key) in &dns[..surplus] {
            self.dns.remove(key);
        }
        self.order = dns.into_iter().skip(surplus).map(|(_, key)| key).collect();
        self.trim_connections(now());
    }

    pub fn nonempty(&self) -> bool {
        !self.rows.is_empty() || !self.dns.is_empty()
    }

    pub fn query(&self, options: &Options, inventory: Option<&super::Inventory>) -> Value {
        options.response(
            self.rows.values(),
            self.dns.values(),
            self.names.values(),
            &self.health,
            inventory,
            now(),
        )
    }

    fn name(&self, ip: &str) -> String {
        self.names
            .get(ip)
            .map_or_else(|| ip.to_owned(), Clone::clone)
    }

    pub fn packet(&mut self, time: f64, packet: Packet, eligible: impl Fn(&str) -> bool) {
        let tuple = packet.connection;
        if let Some(message) = packet.dns {
            self.process_dns(time, &tuple, &message, &eligible);
        }
        if tuple.network != "tcp" {
            return;
        }
        let source = eligible(&tuple.source_ip);
        let destination = eligible(&tuple.destination_ip);
        if !source && !destination {
            return;
        }
        let reverse = Tuple {
            source_ip: tuple.destination_ip.clone(),
            source_port: tuple.destination_port,
            destination_ip: tuple.source_ip.clone(),
            destination_port: tuple.source_port,
            network: tuple.network.clone(),
        };
        let outgoing = source && (!destination || !self.tcp.contains_key(&reverse.key()));
        let tuple = if outgoing { tuple } else { reverse };
        let key = tuple.key();
        if !self.tcp.contains_key(&key) && self.tcp.len() >= METADATA {
            return;
        }
        let row = self.tcp.entry(key).or_insert_with(|| Tcp {
            first: time,
            tuple,
            ..Tcp::default()
        });
        row.last = time;
        row.syn |= packet.flags & 0x02 != 0 && packet.flags & 0x10 == 0 && outgoing;
        row.ack |= packet.flags & 0x12 == 0x12;
        row.reset |= packet.flags & 0x04 != 0;
        row.fin |= packet.flags & 0x01 != 0;
        if let Some(name) = packet.sni.filter(|_| outgoing) {
            row.name = name;
        }
    }

    fn process_dns(
        &mut self,
        time: f64,
        tuple: &Tuple,
        message: &Message,
        eligible: &impl Fn(&str) -> bool,
    ) {
        let [question] = message.queries() else {
            return;
        };
        let reply = message.message_type() == MessageType::Response;
        let (client, port, resolver) = if reply {
            (
                &tuple.destination_ip,
                tuple.destination_port,
                &tuple.source_ip,
            )
        } else {
            (&tuple.source_ip, tuple.source_port, &tuple.destination_ip)
        };
        if !eligible(client) {
            return;
        }
        let domain = question
            .name()
            .to_ascii()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if domain.is_empty() {
            return;
        }
        let key = DnsKey {
            client: client.clone(),
            resolver: resolver.clone(),
            network: tuple.network.clone(),
            port,
            id: message.id(),
            question: domain.clone(),
            qtype: question.query_type().into(),
        };
        if !reply {
            let entry = format!("{time:.6}|{client}|{}|{}", message.id(), tuple.network);
            if self.pending.len() >= DNS_ROWS {
                self.pending.retain(|_, value| self.dns.contains_key(value));
            }
            if self.pending.len() < DNS_ROWS {
                self.pending.insert(key, entry.clone());
            }
            let qtype = match u16::from(question.query_type()) {
                1 => "A".to_owned(),
                28 => "AAAA".to_owned(),
                65 => "HTTPS".to_owned(),
                12 => "PTR".to_owned(),
                value => value.to_string(),
            };
            self.put_dns(Dns {
                key: entry,
                time,
                source_ip: client.clone(),
                device: self.name(client),
                host: domain,
                qtype,
                resolver: resolver.clone(),
                status: "Ожидание".to_owned(),
                ..Dns::default()
            });
            return;
        }
        let answers = crate::runtime::dns_addresses(message);
        if let Some(entry) = self
            .pending
            .remove(&key)
            .and_then(|entry| self.dns.get_mut(&entry))
        {
            entry.status = match u16::from(message.response_code()) {
                0 => "OK".to_owned(),
                2 => "SERVFAIL".to_owned(),
                3 => "NXDOMAIN".to_owned(),
                5 => "REFUSED".to_owned(),
                code => code.to_string(),
            };
            entry.latency = Some(((time - entry.time).max(0.0) * 10_000.0).round() / 10.0);
            entry.answers = answers.iter().map(|(ip, _)| ip.to_string()).collect();
        }
        for (ip, ttl) in answers {
            let pair = (client.clone(), ip.to_string());
            if self.hosts.len() >= METADATA && !self.hosts.contains_key(&pair) {
                continue;
            }
            let names = self.hosts.entry(pair).or_default();
            if names.len() < 12 || names.contains_key(&domain) {
                names.insert(domain.clone(), time + f64::from(ttl.clamp(30, 1800)));
            }
        }
    }

    fn put_dns(&mut self, row: Dns) {
        let key = row.key.clone();
        if self.dns.insert(key.clone(), row).is_none() {
            self.order.push_back(key);
        }
        while self.dns.len() > DNS_ROWS {
            if let Some(key) = self.order.pop_front() {
                self.dns.remove(&key);
            }
        }
    }

    pub fn merge(
        &mut self,
        time: f64,
        kernel: io::Result<Vec<Connection>>,
        telemetry: Telemetry<'_>,
    ) {
        self.health.sampled = time;
        self.health.conntrack = kernel.is_ok();
        let (routing, mut api_rows, native_available) = match telemetry {
            Telemetry::Native(core) => {
                self.health.api = matches!(&core, Ok(Some(_)));
                self.health.backend = "kedrtm".into();
                self.health.telegram_api = None;
                self.health.error = if kernel.is_err() {
                    "Не удалось прочитать таблицу соединений ядра"
                } else if core.is_err() {
                    "Не удалось прочитать данные активного поколения KedrTM"
                } else {
                    ""
                }
                .into();
                let available = core.is_ok();
                (
                    None,
                    core.unwrap_or_default().unwrap_or_default(),
                    available,
                )
            }
            Telemetry::Clash(routing, sample) => {
                self.health.api = sample.api;
                self.health.backend = if routing.own { "kedrtm" } else { "legacy" }.into();
                self.health.telegram_api = sample.telegram;
                self.health.error = if !sample.api {
                    "Telemetry API unavailable"
                } else if kernel.is_err() {
                    "Conntrack unavailable"
                } else {
                    ""
                }
                .into();
                (Some(routing), sample.rows, false)
            }
        };
        let kernel_available = kernel.is_ok();
        let mut fresh = BTreeMap::new();
        let mut bases = BTreeMap::<FlowBase, Vec<String>>::new();
        for mut row in kernel.unwrap_or_default() {
            if let Some(routing) = routing {
                let (route, kind) = routing.kernel(&row.tuple);
                row.route = route.into();
                row.kind = kind.into();
                row.interface = kernel_interface(kind).into();
                row.active &= !matches!(
                    row.state.as_str(),
                    "TIME_WAIT" | "CLOSE" | "CLOSE_WAIT" | "LAST_ACK"
                );
                row.last_seen = time;
                if let Some(previous) = self
                    .rows
                    .get(&row.key)
                    .filter(|previous| previous.active && previous.known_route)
                {
                    row.route.clone_from(&previous.route);
                    row.kind.clone_from(&previous.kind);
                    row.interface.clone_from(&previous.interface);
                    row.chains.clone_from(&previous.chains);
                    row.rule.clone_from(&previous.rule);
                    row.host.clone_from(&previous.host);
                    row.host_source.clone_from(&previous.host_source);
                    row.first_seen = previous.first_seen;
                    row.time_source.clone_from(&previous.time_source);
                    row.payload_upload = previous.payload_upload;
                    row.payload_download = previous.payload_download;
                    row.collection.clone_from(&previous.collection);
                    row.collection_status
                        .clone_from(&previous.collection_status);
                    row.collection_tags.clone_from(&previous.collection_tags);
                    row.collection_names.clone_from(&previous.collection_names);
                    row.collection_candidates
                        .clone_from(&previous.collection_candidates);
                    row.known_route = true;
                }
                bases
                    .entry(flow_base(&row.tuple))
                    .or_default()
                    .push(row.key.clone());
            } else {
                let destination = row.tuple.destination_ip.parse::<IpAddr>().ok();
                (row.route, row.kind) = match destination {
                    Some(address) if is_local(address) => ("LAN".to_owned(), "lan".to_owned()),
                    Some(_) if self.health.api || !native_available => {
                        (String::new(), "unknown".to_owned())
                    }
                    _ => ("DIRECT".to_owned(), "direct".to_owned()),
                };
            }
            fresh.insert(row.key.clone(), row);
        }
        for (key, event) in &self.tcp {
            if fresh.len() >= FLOWS
                || fresh.contains_key(key)
                || self.rows.get(key).is_some_and(|row| row.origin != "packet")
                || time - event.last > 30.0
                || !(event.syn || event.reset)
            {
                continue;
            }
            let (route, kind) =
                routing.map_or(("", "unknown"), |routing| routing.kernel(&event.tuple));
            fresh.insert(
                key.clone(),
                Connection {
                    key: key.clone(),
                    tuple: event.tuple.clone(),
                    route: route.into(),
                    kind: kind.into(),
                    interface: kernel_interface(kind).into(),
                    origin: "packet".to_owned(),
                    first_seen: event.first,
                    last_seen: event.last,
                    state: if event.fin || event.reset {
                        "CLOSED"
                    } else {
                        "SYN_SENT"
                    }
                    .to_owned(),
                    active: !event.fin && !event.reset,
                    ..Connection::default()
                },
            );
        }
        if routing.is_some() {
            for row in &mut api_rows {
                if let Some(keys) = bases.get(&flow_base(&row.tuple))
                    && let Some(key) = self.match_clash(&fresh, keys, row, time)
                    && let Some(kernel) = fresh.get(key)
                {
                    row.key.clone_from(&kernel.key);
                    row.reply_packets = kernel.reply_packets;
                    if row.tuple.destination_ip.is_empty() {
                        row.tuple
                            .destination_ip
                            .clone_from(&kernel.tuple.destination_ip);
                    }
                }
            }
        }
        fresh.extend(api_rows.into_iter().map(|row| (row.key.clone(), row)));
        for (key, mut row) in fresh {
            self.enrich(&mut row, time);
            if let Some(routing) = routing
                && row.collection_status.is_empty()
            {
                routing.catalogs.annotate(&mut row);
            }
            self.rows.insert(key, row);
        }
        for row in self.rows.values_mut() {
            let may_close = if routing.is_some() {
                kernel_available && self.health.api
            } else {
                row.origin == "kedrtm" && native_available
                    || row.origin == "conntrack" && kernel_available
                    || row.origin == "packet" && row.last_seen < time - 15.0
            };
            if row.active && row.sampled < time && may_close {
                row.active = false;
                row.state = "CLOSED".to_owned();
                row.download_rate = 0.0;
                row.upload_rate = 0.0;
                classify(row, time);
            }
        }
        self.trim_connections(time);
        self.dns.retain(|_, row| row.time >= time - RETENTION);
        self.order.retain(|key| self.dns.contains_key(key));
        self.pending.retain(|_, value| {
            self.dns
                .get(value)
                .is_some_and(|row| time - row.time <= 15.0)
        });
        self.tcp
            .retain(|_, row| time - row.last < METADATA_RETENTION);
        self.hosts.retain(|_, rows| {
            rows.retain(|_, until| *until > time);
            !rows.is_empty()
        });
    }

    fn match_clash<'a>(
        &self,
        fresh: &BTreeMap<String, Connection>,
        keys: &'a [String],
        row: &Connection,
        time: f64,
    ) -> Option<&'a str> {
        if let [key] = keys {
            return Some(key);
        }
        let mut exact = keys.iter().filter(|key| {
            fresh
                .get(*key)
                .is_some_and(|candidate| candidate.tuple.destination_ip == row.tuple.destination_ip)
        });
        if let Some(key) = exact.next() {
            return exact.next().is_none().then_some(key);
        }
        if row.host.is_empty() {
            return None;
        }
        let mut aliases = keys.iter().filter(|key| {
            self.tcp
                .get(*key)
                .is_some_and(|event| event.name == row.host)
                || fresh.get(*key).is_some_and(|candidate| {
                    self.hosts
                        .get(&(
                            candidate.tuple.source_ip.clone(),
                            candidate.tuple.destination_ip.clone(),
                        ))
                        .and_then(|names| names.get(&row.host))
                        .is_some_and(|until| *until > time)
                })
        });
        let key = aliases.next()?;
        aliases.next().is_none().then_some(key)
    }

    fn trim_connections(&mut self, time: f64) {
        self.rows.retain(|_, row| row.last_seen >= time - RETENTION);
        if self.rows.len() > FLOWS {
            let mut latest = self
                .rows
                .values()
                .map(|row| (row.key.clone(), row.last_seen))
                .collect::<Vec<_>>();
            latest.sort_by(|(_, a), (_, b)| b.total_cmp(a));
            for (key, _) in latest.into_iter().skip(FLOWS) {
                self.rows.remove(&key);
            }
        }
    }

    fn enrich(&self, row: &mut Connection, time: f64) {
        let event = self.tcp.get(&row.key);
        let previous = self.rows.get(&row.key);
        row.device = self.name(&row.tuple.source_ip);
        row.sampled = time;
        if row.first_seen == 0.0 {
            row.first_seen = previous
                .map(|row| row.first_seen)
                .or_else(|| event.map(|event| event.first))
                .unwrap_or(time);
            row.time_source = "observed".to_owned();
        }
        if row.active && row.origin != "packet" {
            row.last_seen = time;
        }
        if let Some(event) = event.filter(|event| event.last >= row.first_seen - 1.0) {
            if row.host.is_empty() && !event.name.is_empty() {
                row.host = event.name.clone();
                row.host_source = "tls_sni".to_owned();
            }
            row.tcp_reset |= event.reset;
            row.handshake_unanswered |= event.syn && !event.ack;
        }
        if let Some(previous) = previous.filter(|old| old.origin == row.origin && row.active) {
            let age = time - previous.sampled;
            if age > 0.0 {
                row.upload_rate = row.upload.saturating_sub(previous.upload) as f64 / age;
                row.download_rate = row.download.saturating_sub(previous.download) as f64 / age;
            }
        }
        if let Some(names) = self.hosts.get(&(
            row.tuple.source_ip.clone(),
            row.tuple.destination_ip.clone(),
        )) {
            row.dns_names = names
                .iter()
                .filter(|(_, until)| **until > time)
                .map(|(name, _)| name.clone())
                .collect();
        }
        classify(row, time);
    }
}

fn kernel_interface(kind: &str) -> &'static str {
    match kind {
        "lan" => "br-lan",
        "direct" | "zapret" => "wan",
        _ => "",
    }
}

fn classify(row: &mut Connection, time: f64) {
    let error = if row.tcp_reset {
        Some(("tcp_reset", "TCP-сброс (RST)"))
    } else if row.active && time - row.first_seen < 15.0 || row.state == "REJECTED" {
        None
    } else if row.known_route
        && row.payload_upload.unwrap_or(row.upload) > 0
        && row.payload_download.unwrap_or(row.download) == 0
    {
        Some(("empty_response", "Нет входящих данных"))
    } else if matches!(row.state.as_str(), "SYN_SENT" | "SYN_RECV") || row.handshake_unanswered {
        Some((
            "handshake_timeout",
            "TCP не получил ответа при установлении соединения",
        ))
    } else if row.reply_packets == Some(0) && row.upload != 0 {
        Some(("no_response", "Нет ответных пакетов"))
    } else {
        None
    };
    if let Some((code, reason)) = error {
        row.failed = true;
        row.failure_code = code.to_owned();
        row.failure_reason = reason.to_owned();
    }
}

fn is_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_unspecified()
                || ip.is_multicast()
        }
        IpAddr::V6(ip) => {
            ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_unique_local()
                || ip.is_unicast_link_local()
                || ip.is_multicast()
        }
    }
}
