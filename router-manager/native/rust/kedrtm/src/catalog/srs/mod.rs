use crate::transport::profiles::invalid;
use flate2::{Decompress, FlushDecompress, Status};
use serde_json::{Map, Value, json};
use std::collections::BTreeSet;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

mod encode;

pub(super) use encode::encode;

const MAX_BODY: usize = 32 << 20;
const MAX_DEPTH: u16 = 100;
const MAX_DOMAIN_BYTES: usize = 4096;

pub fn decode(raw: &[u8]) -> io::Result<Value> {
    let [b'S', b'R', b'S', version @ 1..=4, compressed @ ..] = raw else {
        return Err(invalid("Invalid or unsupported SRS header"));
    };
    let body = inflate(compressed)?;
    let mut reader = Reader {
        data: &body,
        domain_budget: MAX_BODY,
    };
    let rules = reader.rules(0)?;
    if !reader.data.is_empty() {
        return Err(invalid("Trailing SRS predicates"));
    }
    Ok(json!({"version":version,"rules":rules}))
}

fn inflate(compressed: &[u8]) -> io::Result<Vec<u8>> {
    let mut decoder = Decompress::new(true);
    let mut output = Vec::new();
    let mut buffer = [0; 16_384];
    loop {
        let consumed = decoder.total_in() as usize;
        let status = decoder
            .decompress(&compressed[consumed..], &mut buffer, FlushDecompress::None)
            .map_err(|_| invalid("Invalid SRS compressed stream or checksum"))?;
        let written = decoder.total_out() as usize - output.len();
        if decoder.total_out() as usize > MAX_BODY {
            return Err(invalid("Oversized SRS data"));
        }
        output.extend_from_slice(&buffer[..written]);
        if status == Status::StreamEnd {
            if decoder.total_in() as usize != compressed.len() {
                return Err(invalid("Trailing data after SRS compressed stream"));
            }
            return Ok(output);
        }
        if decoder.total_in() as usize == consumed && written == 0 {
            return Err(invalid("Truncated SRS compressed stream"));
        }
    }
}

struct Reader<'a> {
    data: &'a [u8],
    domain_budget: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, length: usize) -> io::Result<&'a [u8]> {
        let (value, rest) = self
            .data
            .split_at_checked(length)
            .ok_or_else(|| invalid("Truncated SRS data"))?;
        self.data = rest;
        Ok(value)
    }

    fn byte(&mut self) -> io::Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn boolean(&mut self) -> io::Result<bool> {
        match self.byte()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(invalid("Invalid SRS boolean")),
        }
    }

    fn varint(&mut self) -> io::Result<u64> {
        let mut value = 0;
        for shift in (0..64).step_by(7) {
            let byte = self.byte()?;
            if shift == 63 && byte > 1 {
                break;
            }
            value |= u64::from(byte & 0x7f) << shift;
            if byte < 0x80 {
                return Ok(value);
            }
        }
        Err(invalid("Invalid SRS variable-length integer"))
    }

    fn count(&mut self, minimum_width: usize) -> io::Result<usize> {
        checked_count(self.varint()?, self.data.len() / minimum_width)
    }

    fn strings(&mut self) -> io::Result<Value> {
        let count = self.count(1)?;
        let mut values = Vec::new();
        for _ in 0..count {
            let len = self.count(1)?;
            let text = std::str::from_utf8(self.take(len)?)
                .map_err(|_| invalid("Invalid SRS rule string"))?;
            values.push(Value::String(text.to_owned()));
        }
        Ok(Value::Array(values))
    }

    fn words(&mut self) -> io::Result<&'a [u8]> {
        let count = self.count(8)?;
        self.take(count * 8)
    }

    fn u16_values(&mut self) -> io::Result<Value> {
        let count = self.count(2)?;
        let bytes = self.take(count * 2)?;
        Ok(Value::Array(
            bytes
                .chunks_exact(2)
                .map(|word| Value::from(u16::from_be_bytes(word.try_into().unwrap())))
                .collect(),
        ))
    }

    fn rules(&mut self, depth: u16) -> io::Result<Vec<Value>> {
        let length = self.count(3)?;
        let mut rules = Vec::new();
        for _ in 0..length {
            rules.push(self.rule(depth)?);
        }
        Ok(rules)
    }

    fn rule(&mut self, depth: u16) -> io::Result<Value> {
        if depth > MAX_DEPTH {
            return Err(invalid("SRS logical rules are nested too deeply"));
        }
        match self.byte()? {
            0 => self.default_rule(),
            1 => {
                let mode = match self.byte()? {
                    0 => "and",
                    1 => "or",
                    _ => return Err(invalid("Invalid SRS logical rule mode")),
                };
                let rules = self.rules(depth + 1)?;
                let invert = self.boolean()?;
                let mut rule = json!({"type":"logical","mode":mode,"rules":rules});
                if invert {
                    rule["invert"] = Value::Bool(true);
                }
                Ok(rule)
            }
            _ => Err(invalid("Unknown SRS rule type")),
        }
    }

    fn default_rule(&mut self) -> io::Result<Value> {
        let mut rule = Map::new();
        let mut seen = 0_u32;
        loop {
            let tag = self.byte()?;
            if tag == 255 {
                if self.boolean()? {
                    rule.insert("invert".to_owned(), Value::Bool(true));
                }
                return Ok(Value::Object(rule));
            }
            if tag >= u32::BITS as u8 || seen & (1_u32 << tag) != 0 {
                return Err(invalid("Unknown or repeated SRS field"));
            }
            seen |= 1 << tag;
            let (field, value) = match tag {
                0 => ("query_type", self.u16_values()?),
                1 => ("network", self.strings()?),
                2 => {
                    let keys = self.domain_keys()?;
                    let (exact, suffix) = unpack_domains(keys)?;
                    if !exact.is_empty() {
                        rule.insert("domain".to_owned(), json!(exact));
                    }
                    if !suffix.is_empty() {
                        rule.insert("domain_suffix".to_owned(), json!(suffix));
                    }
                    continue;
                }
                3 => ("domain_keyword", self.strings()?),
                4 => ("domain_regex", self.strings()?),
                5 => ("source_ip_cidr", self.ip_set()?),
                6 => ("ip_cidr", self.ip_set()?),
                7 => ("source_port", self.u16_values()?),
                8 => ("source_port_range", self.strings()?),
                9 => ("port", self.u16_values()?),
                10 => ("port_range", self.strings()?),
                _ => return Err(invalid("Unsupported SRS predicate on router")),
            };
            if !value.as_array().is_some_and(Vec::is_empty) {
                rule.insert(field.to_owned(), value);
            }
        }
    }

    fn domain_keys(&mut self) -> io::Result<Vec<String>> {
        if self.byte()? != 0 {
            return Err(invalid("Unknown SRS domain trie version"));
        }
        let terminals = self.words()?;
        let topology = self.words()?;
        let label_count = self.count(1)?;
        let labels = self.take(label_count)?;
        Trie::new(terminals, topology, labels)?.keys(&mut self.domain_budget)
    }

    fn ip(&mut self) -> io::Result<IpAddr> {
        match self.varint()? {
            4 => Ok(Ipv4Addr::from(<[u8; 4]>::try_from(self.take(4)?).unwrap()).into()),
            16 => Ok(Ipv6Addr::from(<[u8; 16]>::try_from(self.take(16)?).unwrap()).into()),
            _ => Err(invalid("Invalid SRS IP address width")),
        }
    }

    fn ip_set(&mut self) -> io::Result<Value> {
        if self.byte()? != 1 {
            return Err(invalid("Unknown SRS IP set version"));
        }
        let length = u64::from_be_bytes(self.take(8)?.try_into().unwrap());
        let count = checked_count(length, self.data.len() / 10)?;
        let mut prefixes = Vec::new();
        for _ in 0..count {
            let first = self.ip()?;
            let last = self.ip()?;
            append_prefixes(&mut prefixes, first, last)?;
        }
        Ok(Value::Array(prefixes))
    }
}

fn checked_count(count: u64, maximum: usize) -> io::Result<usize> {
    usize::try_from(count)
        .ok()
        .filter(|&value| value <= maximum)
        .ok_or_else(|| invalid("Invalid SRS table length"))
}

struct Trie<'a> {
    terminals: &'a [u8],
    labels: &'a [u8],
    edge_ends: Vec<u32>,
}

impl<'a> Trie<'a> {
    fn new(terminals: &'a [u8], topology: &[u8], labels: &'a [u8]) -> io::Result<Self> {
        let mut node = 0_usize;
        let mut edge = 0_usize;
        let mut edge_ends = vec![0];
        for word in topology.chunks_exact(8) {
            let mut pending = u64::from_be_bytes(word.try_into().unwrap());
            for _ in 0..64 {
                if node <= labels.len() && node > edge {
                    return Err(invalid("Disconnected SRS domain trie"));
                }
                if pending & 1 == 1 {
                    if node > edge || node > labels.len() {
                        return Err(invalid("Invalid SRS domain trie topology"));
                    }
                    node += 1;
                    edge_ends.push(edge as u32);
                } else if node <= labels.len() {
                    edge += 1;
                }
                if edge > labels.len() {
                    return Err(invalid("Invalid SRS domain trie edges"));
                }
                pending >>= 1;
            }
        }
        if node != labels.len() + 1 || edge != labels.len() {
            return Err(invalid("Incomplete SRS domain trie"));
        }
        Ok(Self {
            terminals,
            labels,
            edge_ends,
        })
    }

    fn keys(&self, budget: &mut usize) -> io::Result<Vec<String>> {
        let mut keys = Vec::new();
        let mut path = Vec::new();
        let mut stack = vec![self.children(0)];
        if bit(self.terminals, 0) {
            return Err(invalid("Empty SRS domain key"));
        }
        while let Some(edges) = stack.last_mut() {
            let Some(edge) = edges.next() else {
                stack.pop();
                path.pop();
                continue;
            };
            let node = edge + 1;
            path.push(self.labels[edge]);
            if path.len() > MAX_DOMAIN_BYTES {
                return Err(invalid("Oversized SRS domain key"));
            }
            if bit(self.terminals, node) {
                *budget = budget
                    .checked_sub(path.len())
                    .ok_or_else(|| invalid("Too many SRS domain bytes"))?;
                let reversed =
                    std::str::from_utf8(&path).map_err(|_| invalid("Invalid SRS domain key"))?;
                keys.push(reversed.chars().rev().collect());
            }
            stack.push(self.children(node));
        }
        Ok(keys)
    }

    fn children(&self, node: usize) -> std::ops::Range<usize> {
        self.edge_ends[node] as usize..self.edge_ends[node + 1] as usize
    }
}

fn bit(words: &[u8], index: usize) -> bool {
    let start = (index / 64) * 8;
    words
        .get(start..start + 8)
        .is_some_and(|word| u64::from_be_bytes(word.try_into().unwrap()) & (1 << (index % 64)) != 0)
}

fn unpack_domains(keys: Vec<String>) -> io::Result<(BTreeSet<String>, BTreeSet<String>)> {
    let mut exact = BTreeSet::new();
    let mut legacy = BTreeSet::new();
    let mut suffix = BTreeSet::new();
    for mut key in keys {
        match key.as_bytes().first() {
            Some(b'\r') => {
                key.remove(0);
                legacy.insert(key);
            }
            Some(b'\n') => {
                key.remove(0);
                suffix.insert(key);
            }
            Some(_) => {
                exact.insert(key);
            }
            None => return Err(invalid("Empty SRS domain")),
        }
    }
    for raw in legacy {
        if let Some(root) = raw.strip_prefix('.')
            && exact.remove(root)
        {
            suffix.insert(root.to_owned());
        } else {
            suffix.insert(raw);
        }
    }
    if exact.contains("") || suffix.contains("") {
        return Err(invalid("Empty SRS domain rule"));
    }
    Ok((exact, suffix))
}

fn append_prefixes(output: &mut Vec<Value>, first: IpAddr, last: IpAddr) -> io::Result<()> {
    let (mut start, end, bits) = match (first, last) {
        (IpAddr::V4(first), IpAddr::V4(last)) => {
            (u32::from(first) as u128, u32::from(last) as u128, 32)
        }
        (IpAddr::V6(first), IpAddr::V6(last)) => (u128::from(first), u128::from(last), 128),
        _ => return Err(invalid("Mixed IP address families in SRS range")),
    };
    if start > end {
        return Err(invalid("Reversed SRS IP range"));
    }
    loop {
        let remaining = end - start;
        let span = remaining
            .checked_add(1)
            .map_or(128, |span| 127 - span.leading_zeros());
        let width = bits.min(span).min(start.trailing_zeros());
        let address = if bits == 32 {
            IpAddr::V4(Ipv4Addr::from(start as u32))
        } else {
            IpAddr::V6(Ipv6Addr::from(start))
        };
        output.push(Value::String(format!("{address}/{}", bits - width)));
        let next = 1_u128
            .checked_shl(width)
            .and_then(|advance| start.checked_add(advance));
        let Some(next) = next.filter(|next| *next <= end) else {
            return Ok(());
        };
        start = next;
    }
}
