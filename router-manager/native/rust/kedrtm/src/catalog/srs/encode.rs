use super::{MAX_BODY, MAX_DEPTH, MAX_DOMAIN_BYTES};
use crate::catalog::editor::{parse_prefix, selector_values};
use crate::routing;
use crate::transport::profiles::invalid;
use flate2::{Compression, write::ZlibEncoder};
use serde_json::Value;
use std::collections::BTreeSet;
use std::io::{self, Write};
use std::net::IpAddr;

pub(in crate::catalog) fn encode(document: &Value) -> io::Result<Vec<u8>> {
    let version = document["version"]
        .as_u64()
        .filter(|version| (1..=4).contains(version))
        .ok_or_else(|| invalid("Invalid SRS source version"))? as u8;
    let mut writer = Writer {
        bytes: Vec::new(),
        version,
    };
    writer.rules(&document["rules"], 0)?;
    let mut compressor = ZlibEncoder::new(vec![b'S', b'R', b'S', version], Compression::best());
    compressor.write_all(&writer.bytes)?;
    let binary = compressor.finish()?;
    if binary.len() as u64 > crate::catalog::BINARY_LIMIT {
        return Err(invalid("Compiled catalog is too large"));
    }
    Ok(binary)
}

struct Writer {
    bytes: Vec<u8>,
    version: u8,
}

impl Writer {
    fn push(&mut self, bytes: &[u8]) -> io::Result<()> {
        if bytes.len() > MAX_BODY - self.bytes.len() {
            return Err(invalid("Oversized SRS data"));
        }
        self.bytes.extend_from_slice(bytes);
        Ok(())
    }

    fn varint(&mut self, mut value: usize) -> io::Result<()> {
        while value >= 0x80 {
            self.push(&[(value as u8) | 0x80])?;
            value >>= 7;
        }
        self.push(&[value as u8])
    }

    fn word_table(&mut self, values: &[u64]) -> io::Result<()> {
        self.varint(values.len())?;
        for &value in values {
            self.push(&value.to_be_bytes())?;
        }
        Ok(())
    }

    fn rules(&mut self, children: &Value, depth: u16) -> io::Result<()> {
        let rules = children
            .as_array()
            .filter(|_| depth <= MAX_DEPTH)
            .ok_or_else(|| invalid("Invalid SRS rule tree"))?;
        self.varint(rules.len())?;
        for rule in rules {
            self.rule(rule, depth)?;
        }
        Ok(())
    }

    fn rule(&mut self, rule: &Value, depth: u16) -> io::Result<()> {
        let invert = u8::from(rule["invert"] == true);
        if rule["type"] == "logical" {
            let mode = match rule["mode"].as_str() {
                Some("and") => 0,
                Some("or") => 1,
                _ => return Err(invalid("Invalid SRS logical rule mode")),
            };
            self.push(&[1, mode])?;
            self.rules(&rule["rules"], depth + 1)?;
            return self.push(&[invert]);
        }
        self.push(&[0])?;
        self.numbers(0, &rule["query_type"], routing::query_type)?;
        self.strings(1, &rule["network"])?;
        self.domains(&rule["domain"], &rule["domain_suffix"])?;
        self.strings(3, &rule["domain_keyword"])?;
        self.strings(4, &rule["domain_regex"])?;
        self.ip_set(5, &rule["source_ip_cidr"])?;
        self.ip_set(6, &rule["ip_cidr"])?;
        self.numbers(7, &rule["source_port"], port)?;
        self.strings(8, &rule["source_port_range"])?;
        self.numbers(9, &rule["port"], port)?;
        self.strings(10, &rule["port_range"])?;
        self.push(&[255, invert])
    }

    fn strings(&mut self, tag: u8, value: &Value) -> io::Result<()> {
        let values = strings(value)?;
        if !values.is_empty() {
            self.push(&[tag])?;
            self.varint(values.len())?;
            for value in values {
                self.varint(value.len())?;
                self.push(value.as_bytes())?;
            }
        }
        Ok(())
    }

    fn numbers(
        &mut self,
        tag: u8,
        value: &Value,
        parse: fn(&Value) -> Result<u16, &'static str>,
    ) -> io::Result<()> {
        let items = match value {
            Value::Null => &[][..],
            Value::Array(values) => values.as_slice(),
            item => std::slice::from_ref(item),
        };
        if !items.is_empty() {
            self.push(&[tag])?;
            self.varint(items.len())?;
            for item in items {
                self.push(&parse(item).map_err(invalid)?.to_be_bytes())?;
            }
        }
        Ok(())
    }

    fn domains(&mut self, exact: &Value, suffix: &Value) -> io::Result<()> {
        let exact = strings(exact)?;
        let suffix = strings(suffix)?;
        if exact.is_empty() && suffix.is_empty() {
            return Ok(());
        }
        let mut names = BTreeSet::new();
        let mut keys = BTreeSet::new();
        for name in suffix {
            check_domain(name)?;
            if !names.insert(name.to_owned()) {
                continue;
            }
            let reversed = name.chars().rev().collect::<String>();
            if name.starts_with('.') {
                keys.insert(format!("{reversed}\r"));
            } else if self.version == 1 {
                keys.insert(reversed.clone());
                if names.insert(format!(".{name}")) {
                    keys.insert(format!("{reversed}.\r"));
                }
            } else {
                keys.insert(format!("{reversed}\n"));
            }
        }
        for name in exact {
            check_domain(name)?;
            if names.insert(name.to_owned()) {
                keys.insert(name.chars().rev().collect());
            }
        }
        self.push(&[2, 0])?;
        self.trie(&keys.into_iter().collect::<Vec<_>>())
    }

    fn trie(&mut self, keys: &[String]) -> io::Result<()> {
        let mut queue = vec![(0, keys.len(), 0)];
        let mut terminals = Vec::<u64>::new();
        let mut topology = Vec::<u64>::new();
        let mut labels = Vec::new();
        let mut bit = 0;
        let mut node = 0;
        while node < queue.len() {
            let (mut first, end, depth) = queue[node];
            if keys[first].len() == depth {
                set_bit(&mut terminals, node);
                first += 1;
            }
            while first < end {
                let label = keys[first].as_bytes()[depth];
                let start = first;
                while first < end && keys[first].as_bytes()[depth] == label {
                    first += 1;
                }
                labels.push(label);
                queue.push((start, first, depth + 1));
                bit += 1;
                if bit > MAX_BODY || depth >= MAX_DOMAIN_BYTES {
                    return Err(invalid("Oversized SRS domain trie"));
                }
            }
            set_bit(&mut topology, bit);
            bit += 1;
            node += 1;
        }
        self.word_table(&terminals)?;
        self.word_table(&topology)?;
        self.varint(labels.len())?;
        self.push(&labels)
    }

    fn ip_set(&mut self, tag: u8, value: &Value) -> io::Result<()> {
        let mut ranges = strings(value)?
            .into_iter()
            .map(address_range)
            .collect::<io::Result<Vec<_>>>()?;
        if ranges.is_empty() {
            return Ok(());
        }
        ranges.sort_unstable();
        let mut merged: Vec<(u8, u128, u128)> = Vec::new();
        for (width, first, last) in ranges {
            if let Some(current) = merged.last_mut()
                && width == current.0
                && first <= current.2.saturating_add(1)
            {
                current.2 = current.2.max(last);
            } else {
                merged.push((width, first, last));
            }
        }
        self.push(&[tag, 1])?;
        self.push(&(merged.len() as u64).to_be_bytes())?;
        for (width, first, last) in merged {
            for address in [first, last] {
                self.push(&[width])?;
                self.push(&address.to_be_bytes()[16 - usize::from(width)..])?;
            }
        }
        Ok(())
    }
}

fn strings(value: &Value) -> io::Result<Vec<&str>> {
    if value.is_null() {
        return Ok(Vec::new());
    }
    selector_values(value).ok_or_else(|| invalid("Invalid SRS rule string"))
}

fn port(value: &Value) -> Result<u16, &'static str> {
    value
        .as_u64()
        .and_then(|number| u16::try_from(number).ok())
        .ok_or("Invalid SRS port")
}

fn check_domain(name: &str) -> io::Result<()> {
    if name.is_empty() || name.len() >= MAX_DOMAIN_BYTES || name.contains(['\r', '\n', '\0']) {
        return Err(invalid("Invalid SRS domain key"));
    }
    Ok(())
}

fn set_bit(words: &mut Vec<u64>, bit: usize) {
    if words.len() <= bit / 64 {
        words.resize(bit / 64 + 1, 0);
    }
    words[bit / 64] |= 1 << (bit % 64);
}

fn address_range(value: &str) -> io::Result<(u8, u128, u128)> {
    let (address, bits) = parse_prefix(value).ok_or_else(|| invalid("Invalid SRS IP prefix"))?;
    let (width, first) = match address {
        IpAddr::V4(ip) => (4, u128::from(u32::from(ip))),
        IpAddr::V6(ip) => (16, u128::from(ip)),
    };
    let host_bits = u128::MAX
        .checked_shr(u32::from(128 - (width * 8 - bits)))
        .unwrap_or(0);
    Ok((width, first, first | host_bits))
}
