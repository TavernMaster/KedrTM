use super::answers;
use hickory_proto::op::Message;
use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

const CAPACITY: usize = 1024;

struct Binding {
    domain: Arc<str>,
    expires: Instant,
    used: Instant,
}

#[derive(Default)]
pub(super) struct ReverseMap(Mutex<HashMap<IpAddr, Binding>>);

impl ReverseMap {
    pub fn remember(&self, message: &Message, epoch: Instant) {
        let Some(question) = message.queries().first() else {
            return;
        };
        let name = question
            .name()
            .to_ascii()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if name.is_empty() {
            return;
        }
        let records = answers::records(message);
        if records.is_empty() {
            return;
        }
        let name = Arc::<str>::from(name);
        let now = Instant::now();
        let mut map = self.0.lock().unwrap();
        for (address, ttl) in records {
            let expires = epoch.checked_add(Duration::from_secs(u64::from(ttl)));
            let Some(expires) = expires.filter(|&expiry| expiry > now) else {
                map.remove(&address);
                continue;
            };
            if map.len() >= CAPACITY && !map.contains_key(&address) {
                map.retain(|_, entry| entry.expires > now);
                if map.len() >= CAPACITY
                    && let Some(oldest) = map
                        .iter()
                        .min_by_key(|(_, entry)| entry.used)
                        .map(|(&address, _)| address)
                {
                    map.remove(&oldest);
                }
            }
            map.insert(
                address,
                Binding {
                    domain: name.clone(),
                    expires,
                    used: now,
                },
            );
        }
    }

    pub fn domain(&self, address: IpAddr) -> Option<Arc<str>> {
        let mut map = self.0.lock().unwrap();
        let address = address.to_canonical();
        let now = Instant::now();
        let binding = map.get_mut(&address)?;
        if binding.expires <= now {
            map.remove(&address);
            return None;
        }
        binding.used = now;
        Some(binding.domain.clone())
    }
}
