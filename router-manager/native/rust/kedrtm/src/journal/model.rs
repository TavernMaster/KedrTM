use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(default)]
pub(super) struct Tuple {
    pub network: String,
    pub source_ip: String,
    pub source_port: u16,
    pub destination_ip: String,
    pub destination_port: u16,
}

impl Tuple {
    pub fn key(&self) -> String {
        format!(
            "{}|{}|{}|{}|{}",
            self.network,
            self.source_ip,
            self.source_port,
            self.destination_ip,
            self.destination_port
        )
    }
}

#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(default)]
pub(super) struct Connection {
    #[serde(flatten)]
    pub tuple: Tuple,
    pub key: String,
    pub host: String,
    pub host_source: String,
    pub route: String,
    pub kind: String,
    pub interface: String,
    pub device: String,
    pub origin: String,
    pub chains: Vec<String>,
    pub rule: String,
    pub state: String,
    pub first_seen: f64,
    pub last_seen: f64,
    pub time_source: String,
    pub sampled: f64,
    pub upload: u64,
    pub download: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payload_upload: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payload_download: Option<u64>,
    pub upload_rate: f64,
    pub download_rate: f64,
    pub reply_packets: Option<u64>,
    pub counters_known: bool,
    pub known_route: bool,
    pub active: bool,
    pub tcp_reset: bool,
    pub handshake_unanswered: bool,
    pub failed: bool,
    pub failure_code: String,
    pub failure_reason: String,
    pub dns_names: Vec<String>,
    pub collection_tags: Vec<String>,
    pub collection_candidates: Vec<String>,
    pub collection_names: Vec<String>,
    pub collection: String,
    pub collection_status: String,
}

#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(default)]
pub(super) struct Dns {
    pub key: String,
    pub time: f64,
    pub source_ip: String,
    pub device: String,
    pub host: String,
    pub qtype: String,
    pub resolver: String,
    pub status: String,
    pub answers: Vec<String>,
    pub latency: Option<f64>,
}

#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(default)]
pub(super) struct Health {
    pub started: f64,
    pub sampled: f64,
    pub api: bool,
    pub conntrack: bool,
    pub capture: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub telegram_api: Option<bool>,
    pub backend: String,
    pub error: String,
}

pub(super) fn now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64()
}
