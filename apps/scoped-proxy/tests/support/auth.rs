use ring::signature::{Ed25519KeyPair, KeyPair};
use time::OffsetDateTime;

pub const CLIENT_SEED: [u8; 32] = [0x11; 32];

pub fn bindings(entries: &[(&str, [u8; 32])]) -> String {
    serde_json::Value::Array(
        entries
            .iter()
            .map(|(engagement, seed)| {
                let key = Ed25519KeyPair::from_seed_unchecked(seed).unwrap();
                serde_json::json!({
                    "engagement_id": engagement,
                    "ed25519_public_key": hex(key.public_key().as_ref())
                })
            })
            .collect(),
    )
    .to_string()
}

pub fn capability(engagement: &str, seed: [u8; 32]) -> String {
    let expiration = OffsetDateTime::now_utc().unix_timestamp() + 240;
    let message = format!("redops-scoped-proxy-capability-v1\n{engagement}\n{expiration}");
    let key = Ed25519KeyPair::from_seed_unchecked(&seed).unwrap();
    format!(
        "{expiration}.{}",
        hex(key.sign(message.as_bytes()).as_ref())
    )
}

#[allow(dead_code)]
pub fn header(engagement: &str) -> String {
    format!(
        "Proxy-Authorization: RedOps-Ed25519 {}\r\n",
        capability(engagement, CLIENT_SEED)
    )
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut encoded = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(encoded, "{byte:02x}").unwrap();
    }
    encoded
}
