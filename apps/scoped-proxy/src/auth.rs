use std::{collections::HashMap, env, sync::Arc};

use hyper::{HeaderMap, header};
use ring::signature::{ED25519, UnparsedPublicKey};
use serde::Deserialize;
use time::OffsetDateTime;
use uuid::Uuid;

const AUTH_SCHEME: &str = "RedOps-Ed25519";
const MAX_AGE_SECONDS: i64 = 300;
pub const CHALLENGE: &str = "RedOps-Ed25519 realm=\"scoped-proxy\", max-age=300";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ClientBinding {
    engagement_id: String,
    ed25519_public_key: String,
}

/// Verifies a short-lived caller capability against operator-provisioned,
/// engagement-specific workload public keys.
#[derive(Clone)]
pub struct ClientAuthorizer {
    keys: Arc<HashMap<Uuid, [u8; 32]>>,
}

impl ClientAuthorizer {
    pub fn from_environment() -> Result<Self, &'static str> {
        let document = env::var("SCOPED_PROXY_CLIENT_PUBLIC_KEYS")
            .map_err(|_| "missing client authorization configuration")?;
        Self::from_json(&document)
    }

    fn from_json(document: &str) -> Result<Self, &'static str> {
        let bindings: Vec<ClientBinding> = serde_json::from_str(document)
            .map_err(|_| "invalid client authorization configuration")?;
        if bindings.is_empty() {
            return Err("empty client authorization configuration");
        }
        let mut keys = HashMap::with_capacity(bindings.len());
        for binding in bindings {
            let id = Uuid::parse_str(&binding.engagement_id)
                .map_err(|_| "invalid client engagement ID")?;
            if binding.engagement_id != id.to_string() {
                return Err("non-canonical client engagement ID");
            }
            let key =
                decode_hex::<32>(&binding.ed25519_public_key).ok_or("invalid client public key")?;
            if keys.insert(id, key).is_some() {
                return Err("duplicate client engagement ID");
            }
        }
        Ok(Self {
            keys: Arc::new(keys),
        })
    }

    pub fn authorized(&self, headers: &HeaderMap, engagement: Uuid) -> bool {
        self.authorized_at(
            headers,
            engagement,
            OffsetDateTime::now_utc().unix_timestamp(),
        )
    }

    fn authorized_at(&self, headers: &HeaderMap, engagement: Uuid, now: i64) -> bool {
        let Some(public_key) = self.keys.get(&engagement) else {
            return false;
        };
        let mut values = headers.get_all(header::PROXY_AUTHORIZATION).iter();
        let Some(value) = values.next().and_then(|value| value.to_str().ok()) else {
            return false;
        };
        if values.next().is_some() {
            return false;
        }
        let Some((scheme, capability)) = value.split_once(' ') else {
            return false;
        };
        if !scheme.eq_ignore_ascii_case(AUTH_SCHEME) || capability.contains(' ') {
            return false;
        }
        let Some((expiration, signature)) = capability.split_once('.') else {
            return false;
        };
        if signature.contains('.') {
            return false;
        }
        let Ok(expiration_value) = expiration.parse::<i64>() else {
            return false;
        };
        if expiration_value.to_string() != expiration
            || expiration_value < now
            || expiration_value > now.saturating_add(MAX_AGE_SECONDS)
        {
            return false;
        }
        let Some(signature) = decode_hex::<64>(signature) else {
            return false;
        };
        UnparsedPublicKey::new(&ED25519, public_key)
            .verify(
                capability_message(engagement, expiration_value).as_bytes(),
                &signature,
            )
            .is_ok()
    }
}

fn capability_message(engagement: Uuid, expiration: i64) -> String {
    format!("redops-scoped-proxy-capability-v1\n{engagement}\n{expiration}")
}

fn decode_hex<const N: usize>(value: &str) -> Option<[u8; N]> {
    if value.len() != N * 2 {
        return None;
    }
    let mut decoded = [0; N];
    for (index, pair) in value.as_bytes().chunks_exact(2).enumerate() {
        decoded[index] = (nibble(pair[0])? << 4) | nibble(pair[1])?;
    }
    Some(decoded)
}

fn nibble(value: u8) -> Option<u8> {
    match value {
        b'0'..=b'9' => Some(value - b'0'),
        b'a'..=b'f' => Some(value - b'a' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyper::header::HeaderValue;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    const FIRST: Uuid = Uuid::from_u128(1);
    const SECOND: Uuid = Uuid::from_u128(2);
    const NOW: i64 = 1_800_000_000;

    fn key(seed: u8) -> Ed25519KeyPair {
        Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap()
    }

    fn hex(bytes: &[u8]) -> String {
        use std::fmt::Write;
        let mut encoded = String::with_capacity(bytes.len() * 2);
        for byte in bytes {
            write!(encoded, "{byte:02x}").unwrap();
        }
        encoded
    }

    fn authorizer() -> ClientAuthorizer {
        let first = key(1);
        let second = key(2);
        ClientAuthorizer::from_json(
            &serde_json::json!([
                {"engagement_id": FIRST, "ed25519_public_key": hex(first.public_key().as_ref())},
                {"engagement_id": SECOND, "ed25519_public_key": hex(second.public_key().as_ref())}
            ])
            .to_string(),
        )
        .unwrap()
    }

    fn capability(signer: &Ed25519KeyPair, engagement: Uuid, expiration: i64) -> HeaderMap {
        let signature = signer.sign(capability_message(engagement, expiration).as_bytes());
        let mut headers = HeaderMap::new();
        headers.insert(
            header::PROXY_AUTHORIZATION,
            HeaderValue::from_str(&format!(
                "{AUTH_SCHEME} {expiration}.{}",
                hex(signature.as_ref())
            ))
            .unwrap(),
        );
        headers
    }

    #[test]
    fn binds_each_signature_to_one_engagement() {
        let authorizer = authorizer();
        let first = key(1);
        let second = key(2);
        let first_capability = capability(&first, FIRST, NOW + 60);
        assert!(authorizer.authorized_at(&first_capability, FIRST, NOW));
        assert!(!authorizer.authorized_at(&first_capability, SECOND, NOW));
        assert!(!authorizer.authorized_at(&capability(&first, SECOND, NOW + 60), SECOND, NOW));
        assert!(authorizer.authorized_at(&capability(&second, SECOND, NOW + 60), SECOND, NOW));
    }

    #[test]
    fn rejects_replayed_ambiguous_or_malformed_capabilities() {
        let authorizer = authorizer();
        let signer = key(1);
        assert!(!authorizer.authorized_at(&HeaderMap::new(), FIRST, NOW));
        assert!(!authorizer.authorized_at(&capability(&signer, FIRST, NOW - 1), FIRST, NOW));
        assert!(!authorizer.authorized_at(
            &capability(&signer, FIRST, NOW + MAX_AGE_SECONDS + 1),
            FIRST,
            NOW
        ));
        let mut duplicate = capability(&signer, FIRST, NOW + 60);
        duplicate.append(
            header::PROXY_AUTHORIZATION,
            HeaderValue::from_static("RedOps-Ed25519 invalid.invalid"),
        );
        assert!(!authorizer.authorized_at(&duplicate, FIRST, NOW));
        for value in [
            "Bearer token",
            "RedOps-Ed25519 01800000060.invalid",
            "RedOps-Ed25519 1800000060.invalid.extra",
        ] {
            let mut malformed = HeaderMap::new();
            malformed.insert(header::PROXY_AUTHORIZATION, HeaderValue::from_static(value));
            assert!(!authorizer.authorized_at(&malformed, FIRST, NOW));
        }
    }

    #[test]
    fn rejects_ambiguous_authorization_configuration() {
        let public_key = hex(key(1).public_key().as_ref());
        let duplicate = serde_json::json!([
            {"engagement_id": FIRST, "ed25519_public_key": public_key},
            {"engagement_id": FIRST, "ed25519_public_key": public_key}
        ]);
        assert!(ClientAuthorizer::from_json(&duplicate.to_string()).is_err());
        assert!(ClientAuthorizer::from_json("[]").is_err());
    }
}
