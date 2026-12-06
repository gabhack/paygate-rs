use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::domain::PaymentError;

type HmacSha256 = Hmac<Sha256>;

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

pub fn hmac_sha256_hex(secret: &[u8], data: &[u8]) -> String {
    let mut mac = HmacSha256::new_from_slice(secret).expect("hmac-sha256 accepts keys of any length");
    mac.update(data);
    hex::encode(mac.finalize().into_bytes())
}

pub fn constant_time_eq_hex(expected_hex: &str, provided_hex: &str) -> bool {
    // decode instead of lowercasing strings so uppercase hex matches and non-hex fails fast
    let (Ok(expected), Ok(provided)) = (hex::decode(expected_hex), hex::decode(provided_hex)) else {
        return false;
    };
    if expected.is_empty() || expected.len() != provided.len() {
        return false;
    }
    expected.as_slice().ct_eq(provided.as_slice()).into()
}

pub fn parse_kv_signature(header: &str) -> Vec<(String, String)> {
    // keep all pairs in order because stripe sends multiple v1 values during secret rotation
    header
        .split(',')
        .filter_map(|part| {
            let (k, v) = part.trim().split_once('=')?;
            let k = k.trim();
            let v = v.trim();
            if k.is_empty() || v.is_empty() {
                return None;
            }
            Some((k.to_string(), v.to_string()))
        })
        .collect()
}

pub fn check_replay_window(timestamp: i64, now_unix: i64, tolerance_secs: i64) -> Result<(), PaymentError> {
    let age_secs = now_unix.saturating_sub(timestamp).saturating_abs();
    if age_secs > tolerance_secs {
        return Err(PaymentError::WebhookExpired {
            age_secs,
            max_secs: tolerance_secs,
        });
    }
    Ok(())
}

pub fn sign_forwarded_webhook(secret: &str, timestamp: i64, raw_body: &[u8]) -> String {
    let prefix = format!("{timestamp}.");
    let mut payload = Vec::with_capacity(prefix.len() + raw_body.len());
    payload.extend_from_slice(prefix.as_bytes());
    payload.extend_from_slice(raw_body);
    let sig = hmac_sha256_hex(secret.as_bytes(), &payload);
    format!("t={timestamp},v1={sig}")
}
