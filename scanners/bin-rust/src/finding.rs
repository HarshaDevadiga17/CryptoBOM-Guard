use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum SourceType {
    Binary,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    High,
    Medium,
    #[allow(dead_code)]
    Low,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AssetInfo {
    pub location: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub language: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub symbol: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CryptoInfo {
    pub primitive: String,
    pub algorithm: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_size_bits: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub library: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub api_call: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RawFinding {
    pub schema_version: String,
    pub finding_id: String,
    pub source_type: SourceType,
    pub timestamp: String,
    pub asset: AssetInfo,
    pub crypto: CryptoInfo,
    pub confidence: Confidence,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub metadata: BTreeMap<String, Value>,
}

#[allow(dead_code)]
pub fn utc_timestamp_now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };

    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z")
}

#[allow(dead_code)]
pub fn make_finding_id(location: &str, tag: &str) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in location.as_bytes().iter().chain(tag.as_bytes()) {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    format!("bin-{hash:012x}")
}

#[cfg(test)]
mod tests {
    use super::{
        make_finding_id, utc_timestamp_now, AssetInfo, Confidence, CryptoInfo, RawFinding,
        SourceType,
    };
    use std::collections::BTreeMap;

    #[test]
    fn serializes_binary_raw_finding() {
        let f = RawFinding {
            schema_version: "1.0.0".to_string(),
            finding_id: make_finding_id("usr/bin/payments", "EVP_des_cbc"),
            source_type: SourceType::Binary,
            timestamp: utc_timestamp_now(),
            asset: AssetInfo {
                location: "usr/bin/payments".to_string(),
                language: Some("unknown".to_string()),
                symbol: Some("EVP_des_cbc".to_string()),
            },
            crypto: CryptoInfo {
                primitive: "symmetric-cipher".to_string(),
                algorithm: "DES".to_string(),
                key_size_bits: Some(56),
                mode: Some("CBC".to_string()),
                library: Some("libcrypto".to_string()),
                api_call: Some("EVP_des_cbc".to_string()),
            },
            confidence: Confidence::High,
            metadata: BTreeMap::new(),
        };

        let json = serde_json::to_string(&f).expect("serialize binary RawFinding");
        assert!(json.contains("\"source_type\":\"binary\""));
        assert!(json.contains("\"algorithm\":\"DES\""));
    }
}
