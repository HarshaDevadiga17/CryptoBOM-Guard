use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum SourceType {
    Ast,
    #[allow(dead_code)]
    Binary,
    #[allow(dead_code)]
    Tls,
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
    pub line: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub column: Option<usize>,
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
    pub padding: Option<String>,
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

/// Formats the current UTC system time as an RFC 3339 timestamp without external dependencies.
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

    // Howard Hinnant's civil-from-days algorithm (UTC epoch 1970-01-01).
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

/// Builds a deterministic finding identifier from language, path, and source coordinates.
pub fn make_finding_id(lang: &str, location: &str, line: usize, column: usize) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in location.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    format!("ast-{lang}-{hash:08x}-l{line}-c{column}")
}

#[cfg(test)]
mod tests {
    use super::{
        make_finding_id, utc_timestamp_now, AssetInfo, Confidence, CryptoInfo, RawFinding,
        SourceType,
    };
    use std::collections::BTreeMap;

    #[test]
    fn serializes_raw_finding() {
        let finding = RawFinding {
            schema_version: "1.0.0".to_string(),
            finding_id: make_finding_id("java", "LegacyCipher.java", 8, 16),
            source_type: SourceType::Ast,
            timestamp: utc_timestamp_now(),
            asset: AssetInfo {
                location: "testdata/vulnerable-samples/java/LegacyCipher.java".to_string(),
                language: Some("java".to_string()),
                line: Some(8),
                column: Some(16),
                symbol: Some("getWeakCipher".to_string()),
            },
            crypto: CryptoInfo {
                primitive: "symmetric-cipher".to_string(),
                algorithm: "DES".to_string(),
                key_size_bits: Some(56),
                mode: Some("ECB".to_string()),
                padding: Some("PKCS5Padding".to_string()),
                library: Some("javax.crypto.Cipher".to_string()),
                api_call: Some("Cipher.getInstance(\"DES/ECB/PKCS5Padding\")".to_string()),
            },
            confidence: Confidence::High,
            metadata: BTreeMap::new(),
        };

        let json = serde_json::to_string(&finding).expect("should serialize finding");
        assert!(json.contains("\"algorithm\":\"DES\""));
        assert!(finding.timestamp.ends_with('Z'));
    }
}
