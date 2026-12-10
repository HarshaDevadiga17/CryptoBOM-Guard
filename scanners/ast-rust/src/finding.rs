use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

#[allow(dead_code)]
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum SourceType {
    Ast,
    Binary,
    Tls,
}

#[allow(dead_code)]
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    High,
    Medium,
    Low,
}

#[allow(dead_code)]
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

#[allow(dead_code)]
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

#[allow(dead_code)]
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

#[cfg(test)]
mod tests {
    use super::{AssetInfo, Confidence, CryptoInfo, RawFinding, SourceType};
    use std::collections::BTreeMap;

    #[test]
    fn serializes_raw_finding() {
        let finding = RawFinding {
            schema_version: "1.0.0".to_string(),
            finding_id: "ast-test-001".to_string(),
            source_type: SourceType::Ast,
            timestamp: "2026-12-10T15:00:00Z".to_string(),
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
    }
}
