use crate::finding::{
    make_finding_id, utc_timestamp_now, AssetInfo, Confidence, CryptoInfo, RawFinding, SourceType,
};
use serde_json::Value;
use std::collections::{BTreeMap, HashSet};

pub struct NamedSection<'a> {
    pub name: String,
    pub bytes: &'a [u8],
}

struct OidSignature {
    oid_str: &'static str,
    der_bytes: &'static [u8],
    primitive: &'static str,
    algorithm: &'static str,
    key_size_bits: Option<u32>,
    mode: Option<&'static str>,
}

const OID_SIGNATURES: &[OidSignature] = &[
    OidSignature {
        oid_str: "1.2.840.113549.1.1.1",
        der_bytes: &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01],
        primitive: "asymmetric-key",
        algorithm: "RSA",
        key_size_bits: None,
        mode: None,
    },
    OidSignature {
        oid_str: "1.2.840.113549.1.1.4",
        der_bytes: &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x04],
        primitive: "signature",
        algorithm: "MD5withRSA",
        key_size_bits: None,
        mode: None,
    },
    OidSignature {
        oid_str: "1.2.840.113549.1.1.5",
        der_bytes: &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x05],
        primitive: "signature",
        algorithm: "SHA1withRSA",
        key_size_bits: None,
        mode: None,
    },
    OidSignature {
        oid_str: "1.2.840.113549.1.1.11",
        der_bytes: &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b],
        primitive: "signature",
        algorithm: "SHA256withRSA",
        key_size_bits: None,
        mode: None,
    },
    OidSignature {
        oid_str: "1.3.14.3.2.26",
        der_bytes: &[0x2b, 0x0e, 0x03, 0x02, 0x1a],
        primitive: "hash",
        algorithm: "SHA-1",
        key_size_bits: None,
        mode: None,
    },
    OidSignature {
        oid_str: "1.2.840.113549.2.5",
        der_bytes: &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x05],
        primitive: "hash",
        algorithm: "MD5",
        key_size_bits: None,
        mode: None,
    },
    OidSignature {
        oid_str: "1.2.840.10045.2.1",
        der_bytes: &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01],
        primitive: "asymmetric-key",
        algorithm: "ECDSA",
        key_size_bits: None,
        mode: None,
    },
    OidSignature {
        oid_str: "2.16.840.1.101.3.4.1.2",
        der_bytes: &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x02],
        primitive: "symmetric-cipher",
        algorithm: "AES",
        key_size_bits: Some(128),
        mode: Some("CBC"),
    },
    OidSignature {
        oid_str: "2.16.840.1.101.3.4.1.42",
        der_bytes: &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2a],
        primitive: "symmetric-cipher",
        algorithm: "AES",
        key_size_bits: Some(256),
        mode: Some("CBC"),
    },
    OidSignature {
        oid_str: "2.16.840.1.101.3.4.1.46",
        der_bytes: &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2e],
        primitive: "symmetric-cipher",
        algorithm: "AES",
        key_size_bits: Some(256),
        mode: Some("GCM"),
    },
];

const WEAK_CIPHER_STRINGS: &[(&[u8], &str, &str)] = &[
    (b"RC4-MD5", "cipher-suite", "RC4-MD5"),
    (b"RC4-SHA", "cipher-suite", "RC4-SHA"),
    (b"DES-CBC-SHA", "cipher-suite", "DES-CBC-SHA"),
    (b"DES-CBC3-SHA", "cipher-suite", "DES-CBC3-SHA"),
    (b"EXP-RC4-MD5", "cipher-suite", "EXP-RC4-MD5"),
    (
        b"TLS_RSA_WITH_AES_128_CBC_SHA",
        "cipher-suite",
        "TLS_RSA_WITH_AES_128_CBC_SHA",
    ),
    (
        b"TLS_RSA_WITH_3DES_EDE_CBC_SHA",
        "cipher-suite",
        "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
    ),
];

pub fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn find_bounded_ascii(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    let mut start = 0usize;
    while start + needle.len() <= haystack.len() {
        let rel = find_subslice(&haystack[start..], needle)?;
        let pos = start + rel;
        let left_ok = pos == 0 || !is_ident_byte(haystack[pos - 1]);
        let right_idx = pos + needle.len();
        let right_ok = right_idx >= haystack.len() || !is_ident_byte(haystack[right_idx]);
        if left_ok && right_ok {
            return Some(pos);
        }
        start = pos + 1;
    }
    None
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

pub fn scan_oids_and_strings(
    location: &str,
    sections: &[NamedSection<'_>],
    binary_format: &str,
) -> Vec<RawFinding> {
    let ts = utc_timestamp_now();
    let mut findings = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    for sec in sections {
        for sig in OID_SIGNATURES {
            if let Some(offset) = find_subslice(sec.bytes, sig.der_bytes) {
                let key = format!("oid:{}:{}", sig.oid_str, sec.name);
                if !seen.insert(key) {
                    continue;
                }
                let mut metadata = BTreeMap::new();
                metadata.insert(
                    "detection_kind".to_string(),
                    Value::String("asn1-oid".to_string()),
                );
                metadata.insert("oid".to_string(), Value::String(sig.oid_str.to_string()));
                metadata.insert("section".to_string(), Value::String(sec.name.clone()));
                metadata.insert("section_offset".to_string(), Value::Number(offset.into()));
                metadata.insert(
                    "binary_format".to_string(),
                    Value::String(binary_format.to_string()),
                );

                findings.push(RawFinding {
                    schema_version: "1.0.0".to_string(),
                    finding_id: make_finding_id(
                        location,
                        &format!("oid:{}:{}", sig.oid_str, sec.name),
                    ),
                    source_type: SourceType::Binary,
                    timestamp: ts.clone(),
                    asset: AssetInfo {
                        location: location.to_string(),
                        language: Some("unknown".to_string()),
                        symbol: Some(format!("OID:{}", sig.oid_str)),
                    },
                    crypto: CryptoInfo {
                        primitive: sig.primitive.to_string(),
                        algorithm: sig.algorithm.to_string(),
                        key_size_bits: sig.key_size_bits,
                        mode: sig.mode.map(str::to_string),
                        library: None,
                        api_call: Some(format!("ASN.1 OID {}", sig.oid_str)),
                    },
                    confidence: Confidence::High,
                    metadata,
                });
            }
        }

        for (needle, primitive, alg) in WEAK_CIPHER_STRINGS {
            if let Some(offset) = find_bounded_ascii(sec.bytes, needle) {
                let key = format!("str:{alg}:{}", sec.name);
                if !seen.insert(key) {
                    continue;
                }
                let mut metadata = BTreeMap::new();
                metadata.insert(
                    "detection_kind".to_string(),
                    Value::String("cipher-string".to_string()),
                );
                metadata.insert("section".to_string(), Value::String(sec.name.clone()));
                metadata.insert("section_offset".to_string(), Value::Number(offset.into()));
                metadata.insert(
                    "binary_format".to_string(),
                    Value::String(binary_format.to_string()),
                );

                findings.push(RawFinding {
                    schema_version: "1.0.0".to_string(),
                    finding_id: make_finding_id(location, &format!("str:{alg}:{}", sec.name)),
                    source_type: SourceType::Binary,
                    timestamp: ts.clone(),
                    asset: AssetInfo {
                        location: location.to_string(),
                        language: Some("unknown".to_string()),
                        symbol: Some((*alg).to_string()),
                    },
                    crypto: CryptoInfo {
                        primitive: (*primitive).to_string(),
                        algorithm: (*alg).to_string(),
                        key_size_bits: None,
                        mode: None,
                        library: None,
                        api_call: Some(format!("rodata string \"{alg}\"")),
                    },
                    confidence: Confidence::Medium,
                    metadata,
                });
            }
        }
    }

    findings
}
