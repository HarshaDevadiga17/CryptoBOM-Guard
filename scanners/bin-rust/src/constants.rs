use crate::finding::{
    make_finding_id, utc_timestamp_now, AssetInfo, Confidence, CryptoInfo, RawFinding, SourceType,
};
use crate::oid::{find_subslice, NamedSection};
use serde_json::Value;
use std::collections::{BTreeMap, HashSet};

// First 32 bytes of AES forward S-Box (FIPS 197 Section 5.1.1).
const AES_FORWARD_SBOX_PREFIX: &[u8] = &[
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
];

// First 32 bytes of AES inverse S-Box (FIPS 197 Section 5.3.2).
const AES_INVERSE_SBOX_PREFIX: &[u8] = &[
    0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
    0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
];

// MD5 sine-table T[0..3] in little-endian and big-endian.
const MD5_K_LE: &[u8] = &[
    0x78, 0xa4, 0x6a, 0xd7, 0x56, 0xb7, 0xc7, 0xe8, 0xdb, 0x70, 0x20, 0x24, 0xee, 0xce, 0xbd, 0xc1,
];
const MD5_K_BE: &[u8] = &[
    0xd7, 0x6a, 0xa4, 0x78, 0xe8, 0xc7, 0xb7, 0x56, 0x24, 0x20, 0x70, 0xdb, 0xc1, 0xbd, 0xce, 0xee,
];

// SHA-1 initial state H0..H4 (FIPS 180-4) in little-endian and big-endian.
const SHA1_IV_LE: &[u8] = &[
    0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10,
    0xf0, 0xe1, 0xd2, 0xc3,
];
const SHA1_IV_BE: &[u8] = &[
    0x67, 0x45, 0x23, 0x01, 0xef, 0xcd, 0xab, 0x89, 0x98, 0xba, 0xdc, 0xfe, 0x10, 0x32, 0x54, 0x76,
    0xc3, 0xd2, 0xe1, 0xf0,
];

// SHA-256 K[0..3] round constants (FIPS 180-4) in little-endian and big-endian.
const SHA256_K_LE: &[u8] = &[
    0x98, 0x2f, 0x8a, 0x42, 0x91, 0x44, 0x37, 0x71, 0xcf, 0xfb, 0xc0, 0xb5, 0xa5, 0xdb, 0xb5, 0xe9,
];
const SHA256_K_BE: &[u8] = &[
    0x42, 0x8a, 0x2f, 0x98, 0x71, 0x37, 0x44, 0x91, 0xb5, 0xc0, 0xfb, 0xcf, 0xe9, 0xb5, 0xdb, 0xa5,
];

// DES S-Box 1 (first 32 unpacked entries, FIPS 46-3).
const DES_SBOX1_PREFIX: &[u8] = &[
    14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7, 0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11,
    9, 5, 3, 8,
];

const CHACHA20_SIGMA: &[u8] = b"expand 32-byte k";

struct ConstantSignature {
    id: &'static str,
    pattern: &'static [u8],
    primitive: &'static str,
    algorithm: &'static str,
    key_size_bits: Option<u32>,
    label: &'static str,
}

const CONSTANT_SIGNATURES: &[ConstantSignature] = &[
    ConstantSignature {
        id: "aes-sbox-fwd",
        pattern: AES_FORWARD_SBOX_PREFIX,
        primitive: "symmetric-cipher",
        algorithm: "AES",
        key_size_bits: None,
        label: "AES forward S-box",
    },
    ConstantSignature {
        id: "aes-sbox-inv",
        pattern: AES_INVERSE_SBOX_PREFIX,
        primitive: "symmetric-cipher",
        algorithm: "AES",
        key_size_bits: None,
        label: "AES inverse S-box",
    },
    ConstantSignature {
        id: "md5-k-le",
        pattern: MD5_K_LE,
        primitive: "hash",
        algorithm: "MD5",
        key_size_bits: None,
        label: "MD5 sine table constants (LE)",
    },
    ConstantSignature {
        id: "md5-k-be",
        pattern: MD5_K_BE,
        primitive: "hash",
        algorithm: "MD5",
        key_size_bits: None,
        label: "MD5 sine table constants (BE)",
    },
    ConstantSignature {
        id: "sha1-iv-le",
        pattern: SHA1_IV_LE,
        primitive: "hash",
        algorithm: "SHA-1",
        key_size_bits: None,
        label: "SHA-1 IV constants (LE)",
    },
    ConstantSignature {
        id: "sha1-iv-be",
        pattern: SHA1_IV_BE,
        primitive: "hash",
        algorithm: "SHA-1",
        key_size_bits: None,
        label: "SHA-1 IV constants (BE)",
    },
    ConstantSignature {
        id: "sha256-k-le",
        pattern: SHA256_K_LE,
        primitive: "hash",
        algorithm: "SHA-256",
        key_size_bits: None,
        label: "SHA-256 round constants (LE)",
    },
    ConstantSignature {
        id: "sha256-k-be",
        pattern: SHA256_K_BE,
        primitive: "hash",
        algorithm: "SHA-256",
        key_size_bits: None,
        label: "SHA-256 round constants (BE)",
    },
    ConstantSignature {
        id: "des-sbox1",
        pattern: DES_SBOX1_PREFIX,
        primitive: "symmetric-cipher",
        algorithm: "DES",
        key_size_bits: Some(56),
        label: "DES S-box 1 constants",
    },
    ConstantSignature {
        id: "chacha20-sigma",
        pattern: CHACHA20_SIGMA,
        primitive: "symmetric-cipher",
        algorithm: "CHACHA20",
        key_size_bits: Some(256),
        label: "ChaCha20/Salsa20 sigma constant",
    },
];

pub fn scan_crypto_constants(
    location: &str,
    sections: &[NamedSection<'_>],
    binary_format: &str,
) -> Vec<RawFinding> {
    let ts = utc_timestamp_now();
    let mut findings = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    for sec in sections {
        for sig in CONSTANT_SIGNATURES {
            if let Some(offset) = find_subslice(sec.bytes, sig.pattern) {
                let dedup_key = format!("const:{}:{}:{}", sig.algorithm, sig.id, sec.name);
                if !seen.insert(dedup_key) {
                    continue;
                }

                let mut metadata = BTreeMap::new();
                metadata.insert(
                    "detection_kind".to_string(),
                    Value::String("crypto-constant".to_string()),
                );
                metadata.insert(
                    "constant_signature".to_string(),
                    Value::String(sig.id.to_string()),
                );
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
                        &format!("const:{}:{}", sig.id, sec.name),
                    ),
                    source_type: SourceType::Binary,
                    timestamp: ts.clone(),
                    asset: AssetInfo {
                        location: location.to_string(),
                        language: Some("unknown".to_string()),
                        symbol: Some(sig.label.to_string()),
                    },
                    crypto: CryptoInfo {
                        primitive: sig.primitive.to_string(),
                        algorithm: sig.algorithm.to_string(),
                        key_size_bits: sig.key_size_bits,
                        mode: None,
                        library: None,
                        api_call: Some(sig.label.to_string()),
                    },
                    confidence: Confidence::High,
                    metadata,
                });
            }
        }
    }

    findings
}
