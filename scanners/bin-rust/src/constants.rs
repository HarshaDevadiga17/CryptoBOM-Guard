use crate::finding::{
    make_finding_id, utc_timestamp_now, AssetInfo, Confidence, CryptoInfo, RawFinding, SourceType,
};
use crate::oid::{find_subslice, NamedSection};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};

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

// SHA-256 initial state H0..H7 (FIPS 180-4 Section 5.3.3) in little-endian and big-endian.
const SHA256_H_LE: &[u8] = &[
    0x67, 0xe6, 0x09, 0x6a, 0x85, 0xae, 0x67, 0xbb, 0x72, 0xf3, 0x6e, 0x3c, 0x3a, 0xf5, 0x4f, 0xa5,
    0x7f, 0x52, 0x0e, 0x51, 0x8c, 0x68, 0x05, 0x9b, 0xab, 0xd9, 0x83, 0x1f, 0x19, 0xcd, 0xe0, 0x5b,
];
const SHA256_H_BE: &[u8] = &[
    0x6a, 0x09, 0xe6, 0x67, 0xbb, 0x67, 0xae, 0x85, 0x3c, 0x6e, 0xf3, 0x72, 0xa5, 0x4f, 0xf5, 0x3a,
    0x51, 0x0e, 0x52, 0x7f, 0x9b, 0x05, 0x68, 0x8c, 0x1f, 0x83, 0xd9, 0xab, 0x5b, 0xe0, 0xcd, 0x19,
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
        id: "sha256-h-le",
        pattern: SHA256_H_LE,
        primitive: "hash",
        algorithm: "SHA-256",
        key_size_bits: None,
        label: "SHA-256 initial IV constants (LE)",
    },
    ConstantSignature {
        id: "sha256-h-be",
        pattern: SHA256_H_BE,
        primitive: "hash",
        algorithm: "SHA-256",
        key_size_bits: None,
        label: "SHA-256 initial IV constants (BE)",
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
    let mut findings: Vec<RawFinding> = Vec::new();
    // Deduplicate multiple constant signatures for the same (algorithm, section)
    // while recording all matched signature IDs and offsets in metadata.
    let mut index_by_alg_sec: HashMap<(String, String), usize> = HashMap::new();

    for sec in sections {
        for sig in CONSTANT_SIGNATURES {
            let Some(offset) = find_subslice(sec.bytes, sig.pattern) else {
                continue;
            };
            let key = (sig.algorithm.to_string(), sec.name.clone());

            if let Some(&existing_idx) = index_by_alg_sec.get(&key) {
                let existing = &mut findings[existing_idx];
                if let Some(Value::Array(sigs)) = existing.metadata.get_mut("matched_signatures") {
                    sigs.push(Value::String(sig.id.to_string()));
                }
                if let Some(Value::Array(offs)) = existing.metadata.get_mut("matched_offsets") {
                    offs.push(Value::Number(offset.into()));
                }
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
            metadata.insert(
                "matched_signatures".to_string(),
                Value::Array(vec![Value::String(sig.id.to_string())]),
            );
            metadata.insert(
                "matched_offsets".to_string(),
                Value::Array(vec![Value::Number(offset.into())]),
            );
            metadata.insert("section".to_string(), Value::String(sec.name.clone()));
            metadata.insert("section_offset".to_string(), Value::Number(offset.into()));
            metadata.insert(
                "binary_format".to_string(),
                Value::String(binary_format.to_string()),
            );

            let idx = findings.len();
            index_by_alg_sec.insert(key, idx);

            findings.push(RawFinding {
                schema_version: "1.0.0".to_string(),
                finding_id: make_finding_id(location, &format!("const:{}:{}", sig.id, sec.name)),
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

    findings
}

#[cfg(test)]
mod tests {
    use super::{
        scan_crypto_constants, AES_FORWARD_SBOX_PREFIX, AES_INVERSE_SBOX_PREFIX, CHACHA20_SIGMA,
        DES_SBOX1_PREFIX, MD5_K_LE, SHA1_IV_BE, SHA256_H_LE, SHA256_K_LE,
    };
    use crate::oid::NamedSection;
    use serde_json::Value;

    #[test]
    fn deduplicates_multiple_constants_for_same_algorithm_in_section() {
        let mut rodata = Vec::new();
        rodata.extend_from_slice(AES_FORWARD_SBOX_PREFIX);
        rodata.extend_from_slice(&[0u8; 16]);
        rodata.extend_from_slice(AES_INVERSE_SBOX_PREFIX);
        rodata.extend_from_slice(SHA256_H_LE);
        rodata.extend_from_slice(SHA256_K_LE);

        let sections = [NamedSection {
            name: ".rodata".to_string(),
            bytes: &rodata,
        }];
        let findings = scan_crypto_constants("usr/lib/libdemo.so", &sections, "ELF");

        assert_eq!(findings.len(), 2, "expected 1 AES + 1 SHA-256 finding");

        let aes = findings
            .iter()
            .find(|f| f.crypto.algorithm == "AES")
            .expect("AES finding");
        assert_eq!(
            aes.metadata.get("matched_signatures"),
            Some(&Value::Array(vec![
                Value::String("aes-sbox-fwd".to_string()),
                Value::String("aes-sbox-inv".to_string()),
            ]))
        );

        let sha256 = findings
            .iter()
            .find(|f| f.crypto.algorithm == "SHA-256")
            .expect("SHA-256 finding");
        assert_eq!(
            sha256.metadata.get("matched_signatures"),
            Some(&Value::Array(vec![
                Value::String("sha256-h-le".to_string()),
                Value::String("sha256-k-le".to_string()),
            ]))
        );
    }

    #[test]
    fn detects_md5_sha1_des_and_chacha20_constants_and_ignores_clean_bytes() {
        let mut rodata = Vec::new();
        rodata.extend_from_slice(MD5_K_LE);
        rodata.extend_from_slice(SHA1_IV_BE);
        rodata.extend_from_slice(DES_SBOX1_PREFIX);
        rodata.extend_from_slice(CHACHA20_SIGMA);

        let findings = scan_crypto_constants(
            "app/worker",
            &[NamedSection {
                name: ".rodata".to_string(),
                bytes: &rodata,
            }],
            "ELF",
        );

        assert!(findings.iter().any(|f| f.crypto.algorithm == "MD5"));
        assert!(findings.iter().any(|f| f.crypto.algorithm == "SHA-1"));
        assert!(findings
            .iter()
            .any(|f| f.crypto.algorithm == "DES" && f.crypto.key_size_bits == Some(56)));
        assert!(findings
            .iter()
            .any(|f| f.crypto.algorithm == "CHACHA20" && f.crypto.key_size_bits == Some(256)));

        let clean = scan_crypto_constants(
            "app/clean",
            &[NamedSection {
                name: ".rodata".to_string(),
                bytes: b"hello world nothing cryptographic here 1234567890",
            }],
            "ELF",
        );
        assert!(clean.is_empty());
    }
}
