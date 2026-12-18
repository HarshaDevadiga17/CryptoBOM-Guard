use crate::finding::{
    make_finding_id, utc_timestamp_now, AssetInfo, Confidence, CryptoInfo, RawFinding, SourceType,
};
use goblin::Object;
use serde_json::Value;
use std::collections::{BTreeMap, HashSet};

struct SymbolRule {
    name: &'static str,
    primitive: &'static str,
    algorithm: &'static str,
    key_size_bits: Option<u32>,
    mode: Option<&'static str>,
    library: &'static str,
}

const SYMBOL_RULES: &[SymbolRule] = &[
    SymbolRule {
        name: "EVP_md5",
        primitive: "hash",
        algorithm: "MD5",
        key_size_bits: None,
        mode: None,
        library: "libcrypto",
    },
    SymbolRule {
        name: "MD5_Init",
        primitive: "hash",
        algorithm: "MD5",
        key_size_bits: None,
        mode: None,
        library: "libcrypto",
    },
    SymbolRule {
        name: "MD5_Update",
        primitive: "hash",
        algorithm: "MD5",
        key_size_bits: None,
        mode: None,
        library: "libcrypto",
    },
    SymbolRule {
        name: "MD5",
        primitive: "hash",
        algorithm: "MD5",
        key_size_bits: None,
        mode: None,
        library: "libcrypto",
    },
    SymbolRule {
        name: "EVP_sha1",
        primitive: "hash",
        algorithm: "SHA-1",
        key_size_bits: None,
        mode: None,
        library: "libcrypto",
    },
    SymbolRule {
        name: "SHA1_Init",
        primitive: "hash",
        algorithm: "SHA-1",
        key_size_bits: None,
        mode: None,
        library: "libcrypto",
    },
    SymbolRule {
        name: "SHA1_Update",
        primitive: "hash",
        algorithm: "SHA-1",
        key_size_bits: None,
        mode: None,
        library: "libcrypto",
    },
    SymbolRule {
        name: "SHA1",
        primitive: "hash",
        algorithm: "SHA-1",
        key_size_bits: None,
        mode: None,
        library: "libcrypto",
    },
    SymbolRule {
        name: "EVP_sha256",
        primitive: "hash",
        algorithm: "SHA-256",
        key_size_bits: None,
        mode: None,
        library: "libcrypto",
    },
    SymbolRule {
        name: "SHA256_Init",
        primitive: "hash",
        algorithm: "SHA-256",
        key_size_bits: None,
        mode: None,
        library: "libcrypto",
    },
    SymbolRule {
        name: "EVP_sha512",
        primitive: "hash",
        algorithm: "SHA-512",
        key_size_bits: None,
        mode: None,
        library: "libcrypto",
    },
    SymbolRule {
        name: "EVP_des_cbc",
        primitive: "symmetric-cipher",
        algorithm: "DES",
        key_size_bits: Some(56),
        mode: Some("CBC"),
        library: "libcrypto",
    },
    SymbolRule {
        name: "EVP_des_ecb",
        primitive: "symmetric-cipher",
        algorithm: "DES",
        key_size_bits: Some(56),
        mode: Some("ECB"),
        library: "libcrypto",
    },
    SymbolRule {
        name: "EVP_des_cfb",
        primitive: "symmetric-cipher",
        algorithm: "DES",
        key_size_bits: Some(56),
        mode: Some("CFB"),
        library: "libcrypto",
    },
    SymbolRule {
        name: "EVP_des_ofb",
        primitive: "symmetric-cipher",
        algorithm: "DES",
        key_size_bits: Some(56),
        mode: Some("OFB"),
        library: "libcrypto",
    },
    SymbolRule {
        name: "DES_set_key",
        primitive: "symmetric-cipher",
        algorithm: "DES",
        key_size_bits: Some(56),
        mode: None,
        library: "libcrypto",
    },
    SymbolRule {
        name: "DES_ncbc_encrypt",
        primitive: "symmetric-cipher",
        algorithm: "DES",
        key_size_bits: Some(56),
        mode: Some("CBC"),
        library: "libcrypto",
    },
    SymbolRule {
        name: "DES_ecb_encrypt",
        primitive: "symmetric-cipher",
        algorithm: "DES",
        key_size_bits: Some(56),
        mode: Some("ECB"),
        library: "libcrypto",
    },
    SymbolRule {
        name: "EVP_des_ede3_cbc",
        primitive: "symmetric-cipher",
        algorithm: "3DES",
        key_size_bits: Some(168),
        mode: Some("CBC"),
        library: "libcrypto",
    },
    SymbolRule {
        name: "EVP_des_ede3_ecb",
        primitive: "symmetric-cipher",
        algorithm: "3DES",
        key_size_bits: Some(168),
        mode: Some("ECB"),
        library: "libcrypto",
    },
    SymbolRule {
        name: "EVP_rc4",
        primitive: "symmetric-cipher",
        algorithm: "RC4",
        key_size_bits: None,
        mode: None,
        library: "libcrypto",
    },
    SymbolRule {
        name: "RC4_set_key",
        primitive: "symmetric-cipher",
        algorithm: "RC4",
        key_size_bits: None,
        mode: None,
        library: "libcrypto",
    },
    SymbolRule {
        name: "RC4",
        primitive: "symmetric-cipher",
        algorithm: "RC4",
        key_size_bits: None,
        mode: None,
        library: "libcrypto",
    },
    SymbolRule {
        name: "EVP_bf_cbc",
        primitive: "symmetric-cipher",
        algorithm: "Blowfish",
        key_size_bits: None,
        mode: Some("CBC"),
        library: "libcrypto",
    },
    SymbolRule {
        name: "EVP_aes_128_cbc",
        primitive: "symmetric-cipher",
        algorithm: "AES",
        key_size_bits: Some(128),
        mode: Some("CBC"),
        library: "libcrypto",
    },
    SymbolRule {
        name: "EVP_aes_128_gcm",
        primitive: "symmetric-cipher",
        algorithm: "AES",
        key_size_bits: Some(128),
        mode: Some("GCM"),
        library: "libcrypto",
    },
    SymbolRule {
        name: "EVP_aes_192_cbc",
        primitive: "symmetric-cipher",
        algorithm: "AES",
        key_size_bits: Some(192),
        mode: Some("CBC"),
        library: "libcrypto",
    },
    SymbolRule {
        name: "EVP_aes_256_cbc",
        primitive: "symmetric-cipher",
        algorithm: "AES",
        key_size_bits: Some(256),
        mode: Some("CBC"),
        library: "libcrypto",
    },
    SymbolRule {
        name: "EVP_aes_256_gcm",
        primitive: "symmetric-cipher",
        algorithm: "AES",
        key_size_bits: Some(256),
        mode: Some("GCM"),
        library: "libcrypto",
    },
    SymbolRule {
        name: "EVP_chacha20_poly1305",
        primitive: "symmetric-cipher",
        algorithm: "CHACHA20-POLY1305",
        key_size_bits: Some(256),
        mode: None,
        library: "libcrypto",
    },
    SymbolRule {
        name: "RSA_generate_key",
        primitive: "asymmetric-key",
        algorithm: "RSA",
        key_size_bits: None,
        mode: None,
        library: "libcrypto",
    },
    SymbolRule {
        name: "RSA_generate_key_ex",
        primitive: "asymmetric-key",
        algorithm: "RSA",
        key_size_bits: None,
        mode: None,
        library: "libcrypto",
    },
    SymbolRule {
        name: "EVP_RSA_gen",
        primitive: "asymmetric-key",
        algorithm: "RSA",
        key_size_bits: None,
        mode: None,
        library: "libcrypto",
    },
    SymbolRule {
        name: "RSA_public_encrypt",
        primitive: "asymmetric-key",
        algorithm: "RSA",
        key_size_bits: None,
        mode: None,
        library: "libcrypto",
    },
    SymbolRule {
        name: "EC_KEY_new_by_curve_name",
        primitive: "asymmetric-key",
        algorithm: "ECDSA",
        key_size_bits: None,
        mode: None,
        library: "libcrypto",
    },
    SymbolRule {
        name: "ECDSA_sign",
        primitive: "signature",
        algorithm: "ECDSA",
        key_size_bits: None,
        mode: None,
        library: "libcrypto",
    },
    SymbolRule {
        name: "SSL_CTX_set_cipher_list",
        primitive: "cipher-suite",
        algorithm: "OpenSSL-CipherList",
        key_size_bits: None,
        mode: None,
        library: "libssl",
    },
    SymbolRule {
        name: "SSL_CTX_set_min_proto_version",
        primitive: "tls-protocol",
        algorithm: "OpenSSL-MinProtoVersion",
        key_size_bits: None,
        mode: None,
        library: "libssl",
    },
    SymbolRule {
        name: "TLSv1_method",
        primitive: "tls-protocol",
        algorithm: "TLS 1.0",
        key_size_bits: None,
        mode: None,
        library: "libssl",
    },
    SymbolRule {
        name: "TLSv1_1_method",
        primitive: "tls-protocol",
        algorithm: "TLS 1.1",
        key_size_bits: None,
        mode: None,
        library: "libssl",
    },
    SymbolRule {
        name: "SSLv3_method",
        primitive: "tls-protocol",
        algorithm: "SSL 3.0",
        key_size_bits: None,
        mode: None,
        library: "libssl",
    },
];

fn normalize_symbol_name(raw: &str) -> &str {
    let without_version = raw.split('@').next().unwrap_or(raw);
    without_version.trim_start_matches('_')
}

fn is_crypto_library_name(lib: &str) -> bool {
    let lower = lib.to_ascii_lowercase();
    lower.contains("libcrypto")
        || lower.contains("libssl")
        || lower.contains("libmbedcrypto")
        || lower.contains("libmbedtls")
        || lower.contains("libgcrypt")
        || lower.contains("libsodium")
        || lower.contains("libwolfssl")
}

pub fn scan_object_symbols(
    location: &str,
    object: &Object<'_>,
    binary_format: &str,
) -> Vec<RawFinding> {
    let mut symbol_names: Vec<(String, &'static str)> = Vec::new();
    let mut libraries: Vec<String> = Vec::new();

    match object {
        Object::Elf(elf) => {
            for lib in &elf.libraries {
                libraries.push((*lib).to_string());
            }
            for sym in &elf.dynsyms {
                if let Some(name) = elf.dynstrtab.get_at(sym.st_name) {
                    if !name.is_empty() {
                        symbol_names.push((name.to_string(), "elf-dynsym"));
                    }
                }
            }
            for sym in &elf.syms {
                if let Some(name) = elf.strtab.get_at(sym.st_name) {
                    if !name.is_empty() {
                        symbol_names.push((name.to_string(), "elf-symtab"));
                    }
                }
            }
        }
        Object::PE(pe) => {
            for imp in &pe.imports {
                libraries.push(imp.dll.to_string());
                symbol_names.push((imp.name.to_string(), "pe-import"));
            }
            for exp in &pe.exports {
                if let Some(name) = exp.name {
                    symbol_names.push((name.to_string(), "pe-export"));
                }
            }
        }
        Object::Mach(goblin::mach::Mach::Binary(mach)) => {
            for lib in &mach.libs {
                libraries.push((*lib).to_string());
            }
            if let Some(syms) = mach.symbols.as_ref() {
                for (name, _) in syms.iter().flatten() {
                    if !name.is_empty() {
                        symbol_names.push((name.to_string(), "macho-sym"));
                    }
                }
            }
        }
        _ => {}
    }

    let ts = utc_timestamp_now();
    let mut findings = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    for lib in libraries {
        if is_crypto_library_name(&lib) && seen.insert(format!("lib:{lib}")) {
            let mut metadata = BTreeMap::new();
            metadata.insert(
                "detection_kind".to_string(),
                Value::String("linked-library".to_string()),
            );
            metadata.insert(
                "binary_format".to_string(),
                Value::String(binary_format.to_string()),
            );
            findings.push(RawFinding {
                schema_version: "1.0.0".to_string(),
                finding_id: make_finding_id(location, &format!("lib:{lib}")),
                source_type: SourceType::Binary,
                timestamp: ts.clone(),
                asset: AssetInfo {
                    location: location.to_string(),
                    language: Some("unknown".to_string()),
                    symbol: None,
                },
                crypto: CryptoInfo {
                    primitive: "library-import".to_string(),
                    algorithm: lib.clone(),
                    key_size_bits: None,
                    mode: None,
                    library: Some(lib),
                    api_call: None,
                },
                confidence: Confidence::Medium,
                metadata,
            });
        }
    }

    for (raw_name, table_kind) in symbol_names {
        let trimmed = raw_name.split('@').next().unwrap_or(&raw_name);
        let norm_no_underscore = normalize_symbol_name(&raw_name);
        let matched = SYMBOL_RULES
            .iter()
            .find(|r| r.name == trimmed || r.name == norm_no_underscore);

        let Some(rule) = matched else {
            continue;
        };
        if !seen.insert(format!("sym:{}", rule.name)) {
            continue;
        }

        let mut metadata = BTreeMap::new();
        metadata.insert(
            "detection_kind".to_string(),
            Value::String(table_kind.to_string()),
        );
        metadata.insert(
            "binary_format".to_string(),
            Value::String(binary_format.to_string()),
        );

        findings.push(RawFinding {
            schema_version: "1.0.0".to_string(),
            finding_id: make_finding_id(location, &format!("sym:{}", rule.name)),
            source_type: SourceType::Binary,
            timestamp: ts.clone(),
            asset: AssetInfo {
                location: location.to_string(),
                language: Some("unknown".to_string()),
                symbol: Some(raw_name.clone()),
            },
            crypto: CryptoInfo {
                primitive: rule.primitive.to_string(),
                algorithm: rule.algorithm.to_string(),
                key_size_bits: rule.key_size_bits,
                mode: rule.mode.map(str::to_string),
                library: Some(rule.library.to_string()),
                api_call: Some(rule.name.to_string()),
            },
            confidence: Confidence::High,
            metadata,
        });
    }

    findings
}
