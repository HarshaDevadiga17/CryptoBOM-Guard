use crate::finding::CryptoInfo;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizedCrypto {
    pub primitive: &'static str,
    pub algorithm: String,
    pub key_size_bits: Option<u32>,
    pub mode: Option<String>,
    pub padding: Option<String>,
}

/// Normalizes a raw algorithm or transformation string (e.g. `"DES/ECB/PKCS5Padding"`, `"sha-1"`).
pub fn normalize_algorithm_spec(raw: &str, primitive_hint: Option<&str>) -> NormalizedCrypto {
    let trimmed = raw.trim();
    let mut parts = trimmed.split('/');
    let base_raw = parts.next().unwrap_or(trimmed).trim();
    let mode = parts
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let padding = parts
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let key = base_raw.to_ascii_uppercase();
    let (primitive, algorithm, default_bits) = match key.as_str() {
        "MD2" | "MD4" | "MD5" => ("hash", key, None),
        "SHA-1" | "SHA1" | "SHA" => ("hash", "SHA-1".to_string(), None),
        "SHA-224" | "SHA224" => ("hash", "SHA-224".to_string(), None),
        "SHA-256" | "SHA256" => ("hash", "SHA-256".to_string(), None),
        "SHA-384" | "SHA384" => ("hash", "SHA-384".to_string(), None),
        "SHA-512" | "SHA512" => ("hash", "SHA-512".to_string(), None),
        "DES" => ("symmetric-cipher", "DES".to_string(), Some(56)),
        "DESEDE" | "3DES" | "TRIPLEDES" => ("symmetric-cipher", "3DES".to_string(), Some(168)),
        "RC2" => ("symmetric-cipher", "RC2".to_string(), None),
        "RC4" | "ARC4" | "ARCFOUR" => ("symmetric-cipher", "RC4".to_string(), None),
        "BLOWFISH" => ("symmetric-cipher", "Blowfish".to_string(), None),
        "AES" => ("symmetric-cipher", "AES".to_string(), None),
        "AES_128" | "AES-128" => ("symmetric-cipher", "AES".to_string(), Some(128)),
        "AES_192" | "AES-192" => ("symmetric-cipher", "AES".to_string(), Some(192)),
        "AES_256" | "AES-256" => ("symmetric-cipher", "AES".to_string(), Some(256)),
        "CHACHA20" | "CHACHA20-POLY1305" => ("symmetric-cipher", key, Some(256)),
        "RSA" => ("asymmetric-key", "RSA".to_string(), None),
        "DSA" => ("asymmetric-key", "DSA".to_string(), None),
        "EC" | "ECDSA" => ("asymmetric-key", "ECDSA".to_string(), None),
        "ED25519" => ("signature", "Ed25519".to_string(), Some(256)),
        "DH" | "DIFFIEHELLMAN" => ("key-exchange", "DH".to_string(), None),
        "ECDH" | "X25519" => ("key-exchange", key, None),
        "HMACMD5" => ("signature", "HMAC-MD5".to_string(), None),
        "HMACSHA1" => ("signature", "HMAC-SHA1".to_string(), None),
        "HMACSHA256" => ("signature", "HMAC-SHA256".to_string(), None),
        "SSL 3.0" | "TLS 1.0" | "TLS 1.1" | "TLS 1.2" | "TLS 1.3" => {
            ("tls-protocol", base_raw.to_string(), None)
        }
        _ => (
            match primitive_hint {
                Some("hash") => "hash",
                Some("symmetric-cipher") => "symmetric-cipher",
                Some("asymmetric-key") => "asymmetric-key",
                Some("signature") => "signature",
                Some("key-exchange") => "key-exchange",
                _ => "other",
            },
            base_raw.to_string(),
            None,
        ),
    };

    let resolved_primitive = match primitive_hint {
        Some("signature") if primitive == "asymmetric-key" => "signature",
        _ => primitive,
    };

    NormalizedCrypto {
        primitive: resolved_primitive,
        algorithm,
        key_size_bits: default_bits,
        mode,
        padding,
    }
}

pub fn build_crypto_info(
    spec: &str,
    primitive_hint: Option<&str>,
    explicit_key_bits: Option<u32>,
    library: Option<String>,
    api_call: Option<String>,
) -> CryptoInfo {
    let norm = normalize_algorithm_spec(spec, primitive_hint);
    CryptoInfo {
        primitive: norm.primitive.to_string(),
        algorithm: norm.algorithm,
        key_size_bits: explicit_key_bits.or(norm.key_size_bits),
        mode: norm.mode,
        padding: norm.padding,
        library,
        api_call,
    }
}

#[cfg(test)]
mod tests {
    use super::normalize_algorithm_spec;

    #[test]
    fn normalizes_java_cipher_transformation() {
        let norm = normalize_algorithm_spec("DES/ECB/PKCS5Padding", Some("symmetric-cipher"));
        assert_eq!(norm.algorithm, "DES");
        assert_eq!(norm.mode.as_deref(), Some("ECB"));
        assert_eq!(norm.padding.as_deref(), Some("PKCS5Padding"));
        assert_eq!(norm.key_size_bits, Some(56));
    }
}
