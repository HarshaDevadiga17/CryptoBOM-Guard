use crate::finding::{
    make_finding_id, utc_timestamp_now, AssetInfo, Confidence, CryptoInfo, RawFinding, SourceType,
};
use crate::normalize::build_crypto_info;
use crate::scanner::SupportedLanguage;
use std::collections::{BTreeMap, HashMap};
use streaming_iterator::StreamingIterator;
use tree_sitter::{Node, Query, QueryCursor, Tree};

struct MatchContext<'a> {
    lang: SupportedLanguage,
    location: &'a str,
    source: &'a str,
    timestamp: &'a str,
}

impl<'a> MatchContext<'a> {
    fn node_text(&self, node: Node<'_>) -> &'a str {
        node.utf8_text(self.source.as_bytes()).unwrap_or("")
    }

    fn make_finding(
        &self,
        node: Node<'_>,
        crypto: CryptoInfo,
        confidence: Confidence,
    ) -> RawFinding {
        let pos = node.start_position();
        let line = pos.row + 1;
        let column = pos.column + 1;
        RawFinding {
            schema_version: "1.0.0".to_string(),
            finding_id: make_finding_id(self.lang.as_str(), self.location, line, column),
            source_type: SourceType::Ast,
            timestamp: self.timestamp.to_string(),
            asset: AssetInfo {
                location: self.location.to_string(),
                language: Some(self.lang.as_str().to_string()),
                line: Some(line),
                column: Some(column),
                symbol: enclosing_symbol(node, self.source, self.lang),
            },
            crypto,
            confidence,
            metadata: BTreeMap::new(),
        }
    }
}

pub fn extract_findings(
    lang: SupportedLanguage,
    location: &str,
    source: &str,
    tree: &Tree,
) -> Vec<RawFinding> {
    let timestamp = utc_timestamp_now();
    let ctx = MatchContext {
        lang,
        location,
        source,
        timestamp: &timestamp,
    };

    match lang {
        SupportedLanguage::Java => extract_java(&ctx, tree),
        SupportedLanguage::Python => extract_python(&ctx, tree),
        SupportedLanguage::Go => extract_go(&ctx, tree),
        SupportedLanguage::Cpp => extract_cpp(&ctx, tree),
    }
}

fn extract_java(ctx: &MatchContext<'_>, tree: &Tree) -> Vec<RawFinding> {
    let mut findings = Vec::new();
    let language = SupportedLanguage::Java.ts_language();
    let query_src = "(import_declaration) @import\n(method_invocation) @call";
    let Ok(query) = Query::new(&language, query_src) else {
        return findings;
    };

    let import_idx = query.capture_index_for_name("import");
    let call_idx = query.capture_index_for_name("call");
    let mut cursor = QueryCursor::new();
    let mut matches = cursor.matches(&query, tree.root_node(), ctx.source.as_bytes());

    let mut var_alg_hints: HashMap<String, String> = HashMap::new();

    while let Some(mat) = matches.next() {
        for cap in mat.captures {
            if Some(cap.index) == import_idx {
                let raw = ctx.node_text(cap.node).trim();
                let pkg = raw
                    .trim_start_matches("import")
                    .trim()
                    .trim_start_matches("static")
                    .trim()
                    .trim_end_matches(';')
                    .trim();
                if is_java_crypto_import(pkg) {
                    findings.push(ctx.make_finding(
                        cap.node,
                        CryptoInfo {
                            primitive: "library-import".to_string(),
                            algorithm: pkg.to_string(),
                            key_size_bits: None,
                            mode: None,
                            padding: None,
                            library: Some(pkg.to_string()),
                            api_call: Some(raw.to_string()),
                        },
                        Confidence::Medium,
                    ));
                }
            } else if Some(cap.index) == call_idx {
                if let Some(finding) = parse_java_call(ctx, cap.node, &mut var_alg_hints) {
                    findings.push(finding);
                }
            }
        }
    }

    findings
}

fn is_java_crypto_import(pkg: &str) -> bool {
    pkg.starts_with("javax.crypto.")
        || pkg.starts_with("java.security.")
        || pkg.starts_with("org.bouncycastle.")
}

fn parse_java_call(
    ctx: &MatchContext<'_>,
    node: Node<'_>,
    var_alg_hints: &mut HashMap<String, String>,
) -> Option<RawFinding> {
    let method = node
        .child_by_field_name("name")
        .map(|n| ctx.node_text(n))
        .unwrap_or("");
    let object = node
        .child_by_field_name("object")
        .map(|n| ctx.node_text(n))
        .unwrap_or("");
    let args_node = node.child_by_field_name("arguments")?;
    let args = collect_named_children(args_node);
    let call_text = ctx.node_text(node).to_string();

    let obj_short = object.rsplit('.').next().unwrap_or(object);

    if method == "getInstance" {
        let alg_arg = args
            .first()
            .and_then(|n| unquote_literal(ctx.node_text(*n)))?;
        let (primitive_hint, library) = match obj_short {
            "Cipher" => (Some("symmetric-cipher"), "javax.crypto.Cipher"),
            "MessageDigest" => (Some("hash"), "java.security.MessageDigest"),
            "KeyPairGenerator" => (Some("asymmetric-key"), "java.security.KeyPairGenerator"),
            "KeyGenerator" => (Some("symmetric-cipher"), "javax.crypto.KeyGenerator"),
            "Signature" => (Some("signature"), "java.security.Signature"),
            "Mac" => (Some("signature"), "javax.crypto.Mac"),
            "SecretKeyFactory" => (Some("symmetric-cipher"), "javax.crypto.SecretKeyFactory"),
            "SSLContext" => (Some("tls-protocol"), "javax.net.ssl.SSLContext"),
            _ => return None,
        };

        if let Some(assigned_var) = parent_assigned_identifier(node, ctx.source) {
            var_alg_hints.insert(assigned_var, alg_arg.clone());
        }

        return Some(ctx.make_finding(
            node,
            build_crypto_info(
                &alg_arg,
                primitive_hint,
                None,
                Some(library.to_string()),
                Some(call_text),
            ),
            Confidence::High,
        ));
    }

    if (method == "initialize" || method == "init") && !args.is_empty() {
        if let Some(bits) = args
            .first()
            .and_then(|n| parse_u32_literal(ctx.node_text(*n)))
        {
            let alg = var_alg_hints
                .get(object)
                .cloned()
                .unwrap_or_else(|| "RSA".to_string());
            return Some(ctx.make_finding(
                node,
                build_crypto_info(
                    &alg,
                    Some("asymmetric-key"),
                    Some(bits),
                    Some("java.security.KeyPairGenerator".to_string()),
                    Some(call_text),
                ),
                if var_alg_hints.contains_key(object) {
                    Confidence::High
                } else {
                    Confidence::Medium
                },
            ));
        }
    }

    None
}

fn extract_python(ctx: &MatchContext<'_>, tree: &Tree) -> Vec<RawFinding> {
    let mut findings = Vec::new();
    let language = SupportedLanguage::Python.ts_language();
    let query_src = "(import_statement) @import\n(import_from_statement) @import\n(call) @call";
    let Ok(query) = Query::new(&language, query_src) else {
        return findings;
    };

    let import_idx = query.capture_index_for_name("import");
    let call_idx = query.capture_index_for_name("call");
    let mut cursor = QueryCursor::new();
    let mut matches = cursor.matches(&query, tree.root_node(), ctx.source.as_bytes());

    while let Some(mat) = matches.next() {
        for cap in mat.captures {
            if Some(cap.index) == import_idx {
                let raw = ctx.node_text(cap.node).trim();
                if let Some(lib) = detect_python_crypto_import(raw) {
                    findings.push(ctx.make_finding(
                        cap.node,
                        CryptoInfo {
                            primitive: "library-import".to_string(),
                            algorithm: lib.clone(),
                            key_size_bits: None,
                            mode: None,
                            padding: None,
                            library: Some(lib),
                            api_call: Some(raw.to_string()),
                        },
                        Confidence::Medium,
                    ));
                }
            } else if Some(cap.index) == call_idx {
                if let Some(finding) = parse_python_call(ctx, cap.node) {
                    findings.push(finding);
                }
            }
        }
    }

    findings
}

fn detect_python_crypto_import(stmt: &str) -> Option<String> {
    const PREFIXES: &[&str] = &[
        "hashlib",
        "hmac",
        "ssl",
        "cryptography",
        "Crypto",
        "Cryptodome",
    ];
    let tokens: Vec<&str> = stmt.split_whitespace().collect();
    let module = match tokens.as_slice() {
        ["import", m, ..] => *m,
        ["from", m, ..] => *m,
        _ => return None,
    };
    let clean = module.trim_end_matches(',');
    if PREFIXES
        .iter()
        .any(|p| clean == *p || clean.starts_with(&format!("{p}.")))
    {
        Some(clean.to_string())
    } else {
        None
    }
}

fn parse_python_call(ctx: &MatchContext<'_>, node: Node<'_>) -> Option<RawFinding> {
    let func_node = node.child_by_field_name("function")?;
    let args_node = node.child_by_field_name("arguments")?;
    let func_text = ctx.node_text(func_node).trim();
    let call_text = ctx.node_text(node).to_string();
    let args = collect_named_children(args_node);

    match func_text {
        "hashlib.md5" | "hashlib.sha1" | "hashlib.sha224" | "hashlib.sha256" | "hashlib.sha384"
        | "hashlib.sha512" => {
            let alg = func_text.trim_start_matches("hashlib.");
            Some(ctx.make_finding(
                node,
                build_crypto_info(
                    alg,
                    Some("hash"),
                    None,
                    Some("hashlib".to_string()),
                    Some(call_text),
                ),
                Confidence::High,
            ))
        }
        "hashlib.new" => {
            let alg = args
                .first()
                .and_then(|n| unquote_literal(ctx.node_text(*n)))?;
            Some(ctx.make_finding(
                node,
                build_crypto_info(
                    &alg,
                    Some("hash"),
                    None,
                    Some("hashlib".to_string()),
                    Some(call_text),
                ),
                Confidence::High,
            ))
        }
        "rsa.generate_private_key" => {
            let key_bits = find_keyword_u32(ctx, &args, "key_size").or_else(|| {
                args.get(1)
                    .and_then(|n| parse_u32_literal(ctx.node_text(*n)))
            });
            Some(ctx.make_finding(
                node,
                build_crypto_info(
                    "RSA",
                    Some("asymmetric-key"),
                    key_bits,
                    Some("cryptography.hazmat.primitives.asymmetric.rsa".to_string()),
                    Some(call_text),
                ),
                Confidence::High,
            ))
        }
        "DES.new" | "DES3.new" | "ARC4.new" | "Blowfish.new" | "AES.new" => {
            let alg = func_text.trim_end_matches(".new");
            let mapped = if alg == "DES3" { "3DES" } else { alg };
            Some(ctx.make_finding(
                node,
                build_crypto_info(
                    mapped,
                    Some("symmetric-cipher"),
                    None,
                    Some(format!("Crypto.Cipher.{alg}")),
                    Some(call_text),
                ),
                Confidence::High,
            ))
        }
        "algorithms.TripleDES" | "algorithms.Blowfish" | "algorithms.ARC4" | "algorithms.AES" => {
            let alg = func_text.trim_start_matches("algorithms.");
            Some(ctx.make_finding(
                node,
                build_crypto_info(
                    alg,
                    Some("symmetric-cipher"),
                    None,
                    Some("cryptography.hazmat.primitives.ciphers".to_string()),
                    Some(call_text),
                ),
                Confidence::High,
            ))
        }
        _ => None,
    }
}

fn extract_go(ctx: &MatchContext<'_>, tree: &Tree) -> Vec<RawFinding> {
    let mut findings = Vec::new();
    let language = SupportedLanguage::Go.ts_language();
    let query_src = "(import_spec) @import\n(call_expression) @call\n(composite_literal) @lit";
    let Ok(query) = Query::new(&language, query_src) else {
        return findings;
    };

    let import_idx = query.capture_index_for_name("import");
    let call_idx = query.capture_index_for_name("call");
    let lit_idx = query.capture_index_for_name("lit");
    let mut cursor = QueryCursor::new();
    let mut matches = cursor.matches(&query, tree.root_node(), ctx.source.as_bytes());

    while let Some(mat) = matches.next() {
        for cap in mat.captures {
            if Some(cap.index) == import_idx {
                if let Some(path_node) = cap.node.child_by_field_name("path") {
                    if let Some(pkg) = unquote_literal(ctx.node_text(path_node)) {
                        if is_go_crypto_import(&pkg) {
                            findings.push(ctx.make_finding(
                                cap.node,
                                CryptoInfo {
                                    primitive: "library-import".to_string(),
                                    algorithm: pkg.clone(),
                                    key_size_bits: None,
                                    mode: None,
                                    padding: None,
                                    library: Some(pkg),
                                    api_call: Some(ctx.node_text(cap.node).trim().to_string()),
                                },
                                Confidence::Medium,
                            ));
                        }
                    }
                }
            } else if Some(cap.index) == call_idx {
                if let Some(finding) = parse_go_call(ctx, cap.node) {
                    findings.push(finding);
                }
            } else if Some(cap.index) == lit_idx {
                findings.extend(parse_go_tls_config(ctx, cap.node));
            }
        }
    }

    findings
}

fn is_go_crypto_import(pkg: &str) -> bool {
    pkg.starts_with("crypto/") || pkg.starts_with("golang.org/x/crypto/")
}

fn parse_go_call(ctx: &MatchContext<'_>, node: Node<'_>) -> Option<RawFinding> {
    let func_node = node.child_by_field_name("function")?;
    let args_node = node.child_by_field_name("arguments")?;
    let func_text = ctx.node_text(func_node).trim();
    let call_text = ctx.node_text(node).to_string();
    let args = collect_named_children(args_node);

    match func_text {
        "md5.New" | "md5.Sum" => Some(ctx.make_finding(
            node,
            build_crypto_info(
                "MD5",
                Some("hash"),
                None,
                Some("crypto/md5".to_string()),
                Some(call_text),
            ),
            Confidence::High,
        )),
        "sha1.New" | "sha1.Sum" => Some(ctx.make_finding(
            node,
            build_crypto_info(
                "SHA-1",
                Some("hash"),
                None,
                Some("crypto/sha1".to_string()),
                Some(call_text),
            ),
            Confidence::High,
        )),
        "sha256.New" | "sha256.Sum256" => Some(ctx.make_finding(
            node,
            build_crypto_info(
                "SHA-256",
                Some("hash"),
                None,
                Some("crypto/sha256".to_string()),
                Some(call_text),
            ),
            Confidence::High,
        )),
        "sha512.New" | "sha512.Sum512" => Some(ctx.make_finding(
            node,
            build_crypto_info(
                "SHA-512",
                Some("hash"),
                None,
                Some("crypto/sha512".to_string()),
                Some(call_text),
            ),
            Confidence::High,
        )),
        "des.NewCipher" => Some(ctx.make_finding(
            node,
            build_crypto_info(
                "DES",
                Some("symmetric-cipher"),
                Some(56),
                Some("crypto/des".to_string()),
                Some(call_text),
            ),
            Confidence::High,
        )),
        "des.NewTripleDESCipher" => Some(ctx.make_finding(
            node,
            build_crypto_info(
                "3DES",
                Some("symmetric-cipher"),
                Some(168),
                Some("crypto/des".to_string()),
                Some(call_text),
            ),
            Confidence::High,
        )),
        "rc4.NewCipher" => Some(ctx.make_finding(
            node,
            build_crypto_info(
                "RC4",
                Some("symmetric-cipher"),
                None,
                Some("crypto/rc4".to_string()),
                Some(call_text),
            ),
            Confidence::High,
        )),
        "aes.NewCipher" => Some(ctx.make_finding(
            node,
            build_crypto_info(
                "AES",
                Some("symmetric-cipher"),
                None,
                Some("crypto/aes".to_string()),
                Some(call_text),
            ),
            Confidence::High,
        )),
        "rsa.GenerateKey" => {
            let bits = args
                .get(1)
                .and_then(|n| parse_u32_literal(ctx.node_text(*n)));
            Some(ctx.make_finding(
                node,
                build_crypto_info(
                    "RSA",
                    Some("asymmetric-key"),
                    bits,
                    Some("crypto/rsa".to_string()),
                    Some(call_text),
                ),
                Confidence::High,
            ))
        }
        "ecdsa.GenerateKey" => {
            let bits = args
                .first()
                .and_then(|n| go_elliptic_bits(ctx.node_text(*n)));
            Some(ctx.make_finding(
                node,
                build_crypto_info(
                    "ECDSA",
                    Some("asymmetric-key"),
                    bits,
                    Some("crypto/ecdsa".to_string()),
                    Some(call_text),
                ),
                Confidence::High,
            ))
        }
        _ => None,
    }
}

fn go_elliptic_bits(curve_expr: &str) -> Option<u32> {
    if curve_expr.contains("P224") {
        Some(224)
    } else if curve_expr.contains("P256") {
        Some(256)
    } else if curve_expr.contains("P384") {
        Some(384)
    } else if curve_expr.contains("P521") {
        Some(521)
    } else {
        None
    }
}

fn parse_go_tls_config(ctx: &MatchContext<'_>, node: Node<'_>) -> Vec<RawFinding> {
    let mut findings = Vec::new();
    let Some(type_node) = node.child_by_field_name("type") else {
        return findings;
    };
    let type_text = ctx.node_text(type_node).trim();
    if type_text != "tls.Config" && type_text != "Config" {
        return findings;
    }
    let Some(body_node) = node.child_by_field_name("body") else {
        return findings;
    };

    for elem in collect_named_children(body_node) {
        if elem.kind() != "keyed_element" {
            continue;
        }
        let children = collect_named_children(elem);
        if children.len() < 2 {
            continue;
        }
        let key = ctx.node_text(children[0]).trim();
        let val = ctx.node_text(children[1]).trim();

        if key == "MinVersion" || key == "MaxVersion" {
            if let Some(tls_ver) = map_go_tls_version(val) {
                findings.push(ctx.make_finding(
                    elem,
                    CryptoInfo {
                        primitive: "tls-protocol".to_string(),
                        algorithm: tls_ver.to_string(),
                        key_size_bits: None,
                        mode: None,
                        padding: None,
                        library: Some("crypto/tls".to_string()),
                        api_call: Some(format!("tls.Config.{key}: {val}")),
                    },
                    Confidence::High,
                ));
            }
        } else if key == "CipherSuites" {
            for suite in val
                .split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '.')
                .filter(|tok| tok.contains("TLS_"))
            {
                let clean = suite.trim_start_matches("tls.");
                findings.push(ctx.make_finding(
                    elem,
                    CryptoInfo {
                        primitive: "cipher-suite".to_string(),
                        algorithm: clean.to_string(),
                        key_size_bits: None,
                        mode: None,
                        padding: None,
                        library: Some("crypto/tls".to_string()),
                        api_call: Some(format!("tls.Config.CipherSuites: {clean}")),
                    },
                    Confidence::High,
                ));
            }
        }
    }

    findings
}

fn map_go_tls_version(val: &str) -> Option<&'static str> {
    match val {
        "tls.VersionSSL30" => Some("SSL 3.0"),
        "tls.VersionTLS10" => Some("TLS 1.0"),
        "tls.VersionTLS11" => Some("TLS 1.1"),
        "tls.VersionTLS12" => Some("TLS 1.2"),
        "tls.VersionTLS13" => Some("TLS 1.3"),
        _ => None,
    }
}

fn extract_cpp(ctx: &MatchContext<'_>, tree: &Tree) -> Vec<RawFinding> {
    let mut findings = Vec::new();
    let language = SupportedLanguage::Cpp.ts_language();
    let query_src = "(preproc_include) @include\n(call_expression) @call";
    let Ok(query) = Query::new(&language, query_src) else {
        return findings;
    };

    let include_idx = query.capture_index_for_name("include");
    let call_idx = query.capture_index_for_name("call");
    let mut cursor = QueryCursor::new();
    let mut matches = cursor.matches(&query, tree.root_node(), ctx.source.as_bytes());

    while let Some(mat) = matches.next() {
        for cap in mat.captures {
            if Some(cap.index) == include_idx {
                if let Some(path_node) = cap.node.child_by_field_name("path") {
                    let raw_path = ctx.node_text(path_node).trim();
                    let header = raw_path
                        .trim_start_matches(['<', '"'])
                        .trim_end_matches(['>', '"']);
                    if is_cpp_crypto_header(header) {
                        findings.push(ctx.make_finding(
                            cap.node,
                            CryptoInfo {
                                primitive: "library-import".to_string(),
                                algorithm: header.to_string(),
                                key_size_bits: None,
                                mode: None,
                                padding: None,
                                library: Some(header.to_string()),
                                api_call: Some(ctx.node_text(cap.node).trim().to_string()),
                            },
                            Confidence::Medium,
                        ));
                    }
                }
            } else if Some(cap.index) == call_idx {
                if let Some(finding) = parse_cpp_call(ctx, cap.node) {
                    findings.push(finding);
                }
            }
        }
    }

    findings
}

fn is_cpp_crypto_header(header: &str) -> bool {
    header.starts_with("openssl/")
        || header.starts_with("mbedtls/")
        || header.starts_with("wolfssl/")
        || header == "sodium.h"
        || header == "gcrypt.h"
}

fn parse_cpp_call(ctx: &MatchContext<'_>, node: Node<'_>) -> Option<RawFinding> {
    let func_node = node.child_by_field_name("function")?;
    let args_node = node.child_by_field_name("arguments")?;
    let func_text = ctx.node_text(func_node).trim();
    let call_text = ctx.node_text(node).to_string();
    let args = collect_named_children(args_node);

    let (alg, primitive_hint, explicit_bits, mode) = match func_text {
        "EVP_md5" | "MD5" | "MD5_Init" => ("MD5", Some("hash"), None, None),
        "EVP_sha1" | "SHA1" | "SHA1_Init" => ("SHA-1", Some("hash"), None, None),
        "EVP_sha224" => ("SHA-224", Some("hash"), None, None),
        "EVP_sha256" | "SHA256" => ("SHA-256", Some("hash"), None, None),
        "EVP_sha384" => ("SHA-384", Some("hash"), None, None),
        "EVP_sha512" | "SHA512" => ("SHA-512", Some("hash"), None, None),
        "EVP_des_cbc" | "DES_ncbc_encrypt" | "DES_cbc_encrypt" => {
            ("DES", Some("symmetric-cipher"), Some(56), Some("CBC"))
        }
        "EVP_des_ecb" | "DES_ecb_encrypt" | "DES_set_key" => {
            ("DES", Some("symmetric-cipher"), Some(56), Some("ECB"))
        }
        "EVP_des_ede3_cbc" => ("3DES", Some("symmetric-cipher"), Some(168), Some("CBC")),
        "EVP_rc4" | "RC4" | "RC4_set_key" => ("RC4", Some("symmetric-cipher"), None, None),
        "EVP_bf_cbc" => ("Blowfish", Some("symmetric-cipher"), None, Some("CBC")),
        "EVP_aes_128_cbc" => ("AES", Some("symmetric-cipher"), Some(128), Some("CBC")),
        "EVP_aes_128_gcm" => ("AES", Some("symmetric-cipher"), Some(128), Some("GCM")),
        "EVP_aes_192_cbc" => ("AES", Some("symmetric-cipher"), Some(192), Some("CBC")),
        "EVP_aes_256_cbc" => ("AES", Some("symmetric-cipher"), Some(256), Some("CBC")),
        "EVP_aes_256_gcm" => ("AES", Some("symmetric-cipher"), Some(256), Some("GCM")),
        "EVP_chacha20_poly1305" => (
            "CHACHA20-POLY1305",
            Some("symmetric-cipher"),
            Some(256),
            None,
        ),
        "RSA_generate_key" | "EVP_RSA_gen" => {
            let bits = args
                .first()
                .and_then(|n| parse_u32_literal(ctx.node_text(*n)));
            ("RSA", Some("asymmetric-key"), bits, None)
        }
        "RSA_generate_key_ex" => {
            let bits = args
                .get(1)
                .and_then(|n| parse_u32_literal(ctx.node_text(*n)));
            ("RSA", Some("asymmetric-key"), bits, None)
        }
        "SSL_CTX_set_cipher_list" => {
            let cipher_str = args
                .get(1)
                .and_then(|n| unquote_literal(ctx.node_text(*n)))?;
            return Some(ctx.make_finding(
                node,
                CryptoInfo {
                    primitive: "cipher-suite".to_string(),
                    algorithm: cipher_str,
                    key_size_bits: None,
                    mode: None,
                    padding: None,
                    library: Some("openssl/ssl.h".to_string()),
                    api_call: Some(call_text),
                },
                Confidence::High,
            ));
        }
        "SSL_CTX_set_min_proto_version" => {
            let ver = args.get(1).map(|n| ctx.node_text(*n).trim())?;
            let mapped = match ver {
                "SSL3_VERSION" => "SSL 3.0",
                "TLS1_VERSION" => "TLS 1.0",
                "TLS1_1_VERSION" => "TLS 1.1",
                "TLS1_2_VERSION" => "TLS 1.2",
                "TLS1_3_VERSION" => "TLS 1.3",
                _ => ver,
            };
            return Some(ctx.make_finding(
                node,
                CryptoInfo {
                    primitive: "tls-protocol".to_string(),
                    algorithm: mapped.to_string(),
                    key_size_bits: None,
                    mode: None,
                    padding: None,
                    library: Some("openssl/ssl.h".to_string()),
                    api_call: Some(call_text),
                },
                Confidence::High,
            ));
        }
        _ => return None,
    };

    let mut info = build_crypto_info(
        alg,
        primitive_hint,
        explicit_bits,
        Some("openssl".to_string()),
        Some(call_text),
    );
    if info.mode.is_none() {
        info.mode = mode.map(str::to_string);
    }

    Some(ctx.make_finding(node, info, Confidence::High))
}

fn find_keyword_u32(ctx: &MatchContext<'_>, args: &[Node<'_>], key_name: &str) -> Option<u32> {
    for arg in args {
        if arg.kind() == "keyword_argument" {
            let name = arg
                .child_by_field_name("name")
                .map(|n| ctx.node_text(n))
                .unwrap_or("");
            if name == key_name {
                return arg
                    .child_by_field_name("value")
                    .and_then(|v| parse_u32_literal(ctx.node_text(v)));
            }
        }
    }
    None
}

fn collect_named_children(node: Node<'_>) -> Vec<Node<'_>> {
    let mut cursor = node.walk();
    node.named_children(&mut cursor).collect()
}

fn unquote_literal(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.len() >= 2
        && ((trimmed.starts_with('"') && trimmed.ends_with('"'))
            || (trimmed.starts_with('\'') && trimmed.ends_with('\'')))
    {
        Some(trimmed[1..trimmed.len() - 1].to_string())
    } else {
        None
    }
}

fn parse_u32_literal(raw: &str) -> Option<u32> {
    raw.trim().replace('_', "").parse::<u32>().ok()
}

fn parent_assigned_identifier(node: Node<'_>, source: &str) -> Option<String> {
    let parent = node.parent()?;
    if parent.kind() == "variable_declarator" {
        return parent
            .child_by_field_name("name")
            .and_then(|n| n.utf8_text(source.as_bytes()).ok())
            .map(str::to_string);
    }
    if parent.kind() == "assignment_expression" {
        return parent
            .child_by_field_name("left")
            .and_then(|n| n.utf8_text(source.as_bytes()).ok())
            .map(str::to_string);
    }
    None
}

fn enclosing_symbol(node: Node<'_>, source: &str, lang: SupportedLanguage) -> Option<String> {
    let target_kinds: &[&str] = match lang {
        SupportedLanguage::Java => &["method_declaration", "constructor_declaration"],
        SupportedLanguage::Python => &["function_definition", "class_definition"],
        SupportedLanguage::Go => &["function_declaration", "method_declaration"],
        SupportedLanguage::Cpp => &["function_definition"],
    };

    let mut cur = node.parent();
    while let Some(parent) = cur {
        if target_kinds.contains(&parent.kind()) {
            if let Some(name_node) = parent.child_by_field_name("name") {
                if let Ok(name) = name_node.utf8_text(source.as_bytes()) {
                    return Some(name.to_string());
                }
            }
            if lang == SupportedLanguage::Cpp {
                if let Some(name) = extract_cpp_function_name(parent, source) {
                    return Some(name);
                }
            }
        }
        cur = parent.parent();
    }
    None
}

fn extract_cpp_function_name(func_def: Node<'_>, source: &str) -> Option<String> {
    let mut decl = func_def.child_by_field_name("declarator")?;
    loop {
        match decl.kind() {
            "function_declarator" => {
                let inner = decl.child_by_field_name("declarator")?;
                return inner
                    .utf8_text(source.as_bytes())
                    .ok()
                    .map(|s| s.trim().to_string());
            }
            "pointer_declarator" | "reference_declarator" | "parenthesized_declarator" => {
                decl = decl.child_by_field_name("declarator")?;
            }
            _ => return None,
        }
    }
}
