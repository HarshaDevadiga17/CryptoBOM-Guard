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
        SupportedLanguage::Go | SupportedLanguage::Cpp => Vec::new(),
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
        }
        cur = parent.parent();
    }
    None
}
