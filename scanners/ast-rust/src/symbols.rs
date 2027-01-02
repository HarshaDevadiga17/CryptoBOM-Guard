use crate::scanner::SupportedLanguage;
use std::collections::HashMap;
use tree_sitter::Node;

#[derive(Debug, Default)]
pub struct SymbolTable {
    strings: HashMap<(Option<String>, String), String>,
    ints: HashMap<(Option<String>, String), u32>,
    exprs: HashMap<(Option<String>, String), String>,
}

impl SymbolTable {
    pub fn collect(lang: SupportedLanguage, source: &str, root: Node<'_>) -> Self {
        let mut table = Self::default();
        visit_node(lang, source, root, &mut table);
        table
    }

    /// Resolves either a direct string literal or a local/file-level constant identifier.
    /// Returns `(resolved_string, resolved_from_var)`.
    pub fn resolve_string(
        &self,
        raw_expr: &str,
        scope: Option<&str>,
    ) -> Option<(String, Option<String>)> {
        if let Some(lit) = unquote_literal(raw_expr) {
            return Some((lit, None));
        }

        let ident = raw_expr.trim();
        if let Some(val) = self.lookup_string(ident, scope, 0) {
            return Some((val, Some(ident.to_string())));
        }
        None
    }

    /// Resolves either a direct integer literal or a local/file-level constant identifier.
    /// Returns `(resolved_u32, resolved_from_var)`.
    pub fn resolve_u32(
        &self,
        raw_expr: &str,
        scope: Option<&str>,
    ) -> Option<(u32, Option<String>)> {
        if let Some(val) = parse_u32_literal(raw_expr) {
            return Some((val, None));
        }

        let ident = raw_expr.trim();
        if let Some(val) = self.lookup_u32(ident, scope, 0) {
            return Some((val, Some(ident.to_string())));
        }
        None
    }

    /// Resolves a symbolic expression (such as Go `minVer := tls.VersionTLS10`) up to 3 hops.
    pub fn resolve_expr(&self, raw_expr: &str, scope: Option<&str>) -> (String, Option<String>) {
        let ident = raw_expr.trim();
        let mut current = ident.to_string();
        let mut resolved = false;

        for _ in 0..3 {
            if let Some(next) = self.lookup_expr(&current, scope) {
                current = next.to_string();
                resolved = true;
            } else {
                break;
            }
        }

        if resolved {
            (current, Some(ident.to_string()))
        } else {
            (ident.to_string(), None)
        }
    }

    fn lookup_string(&self, ident: &str, scope: Option<&str>, depth: u8) -> Option<String> {
        if depth > 3 {
            return None;
        }
        if let Some(sc) = scope {
            if let Some(val) = self.strings.get(&(Some(sc.to_string()), ident.to_string())) {
                return Some(val.clone());
            }
        }
        if let Some(val) = self.strings.get(&(None, ident.to_string())) {
            return Some(val.clone());
        }
        if let Some(next) = self.lookup_expr(ident, scope) {
            return self.lookup_string(next, scope, depth + 1);
        }
        None
    }

    fn lookup_u32(&self, ident: &str, scope: Option<&str>, depth: u8) -> Option<u32> {
        if depth > 3 {
            return None;
        }
        if let Some(sc) = scope {
            if let Some(val) = self.ints.get(&(Some(sc.to_string()), ident.to_string())) {
                return Some(*val);
            }
        }
        if let Some(val) = self.ints.get(&(None, ident.to_string())) {
            return Some(*val);
        }
        if let Some(next) = self.lookup_expr(ident, scope) {
            return self.lookup_u32(next, scope, depth + 1);
        }
        None
    }

    fn lookup_expr(&self, ident: &str, scope: Option<&str>) -> Option<&str> {
        if let Some(sc) = scope {
            if let Some(val) = self.exprs.get(&(Some(sc.to_string()), ident.to_string())) {
                return Some(val.as_str());
            }
        }
        self.exprs
            .get(&(None, ident.to_string()))
            .map(String::as_str)
    }

    fn insert_binding(&mut self, scope: Option<String>, name: &str, value_expr: &str) {
        let key_name = name.trim();
        let val = value_expr.trim();
        if key_name.is_empty() || val.is_empty() {
            return;
        }
        if let Some(s) = unquote_literal(val) {
            self.strings.insert((scope, key_name.to_string()), s);
        } else if let Some(n) = parse_u32_literal(val) {
            self.ints.insert((scope, key_name.to_string()), n);
        } else {
            self.exprs
                .insert((scope, key_name.to_string()), val.to_string());
        }
    }
}

fn visit_node(lang: SupportedLanguage, source: &str, node: Node<'_>, table: &mut SymbolTable) {
    let text = |n: Node<'_>| n.utf8_text(source.as_bytes()).unwrap_or("").trim();

    match lang {
        SupportedLanguage::Java => match node.kind() {
            "variable_declarator" => {
                if let (Some(name), Some(val)) = (
                    node.child_by_field_name("name"),
                    node.child_by_field_name("value"),
                ) {
                    let scope = enclosing_symbol(node, source, lang);
                    table.insert_binding(scope, text(name), text(val));
                }
            }
            "assignment_expression" => {
                if let (Some(left), Some(right)) = (
                    node.child_by_field_name("left"),
                    node.child_by_field_name("right"),
                ) {
                    let scope = enclosing_symbol(node, source, lang);
                    table.insert_binding(scope, text(left), text(right));
                }
            }
            _ => {}
        },
        SupportedLanguage::Python => {
            if node.kind() == "assignment" {
                if let (Some(left), Some(right)) = (
                    node.child_by_field_name("left"),
                    node.child_by_field_name("right"),
                ) {
                    let scope = enclosing_symbol(node, source, lang);
                    table.insert_binding(scope, text(left), text(right));
                }
            }
        }
        SupportedLanguage::Go => match node.kind() {
            "var_spec" | "const_spec" => {
                if let (Some(name), Some(val)) = (
                    node.child_by_field_name("name"),
                    node.child_by_field_name("value"),
                ) {
                    let scope = enclosing_symbol(node, source, lang);
                    insert_paired_go_lists(scope, name, val, source, table);
                }
            }
            "short_var_declaration" | "assignment_statement" => {
                if let (Some(left), Some(right)) = (
                    node.child_by_field_name("left"),
                    node.child_by_field_name("right"),
                ) {
                    let scope = enclosing_symbol(node, source, lang);
                    insert_paired_go_lists(scope, left, right, source, table);
                }
            }
            _ => {}
        },
        SupportedLanguage::Cpp => match node.kind() {
            "init_declarator" => {
                if let (Some(decl), Some(val)) = (
                    node.child_by_field_name("declarator"),
                    node.child_by_field_name("value"),
                ) {
                    let scope = enclosing_symbol(node, source, lang);
                    let clean_name = text(decl).trim_start_matches(['*', '&']).trim();
                    table.insert_binding(scope, clean_name, text(val));
                }
            }
            "assignment_expression" => {
                if let (Some(left), Some(right)) = (
                    node.child_by_field_name("left"),
                    node.child_by_field_name("right"),
                ) {
                    let scope = enclosing_symbol(node, source, lang);
                    table.insert_binding(scope, text(left), text(right));
                }
            }
            "preproc_def" => {
                if let (Some(name), Some(val)) = (
                    node.child_by_field_name("name"),
                    node.child_by_field_name("value"),
                ) {
                    table.insert_binding(None, text(name), text(val));
                }
            }
            _ => {}
        },
    }

    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        visit_node(lang, source, child, table);
    }
}

fn insert_paired_go_lists(
    scope: Option<String>,
    left: Node<'_>,
    right: Node<'_>,
    source: &str,
    table: &mut SymbolTable,
) {
    let lhs = if left.kind() == "expression_list" {
        collect_named_children(left)
    } else {
        vec![left]
    };
    let rhs = if right.kind() == "expression_list" {
        collect_named_children(right)
    } else {
        vec![right]
    };

    for (l, r) in lhs.into_iter().zip(rhs) {
        let name = l.utf8_text(source.as_bytes()).unwrap_or("").trim();
        let val = r.utf8_text(source.as_bytes()).unwrap_or("").trim();
        table.insert_binding(scope.clone(), name, val);
    }
}

pub fn collect_named_children(node: Node<'_>) -> Vec<Node<'_>> {
    let mut cursor = node.walk();
    node.named_children(&mut cursor).collect()
}

pub fn unquote_literal(raw: &str) -> Option<String> {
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

pub fn parse_u32_literal(raw: &str) -> Option<u32> {
    raw.trim().replace('_', "").parse::<u32>().ok()
}

pub fn enclosing_symbol(node: Node<'_>, source: &str, lang: SupportedLanguage) -> Option<String> {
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
