use crate::finding::RawFinding;
use std::fs;
use std::path::Path;
use tree_sitter::{Language, Parser, Tree};
use walkdir::WalkDir;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SupportedLanguage {
    Python,
    Java,
    Go,
    Cpp,
}

impl SupportedLanguage {
    pub fn from_extension(ext: &str) -> Option<Self> {
        match ext.to_ascii_lowercase().as_str() {
            "py" => Some(Self::Python),
            "java" => Some(Self::Java),
            "go" => Some(Self::Go),
            "c" | "cc" | "cpp" | "cxx" | "h" | "hpp" => Some(Self::Cpp),
            _ => None,
        }
    }

    pub fn ts_language(self) -> Language {
        match self {
            Self::Python => tree_sitter_python::LANGUAGE.into(),
            Self::Java => tree_sitter_java::LANGUAGE.into(),
            Self::Go => tree_sitter_go::LANGUAGE.into(),
            Self::Cpp => tree_sitter_cpp::LANGUAGE.into(),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Python => "python",
            Self::Java => "java",
            Self::Go => "go",
            Self::Cpp => "cpp",
        }
    }
}

pub fn parse_source(lang: SupportedLanguage, source: &str) -> Result<Tree, String> {
    let mut parser = Parser::new();
    parser
        .set_language(&lang.ts_language())
        .map_err(|err| format!("failed to load {} grammar: {err}", lang.as_str()))?;
    parser
        .parse(source, None)
        .ok_or_else(|| format!("tree-sitter failed to parse {} source", lang.as_str()))
}

pub fn scan_directory(root: &Path) -> Vec<RawFinding> {
    let mut parsed_files = 0usize;

    for entry in WalkDir::new(root).into_iter().filter_map(Result::ok) {
        if !entry.file_type().is_file() {
            continue;
        }
        let Some(ext) = entry.path().extension().and_then(|e| e.to_str()) else {
            continue;
        };
        let Some(lang) = SupportedLanguage::from_extension(ext) else {
            continue;
        };

        if let Ok(content) = fs::read_to_string(entry.path()) {
            if parse_source(lang, &content).is_ok() {
                parsed_files += 1;
            }
        }
    }

    eprintln!(
        "cryptobom-ast: parsed {parsed_files} source files under {} (AST extraction queries arrive on Day 2)",
        root.display()
    );

    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::{parse_source, SupportedLanguage};

    #[test]
    fn initializes_all_supported_grammars() {
        let samples = [
            (SupportedLanguage::Python, "import hashlib\nhashlib.md5(b'abc')\n"),
            (
                SupportedLanguage::Java,
                "class Demo { void f() throws Exception { javax.crypto.Cipher.getInstance(\"DES\"); } }\n",
            ),
            (
                SupportedLanguage::Go,
                "package main\nimport \"crypto/md5\"\nfunc main() { _ = md5.New() }\n",
            ),
            (
                SupportedLanguage::Cpp,
                "#include <openssl/evp.h>\nvoid f() { EVP_md5(); }\n",
            ),
        ];

        for (lang, code) in samples {
            let tree = parse_source(lang, code).expect("source should parse");
            assert!(
                !tree.root_node().has_error(),
                "{} sample had syntax error",
                lang.as_str()
            );
        }
    }
}
