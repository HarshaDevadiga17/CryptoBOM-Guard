use crate::extract::extract_findings;
use crate::finding::RawFinding;
use std::fs;
use std::path::Path;
use tree_sitter::{Language, Parser, Tree};
use walkdir::{DirEntry, WalkDir};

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

fn is_ignored_dir(entry: &DirEntry) -> bool {
    if !entry.file_type().is_dir() {
        return false;
    }
    let Some(name) = entry.file_name().to_str() else {
        return false;
    };
    matches!(
        name,
        ".git" | "target" | "node_modules" | "__pycache__" | ".venv" | "venv" | "dist" | "build"
    )
}

pub fn scan_directory(root: &Path) -> Vec<RawFinding> {
    let mut findings = Vec::new();
    let mut parsed_files = 0usize;

    let walker = WalkDir::new(root)
        .into_iter()
        .filter_entry(|e| !is_ignored_dir(e));

    for entry in walker.filter_map(Result::ok) {
        if !entry.file_type().is_file() {
            continue;
        }
        let Some(ext) = entry.path().extension().and_then(|e| e.to_str()) else {
            continue;
        };
        let Some(lang) = SupportedLanguage::from_extension(ext) else {
            continue;
        };

        let Ok(content) = fs::read_to_string(entry.path()) else {
            continue;
        };
        let Ok(tree) = parse_source(lang, &content) else {
            continue;
        };

        parsed_files += 1;
        let rel_path = entry
            .path()
            .strip_prefix(root)
            .unwrap_or_else(|_| entry.path())
            .to_string_lossy()
            .replace('\\', "/");
        findings.extend(extract_findings(lang, &rel_path, &content, &tree));
    }

    findings.sort_by(|a, b| {
        a.asset
            .location
            .cmp(&b.asset.location)
            .then_with(|| a.asset.line.cmp(&b.asset.line))
            .then_with(|| a.asset.column.cmp(&b.asset.column))
    });

    eprintln!(
        "cryptobom-ast: scanned {parsed_files} source files under {}, found {} findings",
        root.display(),
        findings.len()
    );

    findings
}

#[cfg(test)]
mod tests {
    use super::{parse_source, scan_directory, SupportedLanguage};
    use std::path::PathBuf;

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

    #[test]
    fn extracts_java_and_python_findings_from_testdata() {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let testdata = manifest_dir
            .join("..")
            .join("..")
            .join("testdata")
            .join("vulnerable-samples");
        let findings = scan_directory(&testdata);

        assert!(
            findings.iter().any(|f| {
                f.asset.language.as_deref() == Some("java")
                    && f.crypto.algorithm == "DES"
                    && f.crypto.mode.as_deref() == Some("ECB")
                    && f.asset.symbol.as_deref() == Some("getWeakCipher")
            }),
            "expected Java DES/ECB finding"
        );
        assert!(
            findings.iter().any(|f| {
                f.asset.language.as_deref() == Some("java")
                    && f.crypto.algorithm == "MD5"
                    && f.asset.symbol.as_deref() == Some("weakHash")
            }),
            "expected Java MD5 finding"
        );
        assert!(
            findings.iter().any(|f| {
                f.asset.language.as_deref() == Some("java")
                    && f.crypto.algorithm == "RSA"
                    && f.crypto.key_size_bits == Some(1024)
            }),
            "expected Java RSA-1024 finding"
        );
        assert!(
            findings.iter().any(|f| {
                f.asset.language.as_deref() == Some("python")
                    && f.crypto.algorithm == "MD5"
                    && f.asset.symbol.as_deref() == Some("legacy_digest")
            }),
            "expected Python MD5 finding"
        );
        assert!(
            findings.iter().any(|f| {
                f.asset.language.as_deref() == Some("python")
                    && f.crypto.algorithm == "SHA-1"
                    && f.asset.symbol.as_deref() == Some("legacy_sha1")
            }),
            "expected Python SHA-1 finding"
        );
        assert!(
            findings.iter().any(|f| {
                f.asset.language.as_deref() == Some("python")
                    && f.crypto.algorithm == "RSA"
                    && f.crypto.key_size_bits == Some(1024)
            }),
            "expected Python RSA-1024 finding"
        );
    }

    #[test]
    fn extracts_go_and_cpp_findings_from_testdata() {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let testdata = manifest_dir
            .join("..")
            .join("..")
            .join("testdata")
            .join("vulnerable-samples");
        let findings = scan_directory(&testdata);

        assert!(
            findings.iter().any(|f| {
                f.asset.language.as_deref() == Some("go")
                    && f.crypto.algorithm == "MD5"
                    && f.asset.symbol.as_deref() == Some("WeakHash")
            }),
            "expected Go MD5 finding"
        );
        assert!(
            findings.iter().any(|f| {
                f.asset.language.as_deref() == Some("go")
                    && f.crypto.algorithm == "RC4"
                    && f.asset.symbol.as_deref() == Some("WeakStreamCipher")
            }),
            "expected Go RC4 finding"
        );
        assert!(
            findings.iter().any(|f| {
                f.asset.language.as_deref() == Some("go")
                    && f.crypto.algorithm == "RSA"
                    && f.crypto.key_size_bits == Some(1024)
                    && f.asset.symbol.as_deref() == Some("WeakRSAKey")
            }),
            "expected Go RSA-1024 finding"
        );
        assert!(
            findings.iter().any(|f| {
                f.asset.language.as_deref() == Some("go")
                    && f.crypto.primitive == "tls-protocol"
                    && f.crypto.algorithm == "TLS 1.0"
                    && f.asset.symbol.as_deref() == Some("WeakTLSConfig")
            }),
            "expected Go TLS 1.0 finding"
        );
        assert!(
            findings.iter().any(|f| {
                f.asset.language.as_deref() == Some("cpp")
                    && f.crypto.algorithm == "MD5"
                    && f.asset.symbol.as_deref() == Some("legacy_md5")
            }),
            "expected C++ MD5 finding"
        );
        assert!(
            findings.iter().any(|f| {
                f.asset.language.as_deref() == Some("cpp")
                    && f.crypto.algorithm == "DES"
                    && f.crypto.mode.as_deref() == Some("CBC")
                    && f.asset.symbol.as_deref() == Some("legacy_des")
            }),
            "expected C++ DES/CBC finding"
        );
        assert!(
            findings.iter().any(|f| {
                f.asset.language.as_deref() == Some("cpp")
                    && f.crypto.algorithm == "RSA"
                    && f.crypto.key_size_bits == Some(1024)
                    && f.asset.symbol.as_deref() == Some("legacy_rsa_1024")
            }),
            "expected C++ RSA-1024 finding"
        );
    }
}
