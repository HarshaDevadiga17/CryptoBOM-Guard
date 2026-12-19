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
    let mut skipped_files = 0usize;
    let root_is_file = root.is_file();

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

        let content = match fs::read_to_string(entry.path()) {
            Ok(text) => text,
            Err(err) => {
                skipped_files += 1;
                eprintln!(
                    "cryptobom-ast: skipping unreadable/non-UTF-8 file {}: {err}",
                    entry.path().display()
                );
                continue;
            }
        };
        let tree = match parse_source(lang, &content) {
            Ok(t) => t,
            Err(err) => {
                skipped_files += 1;
                eprintln!(
                    "cryptobom-ast: skipping unparseable file {}: {err}",
                    entry.path().display()
                );
                continue;
            }
        };

        parsed_files += 1;
        let rel_path = if root_is_file {
            entry
                .path()
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| entry.path().to_string_lossy().replace('\\', "/"))
        } else {
            entry
                .path()
                .strip_prefix(root)
                .unwrap_or_else(|_| entry.path())
                .to_string_lossy()
                .replace('\\', "/")
        };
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
        "cryptobom-ast: scanned {parsed_files} source files (skipped {skipped_files}) under {}, found {} findings",
        root.display(),
        findings.len()
    );

    findings
}

#[cfg(test)]
mod tests {
    use super::{parse_source, scan_directory, SupportedLanguage};
    use crate::extract::extract_findings;
    use crate::finding::Confidence;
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

    #[test]
    fn resolves_local_variables_and_constants_across_languages() {
        let java_code = r#"
import javax.crypto.Cipher;
class IndirectJava {
    private static final String ALG = "DES/CBC/PKCS5Padding";
    void run() throws Exception {
        Cipher.getInstance(ALG);
    }
}
"#;
        let java_tree = parse_source(SupportedLanguage::Java, java_code).unwrap();
        let java_findings = extract_findings(
            SupportedLanguage::Java,
            "IndirectJava.java",
            java_code,
            &java_tree,
        );
        assert!(java_findings.iter().any(|f| {
            f.crypto.algorithm == "DES"
                && f.crypto.mode.as_deref() == Some("CBC")
                && f.confidence == Confidence::Medium
                && f.metadata.get("resolved_from").and_then(|v| v.as_str()) == Some("ALG")
        }));

        let py_code = r#"
import hashlib
from cryptography.hazmat.primitives.asymmetric import rsa
HASH_ALG = "md5"
KEY_BITS = 1024
def make():
    hashlib.new(HASH_ALG, b"abc")
    return rsa.generate_private_key(public_exponent=65537, key_size=KEY_BITS)
"#;
        let py_tree = parse_source(SupportedLanguage::Python, py_code).unwrap();
        let py_findings =
            extract_findings(SupportedLanguage::Python, "indirect.py", py_code, &py_tree);
        assert!(py_findings.iter().any(|f| {
            f.crypto.algorithm == "MD5"
                && f.metadata.get("resolved_from").and_then(|v| v.as_str()) == Some("HASH_ALG")
        }));
        assert!(py_findings.iter().any(|f| {
            f.crypto.algorithm == "RSA"
                && f.crypto.key_size_bits == Some(1024)
                && f.metadata.get("resolved_from").and_then(|v| v.as_str()) == Some("KEY_BITS")
        }));

        let go_code = r#"
package main
import ("crypto/rand"; "crypto/rsa"; "crypto/tls")
const rsaBits = 1024
func build() (*rsa.PrivateKey, *tls.Config) {
    minVer := tls.VersionTLS10
    cfg := &tls.Config{MinVersion: minVer}
    k, _ := rsa.GenerateKey(rand.Reader, rsaBits)
    return k, cfg
}
"#;
        let go_tree = parse_source(SupportedLanguage::Go, go_code).unwrap();
        let go_findings = extract_findings(SupportedLanguage::Go, "indirect.go", go_code, &go_tree);
        assert!(go_findings.iter().any(|f| {
            f.crypto.algorithm == "RSA"
                && f.crypto.key_size_bits == Some(1024)
                && f.metadata.get("resolved_from").and_then(|v| v.as_str()) == Some("rsaBits")
        }));
        assert!(go_findings.iter().any(|f| {
            f.crypto.algorithm == "TLS 1.0"
                && f.metadata.get("resolved_from").and_then(|v| v.as_str()) == Some("minVer")
        }));

        let cpp_code = r#"
#include <openssl/rsa.h>
#define WEAK_RSA_BITS 1024
RSA* make_key() {
    return RSA_generate_key(WEAK_RSA_BITS, RSA_F4, nullptr, nullptr);
}
"#;
        let cpp_tree = parse_source(SupportedLanguage::Cpp, cpp_code).unwrap();
        let cpp_findings =
            extract_findings(SupportedLanguage::Cpp, "indirect.cpp", cpp_code, &cpp_tree);
        assert!(cpp_findings.iter().any(|f| {
            f.crypto.algorithm == "RSA"
                && f.crypto.key_size_bits == Some(1024)
                && f.metadata.get("resolved_from").and_then(|v| v.as_str()) == Some("WEAK_RSA_BITS")
        }));
    }

    #[test]
    fn skips_non_utf8_and_handles_single_file_or_partial_syntax() {
        let temp_dir =
            std::env::temp_dir().join(format!("cryptobom-ast-edge-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&temp_dir);
        std::fs::create_dir_all(&temp_dir).expect("create temp test dir");

        let bad_utf8 = temp_dir.join("corrupt.py");
        std::fs::write(&bad_utf8, [0xff_u8, 0xfe, 0x00, 0x01]).expect("write invalid utf8");

        let broken_java = temp_dir.join("Broken.java");
        std::fs::write(
            &broken_java,
            "import javax.crypto.Cipher;\nclass Broken { void f() { Cipher.getInstance(\"DES\");\n",
        )
        .expect("write partial java");

        let dir_findings = scan_directory(&temp_dir);
        assert!(dir_findings
            .iter()
            .any(|f| { f.asset.location == "Broken.java" && f.crypto.algorithm == "DES" }));

        let single_findings = scan_directory(&broken_java);
        assert!(single_findings
            .iter()
            .any(|f| { f.asset.location == "Broken.java" && f.crypto.algorithm == "DES" }));

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn avoids_false_positives_on_non_crypto_code() {
        let samples = [
            (
                SupportedLanguage::Python,
                "name = 'md5'\ndef greet():\n    # hashlib.md5(b'comment')\n    return len('RSA-1024')\n",
            ),
            (
                SupportedLanguage::Java,
                "class Pool { void setup(Pool p) { p.init(1024); p.initialize(64); } }\n",
            ),
            (
                SupportedLanguage::Go,
                "package main\nimport \"fmt\"\nfunc main() { fmt.Println(\"md5 sha1 rc4\") }\n",
            ),
            (
                SupportedLanguage::Cpp,
                "#include <iostream>\n// EVP_md5()\nint md5_count() { return 0; }\n",
            ),
        ];

        for (lang, code) in samples {
            let tree = parse_source(lang, code).expect("parse non-crypto sample");
            let findings = extract_findings(lang, "clean", code, &tree);
            assert!(
                findings.is_empty(),
                "expected 0 false positives for {}, got {:?}",
                lang.as_str(),
                findings
            );
        }
    }
}
