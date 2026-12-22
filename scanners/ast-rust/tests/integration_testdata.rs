use serde_json::Value;
use std::path::PathBuf;
use std::process::Command;

#[test]
fn cli_detects_all_vulnerable_primitives_and_matches_schema() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let samples_dir = manifest_dir
        .join("..")
        .join("..")
        .join("testdata")
        .join("vulnerable-samples");
    let out_file = std::env::temp_dir().join(format!(
        "cryptobom-ast-integration-{}.json",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&out_file);

    let output = Command::new(env!("CARGO_BIN_EXE_cryptobom-ast"))
        .arg("--path")
        .arg(&samples_dir)
        .arg("--output")
        .arg(&out_file)
        .output()
        .expect("run cryptobom-ast binary");

    assert!(
        output.status.success(),
        "cryptobom-ast failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let json_text = std::fs::read_to_string(&out_file).expect("read output json");
    let _ = std::fs::remove_file(&out_file);

    let findings: Vec<Value> = serde_json::from_str(&json_text).expect("parse output json array");
    assert!(!findings.is_empty(), "expected non-empty findings");

    for item in &findings {
        assert_eq!(item["schema_version"], "1.0.0");
        assert_eq!(item["source_type"], "ast");
        assert!(item["finding_id"].as_str().is_some_and(|s| !s.is_empty()));
        assert!(item["timestamp"].as_str().is_some_and(|s| s.ends_with('Z')));
        assert!(item["asset"]["location"]
            .as_str()
            .is_some_and(|s| !s.is_empty()));
        assert!(item["crypto"]["primitive"]
            .as_str()
            .is_some_and(|s| !s.is_empty()));
        assert!(item["crypto"]["algorithm"]
            .as_str()
            .is_some_and(|s| !s.is_empty()));
        assert!(matches!(
            item["confidence"].as_str(),
            Some("high" | "medium" | "low")
        ));
    }

    let has = |lang: &str, alg: &str| {
        findings.iter().any(|f| {
            f["asset"]["language"].as_str() == Some(lang)
                && f["crypto"]["algorithm"].as_str() == Some(alg)
        })
    };

    // Python
    assert!(has("python", "MD5"));
    assert!(has("python", "SHA-1"));
    assert!(has("python", "DES"));
    assert!(has("python", "RSA"));
    // Java
    assert!(has("java", "DES"));
    assert!(has("java", "3DES"));
    assert!(has("java", "MD5"));
    assert!(has("java", "SHA-1"));
    assert!(has("java", "RSA"));
    // Go
    assert!(has("go", "MD5"));
    assert!(has("go", "RC4"));
    assert!(has("go", "RSA"));
    assert!(has("go", "TLS 1.0"));
    // C++
    assert!(has("cpp", "MD5"));
    assert!(has("cpp", "SHA-1"));
    assert!(has("cpp", "DES"));
    assert!(has("cpp", "RSA"));
    assert!(has("cpp", "TLS 1.0"));
    assert!(has("cpp", "RC4-MD5:DES-CBC-SHA"));
}
