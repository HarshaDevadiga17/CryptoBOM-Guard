# Week 1 Execution Plan (AST Scanner + Passive TLS Fingerprinter)

## Week 1 Definition of Done
- `scanners/ast-rust` (`cryptobom-ast`) parses Python, Java, Go, and C++ repositories and outputs structured JSON conforming to `schemas/raw-finding.schema.json`.
- `sensors/tls-go` (`cryptobom-tls`) reads `.pcap` files (and live interfaces) to extract `ClientHello`, `ServerHello`, negotiated cipher suites, and X.509 metadata conforming to `schemas/raw-finding.schema.json`.
- Vulnerable test samples and packet captures in `testdata/` verify 100% recall for target primitives.

## Daily Checklist

### Day 1 — Repo Scaffold, Shared Schema & Fixtures
- [x] Initialize monorepo directories (`scanners/ast-rust`, `sensors/tls-go`, `schemas`, `testdata`, `docs`)
- [x] Add `.gitignore` and GitHub Actions CI workflow
- [x] Define `schemas/raw-finding.schema.json`
- [x] Scaffold starter Rust (`Cargo.toml`, CLI entrypoint) and Go (`go.mod`, CLI entrypoint) packages
- [x] Add initial vulnerable sample files in `testdata/vulnerable-samples/`
- [x] Install Rust (WinLibs/GNU) and Go locally and verify `cargo test` / `go test ./...`

### Day 2 — Rust AST Core (Java & Python) + Go TLS Record & Stream Reassembly
- [x] Rust: Implement `walkdir` traversal + Tree-sitter dispatch for `.java` and `.py`
- [x] Rust: Detect `Cipher.getInstance(...)`, `MessageDigest.getInstance(...)`, `KeyPairGenerator`, `hashlib`, `cryptography`
- [x] Go: Implement `.pcap` reader (`pcapgo`) + TCP stream reassembly for TLS handshake records (`0x16`)

### Day 3 — Rust AST (Go & C++) + Go `ClientHello` Parser
- [x] Rust: Add Tree-sitter queries for `.go` (`crypto/*`) and `.cpp`/`.c` (OpenSSL `EVP_*`, `RSA_*`)
- [x] Go: Parse `ClientHello` version, cipher suites, SNI, `supported_versions`, `supported_groups`, and `key_share`

### Day 4 — Constant Resolution + `ServerHello` & X.509 Extraction
- [x] Rust: Resolve simple local variable assignments passed into crypto APIs
- [x] Go: Parse `ServerHello` selected cipher/version and TLS 1.2 `Certificate` X.509 fields (subject, issuer, pubkey algo, key bits, sig algo, validity)

### Day 5 — Unified JSON Output & Edge-Case Handling
- [x] Rust: Emit `RawFinding[]` JSON (`--output`), gracefully skip unparseable files
- [x] Go: Correlate `ClientHello` + `ServerHello` + `Certificate` per 4-tuple and emit `RawFinding[]` JSON

### Day 6 — Expanded Testbed & Automated Fixture Tests
- [x] Generate/record TLS 1.2 (weak cipher + RSA-1024) and TLS 1.3 `.pcap` fixtures in `testdata/pcaps/`
- [x] Write `cargo test` and `go test` integration tests against `testdata/`

### Day 7 — End-to-End Verification & Week 1 Demo
- [x] Run both scanners end-to-end against `testdata/` and a local test TLS server (`crypto/tls` 1.2 & 1.3)
- [x] Review findings for false positives/negatives and finalize Week 1 PRs into `main`
