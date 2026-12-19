# Week 2 Execution Plan (Binary Signature Engine + CycloneDX CBOM Engine)

## Week 2 Definition of Done
- `scanners/bin-rust` (`cryptobom-bin`) inspects compiled binaries (ELF/PE) and Docker/OCI container image tarballs for cryptographic constants (AES S-box, SHA/MD5 constants, ChaCha20, ASN.1 OIDs) and OpenSSL symbol tables, emitting `RawFinding[]` JSON (`source_type: "binary"`).
- `engine/cbom-go` (`cryptobom-cbom`) normalizes static AST, binary/container, and passive TLS findings into a valid **CycloneDX 1.6 CBOM** JSON artifact (`bomFormat: "CycloneDX"`, `specVersion: "1.6"`).
- Mid-Project Discovery Audit against `testdata/midproject-audit/` achieves 100% detection across code, compiled binaries/container layers, and TLS captures, passing strict CycloneDX 1.6 schema validation.

## Daily Checklist

### Day 8 — Week 2 Architecture, CycloneDX 1.6 Contract & Starter CLIs
- [x] Define Week 2 7-day plan (`docs/week2-plan.md`) and CycloneDX 1.6 CBOM sample contract (`schemas/examples/sample-cbom.json`)
- [x] Scaffold `scanners/bin-rust` (`cryptobom-bin`) with `goblin`, `tar`, `flate2`, `walkdir`, and `RawFinding` (`source_type: "binary"`)
- [x] Scaffold `engine/cbom-go` (`cryptobom-cbom`) with CycloneDX 1.6 CBOM types and CLI flags (`--ast`, `--binary`, `--tls`, `--output`)
- [x] Extend `.github/workflows/ci.yml` to build and test `scanners/bin-rust` and `engine/cbom-go`

### Day 9 — Binary Symbol Table, OID & Cipher-String Signature Engine
- [x] Rust (`cryptobom-bin`): Parse ELF/PE import/export & dynamic symbol tables via `goblin` for OpenSSL/crypto symbols (`EVP_md5`, `EVP_sha1`, `EVP_des_*`, `EVP_rc4`, `RSA_generate_key`, `SSL_CTX_set_cipher_list`, etc.)
- [x] Rust (`cryptobom-bin`): Scan `.rodata`/`.data`/`.text` sections for hardcoded ASN.1 DER OIDs (RSA, SHA1-RSA, MD5, SHA-1, ECDSA, AES) and weak TLS cipher strings

### Day 10 — Cryptographic Constant Scanner (S-Boxes, Hash IVs, ChaCha20)
- [x] Rust (`cryptobom-bin`): Detect AES forward/inverse S-boxes, MD5 sine constants, SHA-1/SHA-256 initial/round constants, DES S-box patterns, and ChaCha20 `"expand 32-byte k"`
- [x] Deduplicate overlapping symbol + constant hits per binary section with offset metadata

### Day 11 — Docker / OCI Container Image Layer Scanner
- [ ] Rust (`cryptobom-bin`): Support `--image-tar <archive.tar>` to parse `manifest.json` / OCI layers (`tar` + gzip `flate2`) in memory, handle `.wh.*` whiteouts, and scan binaries/shared libraries inside each layer

### Day 12 — CycloneDX 1.6 CBOM Normalizer & Dependency Graph
- [ ] Go (`cryptobom-cbom`): Map AST, binary, and TLS findings into CycloneDX 1.6 `cryptographic-asset` components (`algorithm`, `certificate`, `protocol`, `related-crypto-material`)
- [ ] Deduplicate cryptographic assets while preserving `evidence.occurrences` and linking service/binary/endpoint `dependencies[]`

### Day 13 — Strict CycloneDX Schema Linting & Mid-Project Audit Testbed
- [ ] Build `testdata/midproject-audit/` containing multi-language vulnerable code, a synthesized ELF64 binary fixture, a mock Docker image tarball, and `.pcap` captures
- [ ] Add automated CycloneDX 1.6 JSON Schema validation tests in `engine/cbom-go`

### Day 14 — Mid-Project Discovery Audit & Week 2 Sign-off
- [ ] Run all 3 scanners (`cryptobom-ast`, `cryptobom-bin`, `cryptobom-tls`) + `cryptobom-cbom` end-to-end against `testdata/midproject-audit/`
- [ ] Verify 100% detection across code, binaries/containers, and TLS + passing strict CycloneDX 1.6 schema linting; write `docs/week2-runbook.md`
