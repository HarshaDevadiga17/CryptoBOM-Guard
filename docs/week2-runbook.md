# Week 2 Runbook — `cryptobom-bin` & `cryptobom-cbom`

This runbook documents how to run Week 2's binary/container signature scanner (`cryptobom-bin`), CycloneDX 1.6 CBOM generator & validator (`cryptobom-cbom`), and the end-to-end Mid-Project Discovery Audit.

---

## 1. Binary & Container Layer Scanner (`cryptobom-bin`)

### Capabilities
- **Binary Formats (`goblin`):** ELF, PE, Mach-O, and static archives.
- **Symbol Table Inspection:** Detects OpenSSL/crypto symbols (`EVP_md5`, `EVP_sha1`, `EVP_des_*`, `EVP_rc4`, `RSA_generate_key*`, `SSL_CTX_set_cipher_list`, `TLSv1_method`, etc.) and linked crypto shared libraries (`libcrypto*`, `libssl*`, `libmbedcrypto*`).
- **ASN.1 DER OID & Cipher-String Matching:** Scans `.rodata`/`.data`/`.text`/`.rdata` for DER OIDs (RSA, MD5, SHA-1, ECDSA, AES) and weak OpenSSL cipher strings (`RC4-MD5`, `DES-CBC-SHA`, etc.).
- **Cryptographic Constant Signatures:** Detects AES forward/inverse S-boxes, MD5 sine constants, SHA-1 IVs, SHA-256 `H` & `K` constants, DES S-box 1, and ChaCha20 `"expand 32-byte k"` with section-level deduplication and cross-layer corroboration.
- **Docker / OCI Container Image Scanning (`--image-tar`):** Streams `manifest.json` / `index.json` `.tar` and `.tar.gz` layers in memory, tracks `.wh.*` and `.wh..wh..opq` whiteouts, and scans surviving binaries.

### Commands
```powershell
cd scanners/bin-rust
cargo test
cargo run -- --path ../../testdata/midproject-audit/bin/payment-svc.elf
cargo run -- --image-tar ../../testdata/midproject-audit/payment-svc-image.tar --output ../../findings-bin.json
```

---

## 2. CycloneDX 1.6 CBOM Engine (`cryptobom-cbom`)

### Capabilities
- Ingests `--ast`, `--binary`, and `--tls` `RawFinding[]` JSON files.
- Normalizes primitives into **CycloneDX 1.6** `cryptographic-asset` components (`algorithm`, `protocol`, `certificate`, `related-crypto-material`) plus `library`, `container`, and endpoint `application` components.
- Maps algorithms to official CycloneDX 1.6 `primitive`/`mode`/`padding` enums, ASN.1 OIDs, `nistQuantumSecurityLevel` (`0`–`5`), and `cryptobom:quantum_status`.
- Deduplicates identical cryptographic assets while merging `evidence.occurrences` and constructing `dependencies[]`.
- **`--validate`:** Validates the generated CBOM offline against the embedded official CycloneDX 1.6 JSON Schema (`bom-1.6.schema.json`, `spdx.schema.json`, `jsf-0.82.schema.json`).

### Commands
```powershell
cd engine/cbom-go
go test -count=1 ./...
go run ./cmd/cryptobom-cbom --service midproject-payments --ast ../../findings-ast.json --binary ../../findings-bin.json --tls ../../findings-tls.json --validate --output ../../midproject.cbom.json
```

---

## 3. One-Command Mid-Project Discovery Audit

Run all 4 tools end-to-end against `testdata/midproject-audit/` and `testdata/pcaps/`:

```powershell
.\scripts\run-midproject-audit.ps1
```

---

## 4. Week 3 Handoff Contract
Week 3's **Quantum Risk Scoring Engine** and **Auto-Remediation PR Bot** consume the validated CycloneDX 1.6 CBOM (`midproject.cbom.json`), reading:
- `cryptoProperties.algorithmProperties.nistQuantumSecurityLevel`
- `properties` (`cryptobom:quantum_status`, `cryptobom:source_type`)
- `evidence.occurrences[]` (`location`, `line`, `offset`, `symbol`, `additionalContext`)
- `dependencies[]` linking services, containers, and TLS endpoints to vulnerable primitives.
