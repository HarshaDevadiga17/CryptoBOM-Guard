# Mid-Project Discovery Audit Testbed

Mock multi-language microservice (`midproject-payments`) containing intentionally weak/legacy cryptography across all three inspection layers:

1. **Source Code (`src/`):** Python (`MD5`, `SHA-1`, `DES`), Java (`DES/ECB`, `RSA-1024`), Go (`RC4`, `TLS 1.0`), and C++ (`EVP_md5`, `EVP_des_cbc`, `RSA-1024`).
2. **Compiled Binary & Docker Container (`bin/payment-svc.elf`, `payment-svc-image.tar`):** ELF64 binary with OpenSSL symbols (`EVP_md5`, `EVP_des_cbc`, `RSA_generate_key`), AES S-box, ChaCha20 sigma, RSA/SHA-1 OIDs, and `"DES-CBC-SHA"` inside a gzipped Docker-save container layer.
3. **Network TLS Captures (`../pcaps/`):** `tls12-weak-rsa1024.pcap` (TLS 1.2 + RSA-1024 cert) and `tls13-pqc-hybrid.pcap` (TLS 1.3 + `X25519MLKEM768`).

To regenerate the binary and Docker image fixtures:

```powershell
cd scanners/bin-rust
cargo run --bin gen_audit_fixtures -- --out-dir ../../testdata/midproject-audit
```
