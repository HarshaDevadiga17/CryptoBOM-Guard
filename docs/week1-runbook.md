# Week 1 Runbook — `cryptobom-ast` & `cryptobom-tls`

This runbook covers how to run, test, and interpret Week 1's two cryptographic discovery CLIs, whose JSON outputs conform to [raw-finding.schema.json](../schemas/raw-finding.schema.json) for Week 2 CycloneDX CBOM normalization.

---

## 1. Static AST Scanner (`cryptobom-ast`)

### Supported Languages & Detections
- **Python (`.py`):** `hashlib`, `cryptography`, `Crypto`/`Cryptodome` imports; `md5`, `sha1`, `hashlib.new(...)`, `rsa.generate_private_key(key_size=...)`, `DES.new`, `DES3.new`, `ARC4.new`, `Blowfish.new`, `AES.new`, `algorithms.*`
- **Java (`.java`):** `javax.crypto.*`, `java.security.*`, `org.bouncycastle.*` imports; `Cipher.getInstance`, `MessageDigest.getInstance`, `KeyPairGenerator.getInstance` + `initialize(bits)`, `KeyGenerator`, `Signature`, `Mac`, `SecretKeyFactory`, `SSLContext`
- **Go (`.go`):** `crypto/*`, `golang.org/x/crypto/*` imports; `md5`, `sha1`, `sha256`, `sha512`, `des`, `rc4`, `aes`, `rsa.GenerateKey`, `ecdsa.GenerateKey`, `tls.Config{MinVersion, MaxVersion, CipherSuites}`
- **C / C++ (`.c`, `.cc`, `.cpp`, `.cxx`, `.h`, `.hpp`):** `<openssl/*>`, `<mbedtls/*>`, `<wolfssl/*>`, `sodium.h`, `gcrypt.h`; `EVP_*`, legacy `MD5`/`SHA1`/`DES_*`/`RC4*`, `RSA_generate_key*`, `EVP_RSA_gen`, `SSL_CTX_set_cipher_list`, `SSL_CTX_set_min_proto_version`
- **Variable & Constant Resolution:** Resolves local/file constants and `#define` macros up to 3 hops (`confidence: "medium"` with `metadata.resolved_from`).

### Commands
```powershell
cd scanners/ast-rust
cargo test
cargo run -- --path ../../testdata/vulnerable-samples --output ../../findings-ast.json
```

---

## 2. Passive TLS Fingerprinter (`cryptobom-tls`)

### Capabilities
- **Pure-Go `.pcap` / `.pcapng` Replay:** Reassembles TCP streams (`gopacket/tcpassembly`) and multi-record TLS Handshakes (`ContentType == 0x16`).
- **4-Tuple Session Correlation:** Pairs bidirectional `ClientHello`, `ServerHello`, and `Certificate` messages into one deterministic `RawFinding` per TLS session.
- **PQC & Legacy Detection:** Flags legacy protocols (`TLS 1.0`, `TLS 1.2`), weak cipher suites, RSA-1024 certificates (subject, issuer, pubkey bits, signature algorithm, validity), and TLS 1.3 PQC hybrids (`X25519MLKEM768`, `SecP256r1MLKEM768`, `X25519Kyber768Draft00`).
  - *Note:* In TLS 1.3, the server `Certificate` message is encrypted, so passive sniffing captures `ClientHello`/`ServerHello` cipher suites, `supported_versions`, and `key_share` groups; in TLS 1.2, plaintext `Certificate` chains are also parsed.

### Commands
```powershell
cd sensors/tls-go
go test -count=1 ./...
go run ./cmd/cryptobom-tls --pcap ../../testdata/pcaps/tls12-weak-rsa1024.pcap
go run ./cmd/cryptobom-tls --pcap ../../testdata/pcaps/tls13-pqc-hybrid.pcap --output ../../findings-tls.json
```

### Optional Live Capture (`-tags libpcap`)
Offline `.pcap` inspection needs zero native drivers. For live network sniffing (`--iface`), install Npcap (WinPcap-compatible mode on Windows) or `libpcap-dev` (Linux) and build with:
```powershell
go build -tags libpcap ./cmd/cryptobom-tls
```

---

## 3. Regenerating Test PCAP Fixtures
```powershell
cd sensors/tls-go
go run ./cmd/genfixtures --out ../../testdata/pcaps
```

---

## 4. Week 2 Handoff Contract
Both tools emit a JSON array matching `schemas/raw-finding.schema.json` (`schema_version: "1.0.0"`, `source_type: "ast" | "tls"`). Week 2's CycloneDX CBOM engine ingests `findings-ast.json` and `findings-tls.json` alongside ELF/binary scan findings.
