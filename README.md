# CryptoBOM-Guard

**Automated Cryptographic Inventory & Crypto-Agility Engine** for Post-Quantum Cryptography (PQC) readiness and cryptographic governance.

## Architecture Overview

CryptoBOM-Guard discovers legacy and quantum-vulnerable cryptography across source code, compiled binaries, and live TLS traffic, normalizes findings into a **CycloneDX CBOM**, scores "Harvest Now, Decrypt Later" risk, and automates remediation PRs and CI/CD policy gating.

```text
CryptoBOM-Guard/
├── .github/workflows/   # Automated CI checks (Rust & Go builds/tests)
├── schemas/             # Shared JSON contracts (RawFinding & CycloneDX 1.6 CBOM examples)
├── scanners/
│   ├── ast-rust/        # Week 1: Rust + Tree-sitter AST scanner (Py/Java/Go/C++)
│   └── bin-rust/        # Week 2: Rust ELF/PE & Docker/OCI container layer scanner
├── sensors/tls-go/      # Week 1: Go passive TLS handshake & X.509 fingerprinter
├── engine/
│   ├── cbom-go/         # Week 2: CycloneDX 1.6 CBOM normalizer & schema validator
│   ├── risk-go/         # Week 3: Mosca HNDL Quantum Risk Scoring engine
│   └── remediate-go/    # Week 3: Hybrid PQC Auto-Remediation PR bot (GitHub/GitLab)
├── cli-gate/            # Week 4: CI/CD policy gate CLI
├── dashboard/           # Week 4: React + D3.js Crypto-Agility Dashboard
├── scripts/             # Mid-Project & Week 3 pipeline runners
├── testdata/            # Vulnerable sample apps, ELF64/Docker tars, and .pcap fixtures
└── docs/                # Weekly plans & CLI runbooks
```

## Implemented Modules (Weeks 1–3)

1. **`scanners/ast-rust` (`cryptobom-ast`)**: Rust + Tree-sitter static AST scanner for Python, Java, Go, and C/C++ extracting cryptographic imports, algorithm calls, key sizes, and local constant bindings.
2. **`scanners/bin-rust` (`cryptobom-bin`)**: Rust compiled binary & Docker/OCI container layer scanner inspecting OpenSSL/crypto symbol tables, ASN.1 OIDs, weak cipher strings, and cryptographic constants (AES S-boxes, MD5, SHA-1/256, DES, ChaCha20).
3. **`sensors/tls-go` (`cryptobom-tls`)**: Go passive TLS sniffer (`pcapgo` / `gopacket`) with TCP stream reassembly, `ClientHello`/`ServerHello` parsing, X.509 metadata extraction, PQC hybrid group detection (`X25519MLKEM768`), and 4-tuple session correlation.
4. **`engine/cbom-go` (`cryptobom-cbom`)**: Normalizes all AST, binary/container, and TLS findings into deduplicated **CycloneDX 1.6** CBOM JSON with dependency graphs and strict offline schema validation (`--validate`).
5. **`engine/risk-go` (`cryptobom-risk`)**: Evaluates Mosca's Theorem ($X + Y > Z$) HNDL exposure across all four CycloneDX 1.6 crypto asset types, computing per-asset risk scores and the overall **Quantum Readiness Score**.
6. **`engine/remediate-go` (`cryptobom-remediate`)**: Generates idempotent PQC (`X25519+ML-KEM-768`) & strong-crypto patches and opens GitHub Pull Requests or GitLab Merge Requests.

## Prerequisites

- **Git** (all contributors)
- **Rust (`rustup` / `cargo`) + C compiler** (MSVC Build Tools or WinLibs MinGW on Windows; `gcc`/`clang` on Linux/macOS) — required to build `scanners/ast-rust`
- **Go 1.23+** — required to build `sensors/tls-go`
- **Npcap (Windows) / `libpcap` (Linux/macOS)** — only required for live network capture with `-tags libpcap` (offline `.pcap` replay uses pure-Go `pcapgo`)
- **Node.js 20+** — required in Week 4 for `dashboard/`

## Quick Start

```bash
# Rust AST Scanner
cd scanners/ast-rust
cargo test
cargo run -- --path ../../testdata/vulnerable-samples --output ../../findings-ast.json

# Rust Binary & Container Scanner
cd scanners/bin-rust
cargo test
cargo run -- --image-tar ../../testdata/midproject-audit/payment-svc-image.tar --output ../../findings-bin.json

# Go TLS Fingerprinter
cd sensors/tls-go
go test ./...
go run ./cmd/cryptobom-tls --pcap ../../testdata/pcaps/tls12-weak-rsa1024.pcap --output ../../findings-tls.json

# Go CycloneDX 1.6 CBOM Engine
cd engine/cbom-go
go test ./...
go run ./cmd/cryptobom-cbom --service midproject-payments --ast ../../findings-ast.json --binary ../../findings-bin.json --tls ../../findings-tls.json --validate --output ../../midproject.cbom.json

# Or run the full Weeks 1–3 pipeline (Discovery -> CBOM -> HNDL Risk -> PQC PR Dry-Run):
.\scripts\run-week3-pipeline.ps1
```

## Development Plan & Runbooks

- [docs/week1-plan.md](docs/week1-plan.md) & [docs/week1-runbook.md](docs/week1-runbook.md) — Week 1 checklist & runbook
- [docs/week2-plan.md](docs/week2-plan.md) & [docs/week2-runbook.md](docs/week2-runbook.md) — Week 2 checklist & runbook
- [docs/week3-plan.md](docs/week3-plan.md) & [docs/week3-runbook.md](docs/week3-runbook.md) — Week 3 checklist & runbook
