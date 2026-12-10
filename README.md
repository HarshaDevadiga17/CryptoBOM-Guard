# CryptoBOM-Guard

**Automated Cryptographic Inventory & Crypto-Agility Engine** for Post-Quantum Cryptography (PQC) readiness and cryptographic governance.

## Architecture Overview

CryptoBOM-Guard discovers legacy and quantum-vulnerable cryptography across source code, compiled binaries, and live TLS traffic, normalizes findings into a **CycloneDX CBOM**, scores "Harvest Now, Decrypt Later" risk, and automates remediation PRs and CI/CD policy gating.

```text
CryptoBOM-Guard/
├── .github/workflows/   # Automated CI checks (Rust & Go builds/tests)
├── schemas/             # Shared JSON contracts (RawFinding & CycloneDX CBOM)
├── scanners/ast-rust/   # Week 1-2: Rust + Tree-sitter AST & Binary scanner
├── sensors/tls-go/      # Week 1: Go passive TLS handshake & X.509 fingerprinter
├── engine/              # Week 2-3: CycloneDX CBOM builder, risk scorer, PR bot
├── cli-gate/            # Week 4: CI/CD policy gate CLI
├── dashboard/           # Week 4: React + D3.js Crypto-Agility Dashboard
├── testdata/            # Vulnerable sample apps (Py/Java/Go/C++) & .pcap fixtures
└── docs/                # Weekly plans & architecture notes
```

## Week 1 Modules (In Progress)

1. **`scanners/ast-rust` (`cryptobom-ast`)**: Rust + Tree-sitter static AST scanner for Python, Java, Go, and C++ extracting cryptographic library imports, algorithm calls, and key sizes.
2. **`sensors/tls-go` (`cryptobom-tls`)**: Go passive TLS sniffer (`pcapgo` / `gopacket`) parsing `ClientHello`, `ServerHello`, and X.509 certificates.
3. **`schemas/raw-finding.schema.json`**: Unified JSON output contract shared between static and network scanners.

## Prerequisites

- **Git** (all contributors)
- **Rust (`rustup` / `cargo`) + C compiler** (MSVC Build Tools on Windows or `gcc`/`clang` on Linux/macOS) — required to build `scanners/ast-rust`
- **Go 1.22+** — required to build `sensors/tls-go`
- **Npcap (Windows) / `libpcap` (Linux/macOS)** — only required for live network capture (offline `.pcap` replay uses pure-Go `pcapgo`)
- **Node.js 20+** — required in Week 4 for `dashboard/`

## Quick Start (Once Toolchains Are Installed)

```bash
# Rust AST Scanner
cd scanners/ast-rust
cargo test
cargo run -- --path ../../testdata/vulnerable-samples --output ../../findings-ast.json

# Go TLS Fingerprinter
cd sensors/tls-go
go test ./...
go run ./cmd/cryptobom-tls --help
```

## Development Plan

See [docs/week1-plan.md](docs/week1-plan.md) for the Day 1–Day 7 checklist.
