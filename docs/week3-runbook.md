# Week 3 Runbook — `cryptobom-risk` & `cryptobom-remediate`

This runbook covers Week 3's **Quantum Risk Scoring Engine** (`cryptobom-risk`) and **Auto-Remediation PR Bot** (`cryptobom-remediate`).

---

## 1. Quantum Risk Scoring Engine (`cryptobom-risk`)

### Capabilities
- Ingests a **CycloneDX 1.6 CBOM** (`--cbom`) and optional data-retention sensitivity policy (`--policy`).
- Evaluates all four CycloneDX 1.6 `cryptographic-asset` types: `algorithm`, `protocol`, `certificate`, and `related-crypto-material` (with dependency-graph location propagation).
- Applies **Mosca's Theorem** ($X + Y > Z$, where $X$ = data retention years, $Y$ = migration years, $Z$ = CRQC horizon years) alongside cryptographic weakness weights to flag **"Harvest Now, Decrypt Later" (HNDL)** exposure (`hndl_exposed: true`) and compute an overall **Quantum Readiness Score** (`0`–`100`).

### Commands
```powershell
cd engine/risk-go
go test -count=1 ./...
go run ./cmd/cryptobom-risk --cbom ../../midproject.cbom.json --policy ../../testdata/midproject-audit/retention-policy.json --output ../../risk-report.json
```

---

## 2. Auto-Remediation Bot (`cryptobom-remediate`)

### Capabilities
- Generates idempotent unified diffs upgrading:
  - **Nginx (`*.conf`):** `ssl_protocols TLSv1.3;`, `ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;`, and TLS 1.3 AEAD ciphers.
  - **Go (`*.go`):** `tls.Config.MinVersion` → `tls.VersionTLS13` and `CurvePreferences` → `[]tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256}`.
  - **Java (`*.java`) & Python (`*.py`):** `DES`/`3DES`/`RC4` → `AES/GCM/NoPadding`, `MD5`/`SHA-1` → `SHA-256`, and `1024`-bit RSA keys → `3072`-bit.
- Supports three `--provider` modes:
  - `dry-run` (default): outputs full JSON plan + unified diffs + CISO Markdown PR body.
  - `github`: creates branch + commits patched files + opens Pull Request via GitHub REST API v3 (`--github-repo owner/repo`, token via `--token` or `GITHUB_TOKEN`).
  - `gitlab`: creates branch + atomic multi-file commit + opens Merge Request via GitLab REST API v4 (`--gitlab-project group/project`, token via `--token` or `GITLAB_TOKEN`).

### Commands
```powershell
cd engine/remediate-go
go test -count=1 ./...

# Preview patches locally
go run ./cmd/cryptobom-remediate --repo ../../testdata/midproject-audit --report ../../risk-report.json --provider dry-run

# Open a GitHub PR (with GITHUB_TOKEN set)
go run ./cmd/cryptobom-remediate --repo /path/to/service --report risk-report.json --provider github --github-repo org/service --base main

# Open a GitLab MR (with GITLAB_TOKEN set)
go run ./cmd/cryptobom-remediate --repo /path/to/service --report risk-report.json --provider gitlab --gitlab-project group/service --base main
```

---

## 3. One-Command Week 3 Pipeline
```powershell
.\scripts\run-week3-pipeline.ps1
```

---

## 4. Week 4 Handoff Contract
Week 4's **CI/CD Policy Gate** (`cli-gate`) and **React + D3.js Dashboard** (`dashboard`) consume:
- `midproject.cbom.json` (CycloneDX 1.6 components + dependency graph)
- `risk-report.json` (`quantum_readiness_score`, Tier-0/1/2 classifications, Mosca HNDL exposure, severities)
- `remediation-plan.json` (unified diffs & PR status)
