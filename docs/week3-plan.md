# Week 3 Execution Plan (Quantum Risk Scoring + Auto-Remediation Bot)

## Week 3 Definition of Done
- `engine/risk-go` (`cryptobom-risk`) ingests a CycloneDX 1.6 CBOM JSON + data retention sensitivity policy, flags **"Harvest Now, Decrypt Later" (HNDL)** exposure via Mosca's Theorem ($X + Y > Z$), scores each cryptographic asset (`0`–`100`), and calculates an overall **Quantum Readiness Score** (`0`–`100`).
- `engine/remediate-go` (`cryptobom-remediate`) generates hybrid PQC (`X25519+ML-KEM-768`) and strong-crypto patches for vulnerable configs/code and opens Pull Requests / Merge Requests via **GitHub** and **GitLab** REST APIs (with `--dry-run` preview and `httptest` coverage).

## Daily Checklist

### Day 15 — Week 3 Plan, Risk Contracts & Scoring Engine Starter
- [x] Define Week 3 7-day plan (`docs/week3-plan.md`), `schemas/risk-report.schema.json`, and `schemas/examples/sample-retention-policy.json`
- [x] Scaffold `engine/risk-go` (`cryptobom-risk`) with CBOM loader, retention policy parser, Mosca HNDL formula, and initial unit tests
- [x] Add `go-risk-engine` job to `.github/workflows/ci.yml`

### Day 16 — Full HNDL Quantum Risk Scorer & Readiness Score
- [x] Score all CycloneDX 1.6 asset types (`algorithm`, `protocol`, `certificate`, `related-crypto-material`) by tier/retention + crypto weakness
- [x] Compute `quantum_readiness_score`, severity distribution, and actionable remediation hints; verify against Week 2 `midproject.cbom.json`

### Day 17 — Config & Code Remediation Patch Engine (`engine/remediate-go`)
- [x] Scaffold `engine/remediate-go` (`cryptobom-remediate`) generating unified diffs for Nginx (`X25519MLKEM768` + `TLSv1.3`), Go `tls.Config`, and weak algorithm replacements

### Day 18 — GitHub Pull Request Integration
- [x] Implement GitHub REST API v3 client (branch creation, file commit, PR creation) with `--dry-run` and `httptest` verification

### Day 19 — GitLab Merge Request Integration
- [x] Implement GitLab REST API v4 client (branch creation, commit API, MR creation) with `httptest` verification

### Day 20 — Vulnerable Service Config Fixtures & Risk-to-PR Pipeline
- [x] Add vulnerable service TLS configs in `testdata/midproject-audit/deploy/` and verify `cryptobom-risk` -> `cryptobom-remediate --dry-run` end-to-end

### Day 21 — Week 3 Verification, Runbook & Sign-off
- [x] Add `scripts/run-week3-pipeline.ps1` and `docs/week3-runbook.md`
- [x] Run full CI verification across all Rust & Go modules and finalize Week 3
