param(
    [string]$OutDir = "$env:TEMP\cryptobom-week3"
)

$ErrorActionPreference = "Stop"
$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

$auditScript = Join-Path $PSScriptRoot "run-midproject-audit.ps1"
$cbomOut = Join-Path $OutDir "midproject.cbom.json"
$riskOut = Join-Path $OutDir "risk-report.json"
$remOut = Join-Path $OutDir "remediation-plan.json"
$policyPath = Join-Path $RepoRoot "testdata\midproject-audit\retention-policy.json"

Write-Host "[1/3] Running Week 1-2 Discovery & CycloneDX 1.6 CBOM generation..."
& $auditScript -OutDir $OutDir
if ($LASTEXITCODE -ne 0) { throw "Mid-project CBOM generation failed" }

Write-Host "[2/3] Scoring Harvest-Now-Decrypt-Later (HNDL) quantum risk..."
Push-Location (Join-Path $RepoRoot "engine\risk-go")
go run ./cmd/cryptobom-risk --cbom $cbomOut --policy $policyPath --output $riskOut
if ($LASTEXITCODE -ne 0) { Pop-Location; throw "cryptobom-risk failed" }
Pop-Location

Write-Host "[3/3] Generating hybrid PQC (X25519+ML-KEM-768) remediation PR plan (dry-run)..."
Push-Location (Join-Path $RepoRoot "engine\remediate-go")
go run ./cmd/cryptobom-remediate --repo (Join-Path $RepoRoot "testdata\midproject-audit") --report $riskOut --provider dry-run --output $remOut
if ($LASTEXITCODE -ne 0) { Pop-Location; throw "cryptobom-remediate failed" }
Pop-Location

$risk = Get-Content $riskOut -Raw | ConvertFrom-Json
$plan = Get-Content $remOut -Raw | ConvertFrom-Json

Write-Host ""
Write-Host "=== Week 3 Risk & Auto-Remediation Summary ==="
Write-Host "Service:                 $($risk.service_name)"
Write-Host "Quantum Readiness Score: $($risk.quantum_readiness_score) / 100"
Write-Host "Total Crypto Assets:     $($risk.summary.total_crypto_assets)"
Write-Host "HNDL Exposed Assets:     $($risk.summary.hndl_exposed_count)"
Write-Host "Critical Findings:       $($risk.summary.critical_count)"
Write-Host "Remediation Target PQC:  $($plan.target_pqc)"
Write-Host "Patches Generated:       $($plan.patches.Count)"
Write-Host "Proposed PR Title:       $($plan.pr_title)"
Write-Host "Risk Report Written:     $riskOut"
Write-Host "Remediation Plan Written:$remOut"
