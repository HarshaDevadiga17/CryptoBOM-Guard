param(
    [string]$OutDir = "$env:TEMP\cryptobom-midproject-audit"
)

$ErrorActionPreference = "Stop"
$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

$astOut = Join-Path $OutDir "findings-ast.json"
$binOut = Join-Path $OutDir "findings-bin.json"
$tls12Out = Join-Path $OutDir "findings-tls12.json"
$tls13Out = Join-Path $OutDir "findings-tls13.json"
$tlsMergedOut = Join-Path $OutDir "findings-tls.json"
$cbomOut = Join-Path $OutDir "midproject.cbom.json"

Write-Host "[1/4] Scanning multi-language source code with cryptobom-ast..."
Push-Location (Join-Path $RepoRoot "scanners\ast-rust")
cargo run --quiet -- --path (Join-Path $RepoRoot "testdata\midproject-audit\src") --output $astOut
if ($LASTEXITCODE -ne 0) { Pop-Location; throw "cryptobom-ast failed" }
Pop-Location

Write-Host "[2/4] Scanning Docker container image tar with cryptobom-bin..."
Push-Location (Join-Path $RepoRoot "scanners\bin-rust")
cargo run --quiet -- --image-tar (Join-Path $RepoRoot "testdata\midproject-audit\payment-svc-image.tar") --output $binOut
if ($LASTEXITCODE -ne 0) { Pop-Location; throw "cryptobom-bin failed" }
Pop-Location

Write-Host "[3/4] Inspecting TLS PCAP captures with cryptobom-tls..."
Push-Location (Join-Path $RepoRoot "sensors\tls-go")
go run ./cmd/cryptobom-tls --pcap (Join-Path $RepoRoot "testdata\pcaps\tls12-weak-rsa1024.pcap") --output $tls12Out
if ($LASTEXITCODE -ne 0) { Pop-Location; throw "cryptobom-tls (tls12) failed" }
go run ./cmd/cryptobom-tls --pcap (Join-Path $RepoRoot "testdata\pcaps\tls13-pqc-hybrid.pcap") --output $tls13Out
if ($LASTEXITCODE -ne 0) { Pop-Location; throw "cryptobom-tls (tls13) failed" }
Pop-Location

$tlsAll = @()
$tlsAll += (Get-Content $tls12Out -Raw | ConvertFrom-Json)
$tlsAll += (Get-Content $tls13Out -Raw | ConvertFrom-Json)
$tlsJson = ConvertTo-Json -InputObject @($tlsAll) -Depth 20
[System.IO.File]::WriteAllText($tlsMergedOut, $tlsJson, [System.Text.UTF8Encoding]::new($false))

Write-Host "[4/4] Building & strictly validating CycloneDX 1.6 CBOM with cryptobom-cbom..."
Push-Location (Join-Path $RepoRoot "engine\cbom-go")
go run ./cmd/cryptobom-cbom --service midproject-payments --ast $astOut --binary $binOut --tls $tlsMergedOut --validate --output $cbomOut
if ($LASTEXITCODE -ne 0) { Pop-Location; throw "cryptobom-cbom failed" }
Pop-Location

$astItems = Get-Content $astOut -Raw | ConvertFrom-Json
$binItems = Get-Content $binOut -Raw | ConvertFrom-Json
$cbom = Get-Content $cbomOut -Raw | ConvertFrom-Json
$cryptoAssets = @($cbom.components | Where-Object { $_.type -eq "cryptographic-asset" })
$vulnerable = @($cryptoAssets | Where-Object {
    $_.cryptoProperties.algorithmProperties.nistQuantumSecurityLevel -eq 0
})

Write-Host ""
Write-Host "=== Mid-Project Discovery Audit Summary ==="
Write-Host "AST Findings:            $($astItems.Count)"
Write-Host "Binary/Image Findings:   $($binItems.Count)"
Write-Host "TLS Session Findings:    $($tlsAll.Count)"
Write-Host "CBOM Format / Version:   $($cbom.bomFormat) $($cbom.specVersion)"
Write-Host "Total CBOM Components:   $($cbom.components.Count)"
Write-Host "Cryptographic Assets:    $($cryptoAssets.Count)"
Write-Host "Quantum-Weak/L0 Assets:  $($vulnerable.Count)"
Write-Host "CBOM Artifact Written:   $cbomOut"
