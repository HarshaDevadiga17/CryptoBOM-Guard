package scoring

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/HarshaDevadiga17/CryptoBOM-Guard/engine/risk-go/internal/policy"
)

func LoadCBOMFile(path string) (CBOM, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return CBOM{}, fmt.Errorf("read cbom %s: %w", path, err)
	}
	data = bytes.TrimPrefix(data, []byte{0xef, 0xbb, 0xbf})
	var bom CBOM
	if err := json.Unmarshal(data, &bom); err != nil {
		return CBOM{}, fmt.Errorf("parse cbom %s: %w", path, err)
	}
	return bom, nil
}

func ScoreCBOM(cbom CBOM, pol policy.RetentionPolicy) RiskReport {
	serviceName := "unknown-service"
	for _, c := range cbom.Components {
		if c.Type == "application" && strings.HasPrefix(c.BOMRef, "asset:") && !strings.HasPrefix(c.BOMRef, "asset:endpoint:") {
			serviceName = c.Name
			break
		}
	}

	report := RiskReport{
		SchemaVersion:    "1.0.0",
		GeneratedAt:      time.Now().UTC().Format(time.RFC3339),
		ServiceName:      serviceName,
		CBOMSerialNumber: cbom.SerialNumber,
		MoscaParams: MoscaParams{
			CRQCHorizonYears:      pol.CRQCHorizonYears,
			DefaultMigrationYears: pol.DefaultMigrationYears,
		},
		Findings: make([]RiskFinding, 0),
	}

	totalScorePenalty := 0.0
	for _, comp := range cbom.Components {
		if comp.Type != "cryptographic-asset" || comp.CryptoProperties == nil {
			continue
		}
		if comp.CryptoProperties.AssetType != "algorithm" {
			// Full certificate, protocol, and key-material scoring is added on Day 16.
			continue
		}

		rf := scoreAlgorithmComponent(comp, serviceName, pol)
		report.Summary.TotalCryptoAssets++
		if rf.HNDLExposed {
			report.Summary.HNDLExposedCount++
		}
		switch rf.QuantumStatus {
		case "broken-classical":
			report.Summary.BrokenClassicalCount++
		case "quantum-vulnerable":
			report.Summary.QuantumVulnerableCount++
		case "pqc-hybrid", "quantum-safe":
			report.Summary.PQCReadyCount++
		}
		switch rf.Severity {
		case "critical":
			report.Summary.CriticalCount++
		case "high":
			report.Summary.HighCount++
		case "medium":
			report.Summary.MediumCount++
		case "low":
			report.Summary.LowCount++
		}
		totalScorePenalty += float64(rf.RiskScore)
		report.Findings = append(report.Findings, rf)
	}

	sort.Slice(report.Findings, func(i, j int) bool {
		if report.Findings[i].RiskScore != report.Findings[j].RiskScore {
			return report.Findings[i].RiskScore > report.Findings[j].RiskScore
		}
		return report.Findings[i].BOMRef < report.Findings[j].BOMRef
	})

	if report.Summary.TotalCryptoAssets > 0 {
		avgPenalty := totalScorePenalty / float64(report.Summary.TotalCryptoAssets)
		readiness := math.Max(0, math.Min(100, 100.0-avgPenalty))
		report.QuantumReadinessScore = math.Round(readiness*10) / 10
	} else {
		report.QuantumReadinessScore = 100.0
	}

	return report
}

func scoreAlgorithmComponent(comp CBOMComponent, serviceName string, pol policy.RetentionPolicy) RiskFinding {
	locs := extractLocations(comp)
	sens := pol.Resolve(serviceName, locs)
	urgency := (sens.RetentionYears + sens.MigrationYears) - pol.CRQCHorizonYears

	qStatus := classifyAlgorithmStatus(comp)
	hndlExposed := false
	baseScore := 10

	switch qStatus {
	case "broken-classical":
		baseScore = 80
		hndlExposed = true
	case "quantum-vulnerable":
		baseScore = 65
		hndlExposed = urgency > 0
	case "quantum-moderate":
		baseScore = 30
	case "quantum-safe":
		baseScore = 5
	case "pqc-hybrid":
		baseScore = 0
	default:
		baseScore = 40
	}

	if sens.Tier == "tier-0" && baseScore >= 30 {
		baseScore += 15
	} else if sens.Tier == "tier-1" && baseScore >= 60 {
		baseScore += 5
	}
	if hndlExposed && urgency > 0 && baseScore >= 60 {
		baseScore += 5
	}
	if baseScore > 100 {
		baseScore = 100
	}

	return RiskFinding{
		BOMRef:             comp.BOMRef,
		Name:               comp.Name,
		AssetType:          comp.CryptoProperties.AssetType,
		Tier:               sens.Tier,
		DataClassification: sens.DataClassification,
		RetentionYears:     sens.RetentionYears,
		MigrationYears:     sens.MigrationYears,
		MoscaUrgencyYears:  urgency,
		QuantumStatus:      qStatus,
		RiskScore:          baseScore,
		Severity:           scoreToSeverity(baseScore),
		HNDLExposed:        hndlExposed,
		Locations:          locs,
		Recommendation:     recommendForAlgorithm(comp.Name, qStatus),
	}
}

func classifyAlgorithmStatus(comp CBOMComponent) string {
	for _, p := range comp.Properties {
		if p.Name == "cryptobom:quantum_status" {
			switch p.Value {
			case "weak-classical":
				return "broken-classical"
			case "quantum-vulnerable":
				return "quantum-vulnerable"
			case "quantum-safe-l1":
				return "quantum-moderate"
			case "quantum-safe-l3", "quantum-safe-l5":
				return "quantum-safe"
			case "pqc-hybrid":
				return "pqc-hybrid"
			}
		}
	}

	upper := strings.ToUpper(comp.Name)
	switch {
	case strings.Contains(upper, "MLKEM") || strings.Contains(upper, "ML-KEM") || strings.Contains(upper, "KYBER"):
		return "pqc-hybrid"
	case strings.Contains(upper, "MD5") || strings.Contains(upper, "SHA-1") || strings.Contains(upper, "DES") || strings.Contains(upper, "RC4"):
		return "broken-classical"
	case strings.Contains(upper, "RSA") || strings.Contains(upper, "ECDSA") || strings.Contains(upper, "X25519") || strings.Contains(upper, "ECDHE"):
		return "quantum-vulnerable"
	case strings.Contains(upper, "AES-256") || strings.Contains(upper, "CHACHA20") || strings.Contains(upper, "SHA-384") || strings.Contains(upper, "SHA-512"):
		return "quantum-safe"
	case strings.Contains(upper, "AES") || strings.Contains(upper, "SHA-256"):
		return "quantum-moderate"
	default:
		return "unknown"
	}
}

func scoreToSeverity(score int) string {
	switch {
	case score >= 85:
		return "critical"
	case score >= 65:
		return "high"
	case score >= 35:
		return "medium"
	case score > 0:
		return "low"
	default:
		return "info"
	}
}

func recommendForAlgorithm(name, status string) string {
	switch status {
	case "broken-classical":
		upper := strings.ToUpper(name)
		if strings.Contains(upper, "MD5") || strings.Contains(upper, "SHA-1") {
			return "Replace deprecated hash with SHA-256 or SHA-384."
		}
		return "Replace broken cipher with AES-256-GCM or ChaCha20-Poly1305."
	case "quantum-vulnerable":
		return "Migrate key exchange/asymmetric primitive to hybrid PQC (X25519+ML-KEM-768 / ML-DSA)."
	case "quantum-moderate":
		return "Upgrade symmetric key size to 256-bit (AES-256-GCM / SHA-384+) for Grover margin."
	case "pqc-hybrid", "quantum-safe":
		return "No action required; algorithm meets post-quantum readiness baseline."
	default:
		return "Review algorithm parameters and migrate to NIST-standardized PQC or 256-bit symmetric primitives."
	}
}

func extractLocations(comp CBOMComponent) []string {
	if comp.Evidence == nil {
		return nil
	}
	seen := make(map[string]struct{})
	out := make([]string, 0, len(comp.Evidence.Occurrences))
	for _, occ := range comp.Evidence.Occurrences {
		if occ.Location == "" {
			continue
		}
		if _, ok := seen[occ.Location]; !ok {
			seen[occ.Location] = struct{}{}
			out = append(out, occ.Location)
		}
	}
	sort.Strings(out)
	return out
}
