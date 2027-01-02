package scoring

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"sort"
	"strconv"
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
	compByRef := make(map[string]CBOMComponent, len(cbom.Components))
	for _, c := range cbom.Components {
		compByRef[c.BOMRef] = c
		if serviceName == "unknown-service" && c.Type == "application" &&
			strings.HasPrefix(c.BOMRef, "asset:") && !strings.HasPrefix(c.BOMRef, "asset:endpoint:") {
			serviceName = c.Name
		}
	}

	parentsByRef := make(map[string][]string)
	for _, dep := range cbom.Dependencies {
		for _, child := range dep.DependsOn {
			parentsByRef[child] = append(parentsByRef[child], dep.Ref)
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

		var rf RiskFinding
		switch comp.CryptoProperties.AssetType {
		case "algorithm":
			rf = scoreAlgorithmComponent(comp, serviceName, parentsByRef, compByRef, pol)
		case "protocol":
			rf = scoreProtocolComponent(comp, serviceName, parentsByRef, compByRef, pol)
		case "certificate":
			rf = scoreCertificateComponent(comp, serviceName, parentsByRef, compByRef, pol)
		case "related-crypto-material":
			rf = scoreKeyMaterialComponent(comp, serviceName, parentsByRef, compByRef, pol)
		default:
			continue
		}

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

func finalizeFinding(
	comp CBOMComponent,
	serviceName string,
	parentsByRef map[string][]string,
	compByRef map[string]CBOMComponent,
	pol policy.RetentionPolicy,
	qStatus string,
	baseScore int,
	forceHNDL bool,
	recommendation string,
) RiskFinding {
	locs := resolveLocations(comp, parentsByRef, compByRef)
	policyInputs := append([]string{comp.Name}, locs...)
	for _, pRef := range parentsByRef[comp.BOMRef] {
		if pComp, ok := compByRef[pRef]; ok {
			policyInputs = append(policyInputs, pComp.Name)
		}
	}

	sens := pol.Resolve(serviceName, policyInputs)
	urgency := (sens.RetentionYears + sens.MigrationYears) - pol.CRQCHorizonYears

	hndlExposed := forceHNDL
	switch qStatus {
	case "broken-classical":
		hndlExposed = true
	case "quantum-vulnerable":
		if urgency > 0 {
			hndlExposed = true
		}
	}

	score := baseScore
	if sens.Tier == "tier-0" && score >= 30 {
		score += 15
	} else if sens.Tier == "tier-1" && score >= 60 {
		score += 5
	}
	if hndlExposed && urgency > 0 && score >= 60 {
		score += 5
	}
	if score > 100 {
		score = 100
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
		RiskScore:          score,
		Severity:           scoreToSeverity(score),
		HNDLExposed:        hndlExposed,
		Locations:          locs,
		Recommendation:     recommendation,
	}
}

func scoreAlgorithmComponent(
	comp CBOMComponent,
	serviceName string,
	parentsByRef map[string][]string,
	compByRef map[string]CBOMComponent,
	pol policy.RetentionPolicy,
) RiskFinding {
	qStatus := classifyAlgorithmStatus(comp)
	baseScore := 10
	switch qStatus {
	case "broken-classical":
		baseScore = 80
	case "quantum-vulnerable":
		baseScore = 65
		if isWeakClassicalKeySize(comp) {
			baseScore = 85
			qStatus = "broken-classical"
		}
	case "quantum-moderate":
		baseScore = 30
	case "quantum-safe":
		baseScore = 5
	case "pqc-hybrid":
		baseScore = 0
	default:
		baseScore = 40
	}

	return finalizeFinding(
		comp,
		serviceName,
		parentsByRef,
		compByRef,
		pol,
		qStatus,
		baseScore,
		false,
		recommendForAlgorithm(comp.Name, qStatus),
	)
}

func scoreProtocolComponent(
	comp CBOMComponent,
	serviceName string,
	parentsByRef map[string][]string,
	compByRef map[string]CBOMComponent,
	pol policy.RetentionPolicy,
) RiskFinding {
	pp := comp.CryptoProperties.ProtocolProperties
	ver := ""
	if pp != nil {
		ver = strings.ToLower(strings.TrimSpace(pp.Version))
	}

	qStatus := "quantum-vulnerable"
	baseScore := 65
	rec := "Upgrade TLS protocol to TLS 1.3 with hybrid X25519+ML-KEM-768 key exchange."

	switch {
	case strings.Contains(ver, "ssl") || ver == "1.0" || ver == "1.1":
		qStatus = "broken-classical"
		baseScore = 85
		rec = "Disable deprecated SSL/TLS 1.0/1.1 immediately and migrate to TLS 1.3 with X25519+ML-KEM-768."
	case ver == "1.2":
		qStatus = "quantum-vulnerable"
		baseScore = 70
		if pp != nil {
			for _, cs := range pp.CipherSuites {
				upperCS := strings.ToUpper(cs.Name)
				if strings.Contains(upperCS, "_RSA_WITH_") || strings.Contains(upperCS, "3DES") || strings.Contains(upperCS, "RC4") {
					qStatus = "broken-classical"
					baseScore = 85
					rec = "Replace static RSA/CBC/3DES TLS 1.2 cipher suites with TLS 1.3 and hybrid X25519+ML-KEM-768."
					break
				}
			}
		}
	case ver == "1.3":
		hasPQC := false
		if pp != nil {
			for _, cs := range pp.CipherSuites {
				for _, algRef := range cs.Algorithms {
					if algComp, ok := compByRef[algRef]; ok && classifyAlgorithmStatus(algComp) == "pqc-hybrid" {
						hasPQC = true
						break
					}
				}
			}
		}
		if hasPQC {
			qStatus = "pqc-hybrid"
			baseScore = 0
			rec = "No action required; TLS 1.3 negotiates PQC hybrid key exchange."
		} else {
			qStatus = "quantum-vulnerable"
			baseScore = 60
			rec = "Enable hybrid PQC key exchange (X25519+ML-KEM-768) on TLS 1.3 endpoints."
		}
	}

	return finalizeFinding(comp, serviceName, parentsByRef, compByRef, pol, qStatus, baseScore, false, rec)
}

func scoreCertificateComponent(
	comp CBOMComponent,
	serviceName string,
	parentsByRef map[string][]string,
	compByRef map[string]CBOMComponent,
	pol policy.RetentionPolicy,
) RiskFinding {
	cp := comp.CryptoProperties.CertificateProperties
	qStatus := "quantum-vulnerable"
	baseScore := 65
	rec := "Plan certificate migration to PQC signatures (ML-DSA) or hybrid PKI."

	if cp != nil {
		if sigComp, ok := compByRef[cp.SignatureAlgorithmRef]; ok {
			upperSig := strings.ToUpper(sigComp.Name)
			if strings.Contains(upperSig, "MD5") || strings.Contains(upperSig, "SHA1") {
				qStatus = "broken-classical"
				baseScore = 85
				rec = "Re-issue certificate immediately: SHA-1/MD5 certificate signatures are cryptographically broken."
			}
		}
		if keyComp, ok := compByRef[cp.SubjectPublicKeyRef]; ok {
			if isWeakKeyMaterial(keyComp) {
				qStatus = "broken-classical"
				baseScore = 85
				rec = "Replace weak <2048-bit RSA certificate immediately; transition to RSA-3072+/ECDSA or ML-DSA."
			}
		}
	}

	return finalizeFinding(comp, serviceName, parentsByRef, compByRef, pol, qStatus, baseScore, false, rec)
}

func scoreKeyMaterialComponent(
	comp CBOMComponent,
	serviceName string,
	parentsByRef map[string][]string,
	compByRef map[string]CBOMComponent,
	pol policy.RetentionPolicy,
) RiskFinding {
	qStatus := "quantum-vulnerable"
	baseScore := 65
	rec := "Rotate classical asymmetric key material to PQC hybrid or quantum-resistant algorithms."

	rcm := comp.CryptoProperties.RelatedCryptoMaterialProperties
	if rcm != nil {
		if algComp, ok := compByRef[rcm.AlgorithmRef]; ok {
			algStatus := classifyAlgorithmStatus(algComp)
			if algStatus == "pqc-hybrid" || algStatus == "quantum-safe" {
				qStatus = algStatus
				baseScore = 0
				rec = "No action required; key material is post-quantum ready."
			}
		}
		if isWeakKeyMaterial(comp) {
			qStatus = "broken-classical"
			baseScore = 85
			rec = "Revoke and replace weak asymmetric key (<2048-bit RSA or <256-bit ECC) immediately."
		}
	}

	return finalizeFinding(comp, serviceName, parentsByRef, compByRef, pol, qStatus, baseScore, false, rec)
}

func isWeakClassicalKeySize(comp CBOMComponent) bool {
	if comp.CryptoProperties == nil || comp.CryptoProperties.AlgorithmProperties == nil {
		return false
	}
	bits, err := strconv.Atoi(comp.CryptoProperties.AlgorithmProperties.ParameterSetIdentifier)
	if err != nil || bits <= 0 {
		return false
	}
	upper := strings.ToUpper(comp.Name)
	if strings.Contains(upper, "RSA") && bits < 2048 {
		return true
	}
	if strings.Contains(upper, "ECDSA") && bits < 256 {
		return true
	}
	return false
}

func isWeakKeyMaterial(comp CBOMComponent) bool {
	if comp.CryptoProperties == nil || comp.CryptoProperties.RelatedCryptoMaterialProperties == nil {
		return false
	}
	rcm := comp.CryptoProperties.RelatedCryptoMaterialProperties
	if rcm.Size <= 0 {
		return false
	}
	upper := strings.ToUpper(comp.Name)
	if strings.Contains(upper, "RSA") && rcm.Size < 2048 {
		return true
	}
	if (strings.Contains(upper, "EC") || strings.Contains(upper, "ECDSA")) && rcm.Size < 256 {
		return true
	}
	return false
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
		if strings.Contains(upper, "RSA") {
			return "Replace weak RSA (<2048-bit) immediately and migrate toward hybrid PQC (X25519+ML-KEM-768 / ML-DSA)."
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

func resolveLocations(
	comp CBOMComponent,
	parentsByRef map[string][]string,
	compByRef map[string]CBOMComponent,
) []string {
	seen := make(map[string]struct{})
	var out []string
	add := func(loc string) {
		if loc == "" {
			return
		}
		if _, ok := seen[loc]; !ok {
			seen[loc] = struct{}{}
			out = append(out, loc)
		}
	}

	if comp.Evidence != nil {
		for _, occ := range comp.Evidence.Occurrences {
			add(occ.Location)
		}
	}
	if len(out) == 0 {
		for _, pRef := range parentsByRef[comp.BOMRef] {
			if pComp, ok := compByRef[pRef]; ok {
				if pComp.Evidence != nil {
					for _, occ := range pComp.Evidence.Occurrences {
						add(occ.Location)
					}
				}
				if strings.HasPrefix(pComp.BOMRef, "asset:endpoint:") {
					add(pComp.Name)
				}
			}
		}
	}
	sort.Strings(out)
	return out
}
