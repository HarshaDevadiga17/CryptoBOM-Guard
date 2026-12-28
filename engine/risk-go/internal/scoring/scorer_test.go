package scoring

import (
	"testing"

	"github.com/HarshaDevadiga17/CryptoBOM-Guard/engine/risk-go/internal/policy"
)

func TestScoreCBOMFlagsMoscaHNDLExposure(t *testing.T) {
	pol := policy.DefaultPolicy()
	lvl0 := 0
	lvl3 := 3

	cbom := CBOM{
		BOMFormat:    "CycloneDX",
		SpecVersion:  "1.6",
		SerialNumber: "urn:uuid:11111111-1111-4111-8111-111111111111",
		Components: []CBOMComponent{
			{Type: "application", BOMRef: "asset:payment-svc", Name: "payment-svc"},
			{
				Type:   "cryptographic-asset",
				BOMRef: "crypto:alg:rsa-1024",
				Name:   "RSA-1024",
				Properties: []CBOMProperty{
					{Name: "cryptobom:quantum_status", Value: "quantum-vulnerable"},
				},
				CryptoProperties: &CryptoProperties{
					AssetType: "algorithm",
					AlgorithmProperties: &AlgorithmProperties{
						Primitive:                "pke",
						ParameterSetIdentifier:   "1024",
						NISTQuantumSecurityLevel: &lvl0,
					},
				},
				Evidence: &CBOMEvidence{
					Occurrences: []CBOMOccurrence{{Location: "src/payment/vault.cpp"}},
				},
			},
			{
				Type:   "cryptographic-asset",
				BOMRef: "crypto:alg:x25519mlkem768",
				Name:   "X25519MLKEM768",
				Properties: []CBOMProperty{
					{Name: "cryptobom:quantum_status", Value: "pqc-hybrid"},
				},
				CryptoProperties: &CryptoProperties{
					AssetType: "algorithm",
					AlgorithmProperties: &AlgorithmProperties{
						Primitive:                "kem",
						NISTQuantumSecurityLevel: &lvl3,
					},
				},
				Evidence: &CBOMEvidence{
					Occurrences: []CBOMOccurrence{{Location: "10.0.3.80:443"}},
				},
			},
		},
	}

	report := ScoreCBOM(cbom, pol)
	if report.Summary.TotalCryptoAssets != 2 {
		t.Fatalf("expected 2 scored assets, got %d", report.Summary.TotalCryptoAssets)
	}
	if report.Summary.HNDLExposedCount != 1 {
		t.Fatalf("expected 1 HNDL exposed asset, got %d", report.Summary.HNDLExposedCount)
	}
	if report.Findings[0].BOMRef != "crypto:alg:rsa-1024" || !report.Findings[0].HNDLExposed || report.Findings[0].Severity != "critical" {
		t.Fatalf("expected critical HNDL-exposed RSA-1024 finding, got %+v", report.Findings[0])
	}
	if report.Findings[1].QuantumStatus != "pqc-hybrid" || report.Findings[1].HNDLExposed {
		t.Fatalf("expected non-exposed PQC hybrid finding, got %+v", report.Findings[1])
	}
}
