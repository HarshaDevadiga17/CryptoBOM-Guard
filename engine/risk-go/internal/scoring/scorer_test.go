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

func TestScoresAllFourCycloneDXAssetTypes(t *testing.T) {
	pol := policy.DefaultPolicy()
	lvl0 := 0
	lvl3 := 3

	cbom := CBOM{
		BOMFormat:   "CycloneDX",
		SpecVersion: "1.6",
		Components: []CBOMComponent{
			{Type: "application", BOMRef: "asset:payment-gateway", Name: "payment-gateway"},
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
			},
			{
				Type:   "cryptographic-asset",
				BOMRef: "crypto:alg:rsa-1024",
				Name:   "RSA-1024",
				CryptoProperties: &CryptoProperties{
					AssetType: "algorithm",
					AlgorithmProperties: &AlgorithmProperties{
						Primitive:                "pke",
						ParameterSetIdentifier:   "1024",
						NISTQuantumSecurityLevel: &lvl0,
					},
				},
			},
			{
				Type:   "cryptographic-asset",
				BOMRef: "crypto:proto:tls:1-2",
				Name:   "TLS 1.2",
				CryptoProperties: &CryptoProperties{
					AssetType: "protocol",
					ProtocolProperties: &ProtocolProperties{
						Type:    "tls",
						Version: "1.2",
						CipherSuites: []CBOMCipherSuite{
							{Name: "TLS_RSA_WITH_AES_128_CBC_SHA"},
						},
					},
				},
			},
			{
				Type:   "cryptographic-asset",
				BOMRef: "crypto:proto:tls:1-3",
				Name:   "TLS 1.3",
				CryptoProperties: &CryptoProperties{
					AssetType: "protocol",
					ProtocolProperties: &ProtocolProperties{
						Type:    "tls",
						Version: "1.3",
						CipherSuites: []CBOMCipherSuite{
							{Name: "TLS_AES_256_GCM_SHA384", Algorithms: []string{"crypto:alg:x25519mlkem768"}},
						},
					},
				},
			},
			{
				Type:   "cryptographic-asset",
				BOMRef: "crypto:key:rsa-1024-pay",
				Name:   "RSA-1024 Public Key (CN=payments.internal)",
				CryptoProperties: &CryptoProperties{
					AssetType: "related-crypto-material",
					RelatedCryptoMaterialProperties: &RelatedCryptoMaterialProperties{
						Type:         "public-key",
						Size:         1024,
						AlgorithmRef: "crypto:alg:rsa-1024",
					},
				},
			},
			{
				Type:   "cryptographic-asset",
				BOMRef: "crypto:cert:payments-rsa-1024",
				Name:   "CN=payments.internal",
				CryptoProperties: &CryptoProperties{
					AssetType: "certificate",
					CertificateProperties: &CertificateProperties{
						SubjectName:         "CN=payments.internal",
						IssuerName:          "CN=payments.internal",
						SubjectPublicKeyRef: "crypto:key:rsa-1024-pay",
					},
				},
			},
		},
		Dependencies: []CBOMDependency{
			{
				Ref:       "crypto:cert:payments-rsa-1024",
				DependsOn: []string{"crypto:key:rsa-1024-pay"},
			},
		},
	}

	report := ScoreCBOM(cbom, pol)
	if report.Summary.TotalCryptoAssets != 6 {
		t.Fatalf("expected 6 scored crypto assets across all 4 types, got %d", report.Summary.TotalCryptoAssets)
	}

	byRef := make(map[string]RiskFinding)
	for _, f := range report.Findings {
		byRef[f.BOMRef] = f
	}

	if f := byRef["crypto:proto:tls:1-2"]; f.Severity != "critical" || !f.HNDLExposed {
		t.Fatalf("expected critical HNDL-exposed TLS 1.2 static-RSA protocol, got %+v", f)
	}
	if f := byRef["crypto:proto:tls:1-3"]; f.QuantumStatus != "pqc-hybrid" || f.RiskScore != 0 {
		t.Fatalf("expected pqc-hybrid TLS 1.3 protocol with risk 0, got %+v", f)
	}
	if f := byRef["crypto:cert:payments-rsa-1024"]; f.Severity != "critical" || !f.HNDLExposed {
		t.Fatalf("expected critical RSA-1024 certificate, got %+v", f)
	}
	if f := byRef["crypto:key:rsa-1024-pay"]; f.Severity != "critical" || !f.HNDLExposed {
		t.Fatalf("expected critical RSA-1024 public key material, got %+v", f)
	}
}
