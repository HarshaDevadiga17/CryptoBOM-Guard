package cyclonedx

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/HarshaDevadiga17/CryptoBOM-Guard/engine/cbom-go/internal/rawfinding"
)

func TestBuildFromFindingsProducesCycloneDX16CBOM(t *testing.T) {
	findings := []rawfinding.RawFinding{
		{
			SchemaVersion: "1.0.0",
			FindingID:     "ast-java-001",
			SourceType:    "ast",
			Timestamp:     "2026-12-21T15:00:00Z",
			Asset: rawfinding.AssetInfo{
				Location: "LegacyCipher.java",
				Line:     8,
				Symbol:   "getWeakCipher",
			},
			Crypto: rawfinding.CryptoInfo{
				Primitive:   "symmetric-cipher",
				Algorithm:   "DES",
				KeySizeBits: 56,
				Mode:        "ECB",
				Padding:     "PKCS5Padding",
			},
			Confidence: "high",
		},
	}

	bom := BuildFromFindings("payment-service", findings)
	if bom.BOMFormat != "CycloneDX" || bom.SpecVersion != "1.6" {
		t.Fatalf("unexpected BOM header: %+v", bom)
	}
	if !strings.HasPrefix(bom.SerialNumber, "urn:uuid:") {
		t.Fatalf("unexpected serialNumber: %s", bom.SerialNumber)
	}
	if len(bom.Components) != 2 {
		t.Fatalf("expected 2 components (root + 1 crypto asset), got %d", len(bom.Components))
	}

	alg := bom.Components[1]
	if alg.CryptoProperties == nil || alg.CryptoProperties.AlgorithmProperties == nil {
		t.Fatalf("expected algorithmProperties, got %+v", alg)
	}
	if alg.CryptoProperties.AlgorithmProperties.Primitive != "block-cipher" {
		t.Fatalf("expected block-cipher primitive, got %s", alg.CryptoProperties.AlgorithmProperties.Primitive)
	}
	if alg.CryptoProperties.AlgorithmProperties.Mode != "ecb" || alg.CryptoProperties.AlgorithmProperties.Padding != "pkcs5" {
		t.Fatalf("expected normalized mode/padding, got %+v", alg.CryptoProperties.AlgorithmProperties)
	}

	encoded, err := json.Marshal(bom)
	if err != nil {
		t.Fatalf("marshal CBOM: %v", err)
	}
	if !strings.Contains(string(encoded), "\"cryptographic-asset\"") {
		t.Fatalf("expected cryptographic-asset in serialized CBOM: %s", string(encoded))
	}
}

func TestDeduplicationAndMultiLayerGraphAcrossASTBinaryTLS(t *testing.T) {
	findings := []rawfinding.RawFinding{
		{
			SchemaVersion: "1.0.0",
			FindingID:     "ast-py-md5",
			SourceType:    "ast",
			Timestamp:     "2026-12-21T15:00:00Z",
			Asset: rawfinding.AssetInfo{
				Location: "src/hash.py",
				Language: "python",
				Line:     6,
				Symbol:   "legacy_digest",
			},
			Crypto: rawfinding.CryptoInfo{
				Primitive: "hash",
				Algorithm: "MD5",
			},
			Confidence: "high",
		},
		{
			SchemaVersion: "1.0.0",
			FindingID:     "bin-elf-md5",
			SourceType:    "binary",
			Timestamp:     "2026-12-21T15:00:01Z",
			Asset: rawfinding.AssetInfo{
				Location: "usr/bin/payment-svc",
				Symbol:   "EVP_md5",
			},
			Crypto: rawfinding.CryptoInfo{
				Primitive: "hash",
				Algorithm: "MD5",
			},
			Confidence: "high",
			Metadata: map[string]any{
				"image_tag":       "cryptobom/payment-svc:1.0.0",
				"container_layer": "layer1/layer.tar.gz",
				"section":         ".rodata",
				"section_offset":  float64(64),
			},
		},
		{
			SchemaVersion: "1.0.0",
			FindingID:     "tls-sess-1",
			SourceType:    "tls",
			Timestamp:     "2026-12-21T15:00:02Z",
			Asset: rawfinding.AssetInfo{
				Location: "10.0.1.25:443",
				SNI:      "payments.internal",
			},
			Crypto: rawfinding.CryptoInfo{
				Primitive:   "cipher-suite",
				Algorithm:   "RSA",
				KeySizeBits: 1024,
				CipherSuite: "TLS_RSA_WITH_AES_128_CBC_SHA",
				TLSVersion:  "TLS 1.2",
				Certificate: &rawfinding.CertificateInfo{
					Subject:            "CN=payments.internal",
					Issuer:             "CN=payments.internal",
					NotBefore:          "2025-01-01T00:00:00Z",
					NotAfter:           "2028-01-01T00:00:00Z",
					PublicKeyAlgorithm: "RSA",
					PublicKeyBits:      1024,
					SignatureAlgorithm: "SHA256-RSA",
				},
			},
			Confidence: "high",
		},
		{
			SchemaVersion: "1.0.0",
			FindingID:     "tls-sess-2",
			SourceType:    "tls",
			Timestamp:     "2026-12-21T15:00:03Z",
			Asset: rawfinding.AssetInfo{
				Location: "10.0.3.80:443",
				SNI:      "pqc-vault.internal",
			},
			Crypto: rawfinding.CryptoInfo{
				Primitive:   "cipher-suite",
				Algorithm:   "X25519MLKEM768",
				CipherSuite: "TLS_AES_256_GCM_SHA384",
				TLSVersion:  "TLS 1.3",
			},
			Confidence: "high",
		},
	}

	bom := BuildFromFindings("payment-platform", findings)

	byRef := make(map[string]Component)
	assetTypes := make(map[string]int)
	for _, c := range bom.Components {
		byRef[c.BOMRef] = c
		if c.CryptoProperties != nil {
			assetTypes[c.CryptoProperties.AssetType]++
		}
	}

	// MD5 from AST + Binary must deduplicate into one component with 2 occurrences.
	md5Comp, ok := byRef["crypto:alg:md5-128"]
	if !ok {
		t.Fatalf("expected deduplicated crypto:alg:md5-128 component, got keys: %v", byRef)
	}
	if md5Comp.Evidence == nil || len(md5Comp.Evidence.Occurrences) != 2 {
		t.Fatalf("expected 2 merged occurrences for MD5, got %+v", md5Comp.Evidence)
	}

	// All 4 CycloneDX 1.6 assetTypes must be present.
	for _, requiredType := range []string{"algorithm", "protocol", "certificate", "related-crypto-material"} {
		if assetTypes[requiredType] == 0 {
			t.Fatalf("expected at least one component with assetType=%s, got %+v", requiredType, assetTypes)
		}
	}

	// PQC hybrid must map to NIST Quantum Security Level 3.
	pqcComp, ok := byRef["crypto:alg:x25519mlkem768"]
	if !ok || pqcComp.CryptoProperties.AlgorithmProperties.NISTQuantumSecurityLevel == nil || *pqcComp.CryptoProperties.AlgorithmProperties.NISTQuantumSecurityLevel != 3 {
		t.Fatalf("expected X25519MLKEM768 with NIST quantum level 3, got %+v", pqcComp)
	}

	// Dependency graph must include root -> container and endpoint -> protocol/certificate.
	depMap := make(map[string][]string)
	for _, d := range bom.Dependencies {
		depMap[d.Ref] = d.DependsOn
	}
	if len(depMap["asset:payment-platform"]) < 3 {
		t.Fatalf("expected root application dependencies, got %+v", depMap["asset:payment-platform"])
	}
	if len(depMap["asset:container:cryptobom-payment-svc-1-0-0"]) == 0 {
		t.Fatalf("expected container dependency links, got %+v", depMap)
	}
	if len(depMap["asset:endpoint:10-0-1-25-443"]) < 2 {
		t.Fatalf("expected TLS endpoint dependency links, got %+v", depMap["asset:endpoint:10-0-1-25-443"])
	}
}
