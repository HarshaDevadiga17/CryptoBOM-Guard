package validate

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/HarshaDevadiga17/CryptoBOM-Guard/engine/cbom-go/internal/cyclonedx"
	"github.com/HarshaDevadiga17/CryptoBOM-Guard/engine/cbom-go/internal/rawfinding"
)

func TestSampleCBOMPassesOfficialCycloneDX16Schema(t *testing.T) {
	samplePath := filepath.Join("..", "..", "..", "..", "schemas", "examples", "sample-cbom.json")
	raw, err := os.ReadFile(samplePath)
	if err != nil {
		t.Fatalf("read sample-cbom.json: %v", err)
	}
	if err := ValidateCBOM(raw); err != nil {
		t.Fatalf("sample-cbom.json failed strict CycloneDX 1.6 validation: %v", err)
	}
}

func TestGeneratedMultiLayerCBOMPassesOfficialCycloneDX16Schema(t *testing.T) {
	findings := []rawfinding.RawFinding{
		{
			SchemaVersion: "1.0.0",
			FindingID:     "ast-java-des",
			SourceType:    "ast",
			Timestamp:     "2026-12-22T15:00:00Z",
			Asset: rawfinding.AssetInfo{
				Location: "src/LegacyCipher.java",
				Language: "java",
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
		{
			SchemaVersion: "1.0.0",
			FindingID:     "bin-elf-md5",
			SourceType:    "binary",
			Timestamp:     "2026-12-22T15:00:01Z",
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
			Timestamp:     "2026-12-22T15:00:02Z",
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
			Timestamp:     "2026-12-22T15:00:03Z",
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

	bom := cyclonedx.BuildFromFindings("midproject-payments", findings)
	encoded, err := json.MarshalIndent(bom, "", "  ")
	if err != nil {
		t.Fatalf("marshal CBOM: %v", err)
	}

	if err := ValidateCBOM(encoded); err != nil {
		t.Fatalf("generated CBOM failed strict CycloneDX 1.6 validation: %v\nCBOM:\n%s", err, string(encoded))
	}
}

func TestRejectsInvalidCycloneDX16Payloads(t *testing.T) {
	cases := []struct {
		name string
		json string
	}{
		{
			name: "wrong bomFormat",
			json: `{"bomFormat":"SPDX","specVersion":"1.6"}`,
		},
		{
			name: "invalid algorithm primitive enum",
			json: `{
				"bomFormat":"CycloneDX",
				"specVersion":"1.6",
				"components":[{
					"type":"cryptographic-asset",
					"bom-ref":"bad-1",
					"name":"MD5",
					"cryptoProperties":{
						"assetType":"algorithm",
						"algorithmProperties":{"primitive":"not-a-valid-primitive"}
					}
				}]
			}`,
		},
		{
			name: "invalid padding enum",
			json: `{
				"bomFormat":"CycloneDX",
				"specVersion":"1.6",
				"components":[{
					"type":"cryptographic-asset",
					"bom-ref":"bad-2",
					"name":"DES",
					"cryptoProperties":{
						"assetType":"algorithm",
						"algorithmProperties":{"primitive":"block-cipher","padding":"pkcs5padding"}
					}
				}]
			}`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := ValidateCBOM([]byte(tc.json)); err == nil {
				t.Fatalf("expected validation error for %s, got nil", tc.name)
			}
		})
	}
}
