package finding

import (
	"encoding/json"
	"testing"
)

func TestRawFindingMarshal(t *testing.T) {
	f := RawFinding{
		SchemaVersion: "1.0.0",
		FindingID:     "tls-test-001",
		SourceType:    "tls",
		Timestamp:     "2026-12-10T15:00:00Z",
		Asset: AssetInfo{
			Location:    "10.0.1.25:443",
			SrcEndpoint: "10.0.1.10:54321",
			DstEndpoint: "10.0.1.25:443",
			SNI:         "payments.internal",
		},
		Crypto: CryptoInfo{
			Primitive:   "cipher-suite",
			Algorithm:   "RSA",
			KeySizeBits: 1024,
			CipherSuite: "TLS_RSA_WITH_AES_128_CBC_SHA",
			TLSVersion:  "TLS 1.2",
		},
		Confidence: "high",
	}

	data, err := json.Marshal(f)
	if err != nil {
		t.Fatalf("failed to marshal RawFinding: %v", err)
	}
	if len(data) == 0 {
		t.Fatal("expected non-empty JSON output")
	}
}
