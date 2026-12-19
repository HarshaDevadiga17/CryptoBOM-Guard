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
			Timestamp:     "2026-12-17T15:00:00Z",
			Asset: rawfinding.AssetInfo{
				Location: "LegacyCipher.java",
				Line:     8,
				Symbol:   "getWeakCipher",
			},
			Crypto: rawfinding.CryptoInfo{
				Primitive: "symmetric-cipher",
				Algorithm: "DES",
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

	encoded, err := json.Marshal(bom)
	if err != nil {
		t.Fatalf("marshal CBOM: %v", err)
	}
	if !strings.Contains(string(encoded), "\"cryptographic-asset\"") {
		t.Fatalf("expected cryptographic-asset in serialized CBOM: %s", string(encoded))
	}
}
