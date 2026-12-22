package cyclonedx

import (
	"crypto/rand"
	"fmt"
	"time"

	"github.com/HarshaDevadiga17/CryptoBOM-Guard/engine/cbom-go/internal/rawfinding"
)

func newSerialNumber() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("urn:uuid:%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// BuildFromFindings normalizes AST, binary/container, and passive TLS RawFinding entries
// into a deduplicated CycloneDX 1.6 CBOM document with dependency links.
func BuildFromFindings(serviceName string, findings []rawfinding.RawFinding) BOM {
	if serviceName == "" {
		serviceName = "cryptobom-scanned-target"
	}

	builder := newCBOMBuilder(serviceName)
	for _, f := range findings {
		builder.ingest(f)
	}

	bom := BOM{
		BOMFormat:    "CycloneDX",
		SpecVersion:  "1.6",
		SerialNumber: newSerialNumber(),
		Version:      1,
		Metadata: BOMMetadata{
			Timestamp: time.Now().UTC().Format(time.RFC3339),
			Tools: &ToolsList{
				Components: []ToolComponent{
					{
						Type:    "application",
						Name:    "CryptoBOM-Guard",
						Version: "0.2.0",
					},
				},
			},
		},
	}

	return builder.finalize(bom)
}
