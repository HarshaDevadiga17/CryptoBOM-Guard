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

// BuildFromFindings constructs a CycloneDX 1.6 CBOM document from raw scanner findings.
// Full component deduplication, OID/quantum-level mapping, and dependency linking arrive on Day 12.
func BuildFromFindings(serviceName string, findings []rawfinding.RawFinding) BOM {
	if serviceName == "" {
		serviceName = "cryptobom-scanned-target"
	}

	rootRef := "asset:" + serviceName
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
		Components: []Component{
			{
				Type:   "application",
				BOMRef: rootRef,
				Name:   serviceName,
			},
		},
	}

	dependsOn := make([]string, 0, len(findings))
	for i, f := range findings {
		ref := fmt.Sprintf("crypto:%s:%d", f.SourceType, i+1)
		comp := Component{
			Type:   "cryptographic-asset",
			BOMRef: ref,
			Name:   f.Crypto.Algorithm,
			CryptoProperties: &CryptoProperties{
				AssetType: "algorithm",
				AlgorithmProperties: &AlgorithmProperties{
					Primitive: f.Crypto.Primitive,
				},
			},
			Evidence: &Evidence{
				Occurrences: []Occurrence{
					{
						Location: f.Asset.Location,
						Line:     f.Asset.Line,
						Symbol:   f.Asset.Symbol,
					},
				},
			},
		}
		bom.Components = append(bom.Components, comp)
		dependsOn = append(dependsOn, ref)
	}

	if len(dependsOn) > 0 {
		bom.Dependencies = []Dependency{
			{
				Ref:       rootRef,
				DependsOn: dependsOn,
			},
		}
	}

	return bom
}
