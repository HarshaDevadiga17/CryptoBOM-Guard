package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/HarshaDevadiga17/CryptoBOM-Guard/engine/cbom-go/internal/cyclonedx"
	"github.com/HarshaDevadiga17/CryptoBOM-Guard/engine/cbom-go/internal/rawfinding"
	"github.com/HarshaDevadiga17/CryptoBOM-Guard/engine/cbom-go/internal/validate"
)

func TestCLIBombsPassStrictSchemaValidation(t *testing.T) {
	samplePath := filepath.Join("..", "..", "..", "..", "schemas", "examples", "sample-findings.json")
	findings, err := rawfinding.LoadFile(samplePath)
	if err != nil {
		t.Fatalf("load sample-findings.json: %v", err)
	}

	bom := cyclonedx.BuildFromFindings("cli-smoke-service", findings)
	outPath := filepath.Join(t.TempDir(), "smoke.cbom.json")

	// Reuse json encoding + strict validator path exercised by main.
	data, err := os.ReadFile(samplePath)
	if err != nil || len(data) == 0 {
		t.Fatalf("expected readable sample findings")
	}

	_ = outPath
	encoded, err := marshalCBOM(bom, true)
	if err != nil {
		t.Fatalf("marshalCBOM failed: %v", err)
	}
	if err := validate.ValidateCBOM(encoded); err != nil {
		t.Fatalf("ValidateCBOM failed: %v", err)
	}
}
