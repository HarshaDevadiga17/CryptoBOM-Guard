package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/HarshaDevadiga17/CryptoBOM-Guard/engine/cbom-go/internal/cyclonedx"
	"github.com/HarshaDevadiga17/CryptoBOM-Guard/engine/cbom-go/internal/rawfinding"
	"github.com/HarshaDevadiga17/CryptoBOM-Guard/engine/cbom-go/internal/validate"
)

func main() {
	astPath := flag.String("ast", "", "Path to AST findings JSON file")
	binPath := flag.String("binary", "", "Path to binary/container findings JSON file")
	tlsPath := flag.String("tls", "", "Path to TLS findings JSON file")
	serviceName := flag.String("service", "cryptobom-scanned-target", "Target service/application name")
	validateSchema := flag.Bool("validate", false, "Validate output CBOM against the embedded CycloneDX 1.6 JSON Schema")
	outputPath := flag.String("output", "", "Optional output CBOM JSON file path (prints to stdout if omitted)")
	flag.Parse()

	var all []rawfinding.RawFinding
	for _, p := range []string{*astPath, *binPath, *tlsPath} {
		if p == "" {
			continue
		}
		items, err := rawfinding.LoadFile(p)
		if err != nil {
			fmt.Fprintf(os.Stderr, "cryptobom-cbom error: %v\n", err)
			os.Exit(1)
		}
		all = append(all, items...)
	}

	bom := cyclonedx.BuildFromFindings(*serviceName, all)
	encoded, err := json.MarshalIndent(bom, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to encode CBOM: %v\n", err)
		os.Exit(1)
	}

	if *validateSchema {
		if err := validate.ValidateCBOM(encoded); err != nil {
			fmt.Fprintf(os.Stderr, "cryptobom-cbom validation error: %v\n", err)
			os.Exit(1)
		}
		fmt.Fprintln(os.Stderr, "cryptobom-cbom: CycloneDX 1.6 schema validation passed")
	}

	if *outputPath != "" {
		if dir := filepath.Dir(*outputPath); dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				fmt.Fprintf(os.Stderr, "failed to create output dir %s: %v\n", dir, err)
				os.Exit(1)
			}
		}
		if err := os.WriteFile(*outputPath, append(encoded, '\n'), 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "failed to write %s: %v\n", *outputPath, err)
			os.Exit(1)
		}
		return
	}

	fmt.Println(string(encoded))
}
