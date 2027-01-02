package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/HarshaDevadiga17/CryptoBOM-Guard/engine/risk-go/internal/policy"
	"github.com/HarshaDevadiga17/CryptoBOM-Guard/engine/risk-go/internal/scoring"
)

func main() {
	cbomPath := flag.String("cbom", "", "Path to CycloneDX 1.6 CBOM JSON file")
	policyPath := flag.String("policy", "", "Optional path to retention sensitivity policy JSON")
	outputPath := flag.String("output", "", "Optional output risk report JSON file (prints to stdout if omitted)")
	flag.Parse()

	if *cbomPath == "" {
		fmt.Fprintln(os.Stderr, "cryptobom-risk: specify --cbom <file>")
		os.Exit(2)
	}

	cbom, err := scoring.LoadCBOMFile(*cbomPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "cryptobom-risk error: %v\n", err)
		os.Exit(1)
	}

	pol := policy.DefaultPolicy()
	if *policyPath != "" {
		pol, err = policy.LoadFile(*policyPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "cryptobom-risk error: %v\n", err)
			os.Exit(1)
		}
	}

	report := scoring.ScoreCBOM(cbom, pol)
	encoded, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to encode risk report: %v\n", err)
		os.Exit(1)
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
