package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/HarshaDevadiga17/CryptoBOM-Guard/engine/remediate-go/internal/patch"
)

func main() {
	repoPath := flag.String("repo", ".", "Path to target repository directory")
	reportPath := flag.String("report", "", "Optional path to Quantum Risk Report JSON")
	provider := flag.String("provider", "dry-run", "Remediation mode: dry-run (github/gitlab arrive on Days 18-19)")
	outputPath := flag.String("output", "", "Optional output remediation plan JSON file (prints to stdout if omitted)")
	flag.Parse()

	var (
		report patch.RiskReport
		err    error
	)
	if *reportPath != "" {
		report, err = patch.LoadRiskReport(*reportPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "cryptobom-remediate error: %v\n", err)
			os.Exit(1)
		}
	}

	if *provider != "dry-run" {
		fmt.Fprintf(os.Stderr, "cryptobom-remediate: provider %q arrives on Days 18-19; use --provider dry-run\n", *provider)
		os.Exit(2)
	}

	plan, err := patch.GeneratePlan(*repoPath, report)
	if err != nil {
		fmt.Fprintf(os.Stderr, "cryptobom-remediate error: %v\n", err)
		os.Exit(1)
	}

	encoded, err := json.MarshalIndent(plan, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to encode remediation plan: %v\n", err)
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
