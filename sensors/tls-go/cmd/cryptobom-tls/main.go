package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/HarshaDevadiga17/CryptoBOM-Guard/sensors/tls-go/internal/capture"
	"github.com/HarshaDevadiga17/CryptoBOM-Guard/sensors/tls-go/internal/correlate"
)

func main() {
	pcapPath := flag.String("pcap", "", "Path to a .pcap or .pcapng file for offline TLS inspection")
	iface := flag.String("iface", "", "Network interface name for live TLS sniffing (requires -tags libpcap)")
	bpfFilter := flag.String("filter", "tcp port 443 or tcp port 8443", "BPF capture filter for live sniffing")
	outputPath := flag.String("output", "", "Optional JSON output file path (prints to stdout if omitted)")
	flag.Parse()

	var (
		observed []capture.ObservedHandshake
		err      error
	)

	switch {
	case *pcapPath != "":
		observed, err = capture.InspectPCAPFile(*pcapPath)
	case *iface != "":
		observed, err = capture.InspectLiveInterface(*iface, *bpfFilter)
	default:
		fmt.Fprintln(os.Stderr, "cryptobom-tls: specify --pcap <file> or --iface <interface>")
		os.Exit(2)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "cryptobom-tls error: %v\n", err)
		os.Exit(1)
	}

	findings := correlate.BuildFindings(observed)
	encoded, err := json.MarshalIndent(findings, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to encode findings: %v\n", err)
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
