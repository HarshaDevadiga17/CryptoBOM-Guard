package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"github.com/HarshaDevadiga17/CryptoBOM-Guard/sensors/tls-go/internal/finding"
)

func main() {
	pcapPath := flag.String("pcap", "", "Path to a .pcap file for offline TLS inspection")
	iface := flag.String("iface", "", "Network interface name for live TLS sniffing")
	bpfFilter := flag.String("filter", "tcp port 443 or tcp port 8443", "BPF capture filter")
	outputPath := flag.String("output", "", "Optional JSON output file path (prints to stdout if omitted)")
	flag.Parse()

	if *pcapPath == "" && *iface == "" {
		fmt.Fprintln(os.Stderr, "cryptobom-tls: specify --pcap <file> or --iface <interface> (packet capture arrives on Day 2)")
	} else {
		fmt.Fprintf(os.Stderr, "cryptobom-tls: configured pcap=%q iface=%q filter=%q (packet parser arrives on Day 2)\n", *pcapPath, *iface, *bpfFilter)
	}

	findings := []finding.RawFinding{}
	encoded, err := json.MarshalIndent(findings, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to encode findings: %v\n", err)
		os.Exit(1)
	}

	if *outputPath != "" {
		if err := os.WriteFile(*outputPath, append(encoded, '\n'), 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "failed to write %s: %v\n", *outputPath, err)
			os.Exit(1)
		}
		return
	}

	fmt.Println(string(encoded))
}
