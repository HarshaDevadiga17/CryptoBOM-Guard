package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/HarshaDevadiga17/CryptoBOM-Guard/sensors/tls-go/internal/capture"
	"github.com/HarshaDevadiga17/CryptoBOM-Guard/sensors/tls-go/internal/finding"
	"github.com/HarshaDevadiga17/CryptoBOM-Guard/sensors/tls-go/internal/tlsrecord"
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

	findings := make([]finding.RawFinding, 0)
	for i, stream := range observed {
		for j, msg := range stream.Messages {
			findings = append(findings, finding.RawFinding{
				SchemaVersion: "1.0.0",
				FindingID:     fmt.Sprintf("tls-rec-%d-%d", i+1, j+1),
				SourceType:    "tls",
				Timestamp:     stream.Timestamp.UTC().Format(time.RFC3339),
				Asset: finding.AssetInfo{
					Location:    stream.DstEndpoint,
					SrcEndpoint: stream.SrcEndpoint,
					DstEndpoint: stream.DstEndpoint,
				},
				Crypto: finding.CryptoInfo{
					Primitive:  "tls-protocol",
					Algorithm:  tlsrecord.HandshakeTypeName(msg.Type),
					TLSVersion: tlsrecord.FormatTLSVersion(msg.RecordVersion),
				},
				Confidence: "medium",
				Metadata: map[string]any{
					"handshake_bytes": len(msg.Body),
				},
			})
		}
	}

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
