package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/HarshaDevadiga17/CryptoBOM-Guard/sensors/tls-go/internal/capture"
	"github.com/HarshaDevadiga17/CryptoBOM-Guard/sensors/tls-go/internal/finding"
	"github.com/HarshaDevadiga17/CryptoBOM-Guard/sensors/tls-go/internal/tlshello"
	"github.com/HarshaDevadiga17/CryptoBOM-Guard/sensors/tls-go/internal/tlsrecord"
	"github.com/HarshaDevadiga17/CryptoBOM-Guard/sensors/tls-go/internal/tlsserver"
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

	findings := buildFindings(observed)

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

func buildFindings(observed []capture.ObservedHandshake) []finding.RawFinding {
	findings := make([]finding.RawFinding, 0)
	for i, stream := range observed {
		for j, msg := range stream.Messages {
			switch msg.Type {
			case tlsrecord.HandshakeClientHello:
				if ch, err := tlshello.ParseClientHello(msg.Body); err == nil {
					findings = append(findings, buildClientHelloFinding(i+1, j+1, stream, ch))
					continue
				}
			case tlsrecord.HandshakeServerHello:
				if sh, err := tlsserver.ParseServerHello(msg.Body); err == nil {
					findings = append(findings, buildServerHelloFinding(i+1, j+1, stream, sh))
					continue
				}
			case tlsrecord.HandshakeCertificate:
				if chain, err := tlsserver.ParseCertificateMessage(msg.Body); err == nil {
					findings = append(findings, buildCertificateFinding(i+1, j+1, stream, chain))
					continue
				}
			}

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
	return findings
}

func buildClientHelloFinding(streamIdx, msgIdx int, stream capture.ObservedHandshake, ch *tlshello.ClientHelloInfo) finding.RawFinding {
	tlsVersion := ch.LegacyVersionName
	if len(ch.SupportedVersions) > 0 {
		tlsVersion = ch.SupportedVersions[0]
	}

	primarySuite := ""
	suiteNames := make([]string, 0, len(ch.CipherSuites))
	for _, cs := range ch.CipherSuites {
		suiteNames = append(suiteNames, cs.Name)
		if primarySuite == "" {
			primarySuite = cs.Name
		}
	}

	algorithm := "ClientHello"
	primitive := "tls-protocol"
	if len(ch.KeyShareGroups) > 0 {
		algorithm = ch.KeyShareGroups[0].Name
		primitive = "key-exchange"
	} else if len(ch.SupportedGroups) > 0 {
		algorithm = ch.SupportedGroups[0].Name
		primitive = "key-exchange"
	}

	groupNames := make([]string, 0, len(ch.SupportedGroups))
	for _, g := range ch.SupportedGroups {
		groupNames = append(groupNames, g.Name)
	}
	shareNames := make([]string, 0, len(ch.KeyShareGroups))
	for _, g := range ch.KeyShareGroups {
		shareNames = append(shareNames, g.Name)
	}

	return finding.RawFinding{
		SchemaVersion: "1.0.0",
		FindingID:     fmt.Sprintf("tls-ch-%d-%d", streamIdx, msgIdx),
		SourceType:    "tls",
		Timestamp:     stream.Timestamp.UTC().Format(time.RFC3339),
		Asset: finding.AssetInfo{
			Location:    stream.DstEndpoint,
			SrcEndpoint: stream.SrcEndpoint,
			DstEndpoint: stream.DstEndpoint,
			SNI:         ch.SNI,
		},
		Crypto: finding.CryptoInfo{
			Primitive:   primitive,
			Algorithm:   algorithm,
			CipherSuite: primarySuite,
			TLSVersion:  tlsVersion,
		},
		Confidence: "high",
		Metadata: map[string]any{
			"handshake_type":        "ClientHello",
			"offered_cipher_suites": suiteNames,
			"supported_versions":    ch.SupportedVersions,
			"supported_groups":      groupNames,
			"key_share_groups":      shareNames,
			"signature_algorithms":  ch.SignatureAlgos,
			"pqc_hybrid_offered":    ch.PQCHybridOffered,
		},
	}
}

func buildServerHelloFinding(streamIdx, msgIdx int, stream capture.ObservedHandshake, sh *tlsserver.ServerHelloInfo) finding.RawFinding {
	algorithm := inferKeyExchangeFromCipher(sh.CipherSuite)
	if sh.KeyShareGroup != nil {
		algorithm = sh.KeyShareGroup.Name
	}

	meta := map[string]any{
		"handshake_type":      "ServerHello",
		"is_hello_retry":      sh.IsHelloRetry,
		"pqc_hybrid_selected": sh.PQCHybridSelected,
	}
	if sh.KeyShareGroup != nil {
		meta["key_share_group"] = sh.KeyShareGroup.Name
	}

	return finding.RawFinding{
		SchemaVersion: "1.0.0",
		FindingID:     fmt.Sprintf("tls-sh-%d-%d", streamIdx, msgIdx),
		SourceType:    "tls",
		Timestamp:     stream.Timestamp.UTC().Format(time.RFC3339),
		Asset: finding.AssetInfo{
			Location:    stream.SrcEndpoint,
			SrcEndpoint: stream.SrcEndpoint,
			DstEndpoint: stream.DstEndpoint,
		},
		Crypto: finding.CryptoInfo{
			Primitive:   "cipher-suite",
			Algorithm:   algorithm,
			CipherSuite: sh.CipherSuite,
			TLSVersion:  sh.NegotiatedVersion,
		},
		Confidence: "high",
		Metadata:   meta,
	}
}

func buildCertificateFinding(streamIdx, msgIdx int, stream capture.ObservedHandshake, chain *tlsserver.CertificateChainInfo) finding.RawFinding {
	leaf := chain.Leaf
	return finding.RawFinding{
		SchemaVersion: "1.0.0",
		FindingID:     fmt.Sprintf("tls-cert-%d-%d", streamIdx, msgIdx),
		SourceType:    "tls",
		Timestamp:     stream.Timestamp.UTC().Format(time.RFC3339),
		Asset: finding.AssetInfo{
			Location:    stream.SrcEndpoint,
			SrcEndpoint: stream.SrcEndpoint,
			DstEndpoint: stream.DstEndpoint,
		},
		Crypto: finding.CryptoInfo{
			Primitive:   "certificate",
			Algorithm:   leaf.PublicKeyAlgorithm,
			KeySizeBits: leaf.PublicKeyBits,
			Certificate: &leaf,
		},
		Confidence: "high",
		Metadata: map[string]any{
			"handshake_type": "Certificate",
			"chain_length":   chain.ChainLength,
			"chain_subjects": chain.ChainSubjects,
		},
	}
}

func inferKeyExchangeFromCipher(suite string) string {
	switch {
	case strings.Contains(suite, "_ECDHE_"):
		return "ECDHE"
	case strings.Contains(suite, "_DHE_"):
		return "DHE"
	case strings.Contains(suite, "_RSA_"):
		return "RSA"
	default:
		return suite
	}
}
