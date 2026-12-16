package main

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/HarshaDevadiga17/CryptoBOM-Guard/sensors/tls-go/internal/capture"
	"github.com/HarshaDevadiga17/CryptoBOM-Guard/sensors/tls-go/internal/correlate"
	"github.com/HarshaDevadiga17/CryptoBOM-Guard/sensors/tls-go/internal/tlshello"
	"github.com/HarshaDevadiga17/CryptoBOM-Guard/sensors/tls-go/internal/tlsrecord"
	"github.com/HarshaDevadiga17/CryptoBOM-Guard/sensors/tls-go/internal/tlsserver"
)

func TestCorrelatedFindingsIncludeTLS13PQC(t *testing.T) {
	observed := []capture.ObservedHandshake{
		{
			SrcEndpoint: "10.0.1.10:55000",
			DstEndpoint: "10.0.1.30:443",
			Timestamp:   time.Unix(1700000100, 0).UTC(),
			Messages: []tlsrecord.HandshakeMessage{
				{
					RecordVersion: 0x0301,
					Type:          tlsrecord.HandshakeClientHello,
					Body: tlshello.BuildClientHello(
						"pqc-gateway.internal",
						[]uint16{0x1301},
						[]uint16{0x0304},
						[]uint16{0x11ec, 0x001d},
						0x11ec,
					),
				},
			},
		},
		{
			SrcEndpoint: "10.0.1.30:443",
			DstEndpoint: "10.0.1.10:55000",
			Timestamp:   time.Unix(1700000101, 0).UTC(),
			Messages: []tlsrecord.HandshakeMessage{
				{
					RecordVersion: 0x0303,
					Type:          tlsrecord.HandshakeServerHello,
					Body:          tlsserver.BuildServerHello(0x0303, 0x1301, 0x0304, 0x11ec),
				},
			},
		},
	}

	findings := correlate.BuildFindings(observed)
	if len(findings) != 1 {
		t.Fatalf("expected 1 correlated finding, got %d", len(findings))
	}
	f := findings[0]
	if f.Asset.SNI != "pqc-gateway.internal" {
		t.Fatalf("expected SNI pqc-gateway.internal, got %q", f.Asset.SNI)
	}
	if f.Crypto.TLSVersion != "TLS 1.3" || f.Crypto.Algorithm != "X25519MLKEM768" {
		t.Fatalf("expected TLS 1.3 + X25519MLKEM768, got %+v", f.Crypto)
	}
}

func TestCorrelatedFindingsFromPCAPFixtures(t *testing.T) {
	pcapsDir := filepath.Join("..", "..", "..", "..", "testdata", "pcaps")

	// 1. Legacy TLS 1.2 + RSA-1024 fixture.
	obs12, err := capture.InspectPCAPFile(filepath.Join(pcapsDir, "tls12-weak-rsa1024.pcap"))
	if err != nil {
		t.Fatalf("InspectPCAPFile tls12: %v", err)
	}
	f12 := correlate.BuildFindings(obs12)
	if len(f12) != 1 {
		t.Fatalf("expected 1 finding for tls12 fixture, got %d", len(f12))
	}
	if f12[0].Asset.SNI != "payments.internal" {
		t.Fatalf("expected SNI payments.internal, got %q", f12[0].Asset.SNI)
	}
	if f12[0].Crypto.TLSVersion != "TLS 1.2" || f12[0].Crypto.CipherSuite != "TLS_RSA_WITH_AES_128_CBC_SHA" {
		t.Fatalf("unexpected tls12 crypto: %+v", f12[0].Crypto)
	}
	if f12[0].Crypto.KeySizeBits != 1024 || f12[0].Crypto.Certificate == nil {
		t.Fatalf("expected RSA-1024 certificate metadata, got %+v", f12[0].Crypto)
	}

	// 2. Classical TLS 1.3 + x25519 fixture.
	obs13, err := capture.InspectPCAPFile(filepath.Join(pcapsDir, "tls13-x25519.pcap"))
	if err != nil {
		t.Fatalf("InspectPCAPFile tls13-x25519: %v", err)
	}
	f13 := correlate.BuildFindings(obs13)
	if len(f13) != 1 {
		t.Fatalf("expected 1 finding for tls13-x25519 fixture, got %d", len(f13))
	}
	if f13[0].Asset.SNI != "api.internal" || f13[0].Crypto.Algorithm != "x25519" {
		t.Fatalf("unexpected tls13-x25519 finding: %+v", f13[0])
	}

	// 3. Hybrid PQC TLS 1.3 + X25519MLKEM768 fixture.
	obsPQC, err := capture.InspectPCAPFile(filepath.Join(pcapsDir, "tls13-pqc-hybrid.pcap"))
	if err != nil {
		t.Fatalf("InspectPCAPFile tls13-pqc-hybrid: %v", err)
	}
	fPQC := correlate.BuildFindings(obsPQC)
	if len(fPQC) != 1 {
		t.Fatalf("expected 1 finding for tls13-pqc-hybrid fixture, got %d", len(fPQC))
	}
	if fPQC[0].Asset.SNI != "pqc-vault.internal" || fPQC[0].Crypto.Algorithm != "X25519MLKEM768" {
		t.Fatalf("unexpected tls13-pqc-hybrid finding: %+v", fPQC[0])
	}
	if pqcSelected, _ := fPQC[0].Metadata["pqc_hybrid_selected"].(bool); !pqcSelected {
		t.Fatalf("expected pqc_hybrid_selected=true, got %+v", fPQC[0].Metadata)
	}
}
