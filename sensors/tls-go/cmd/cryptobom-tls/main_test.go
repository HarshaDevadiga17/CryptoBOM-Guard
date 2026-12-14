package main

import (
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
