package correlate

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/HarshaDevadiga17/CryptoBOM-Guard/sensors/tls-go/internal/capture"
	"github.com/HarshaDevadiga17/CryptoBOM-Guard/sensors/tls-go/internal/tlshello"
	"github.com/HarshaDevadiga17/CryptoBOM-Guard/sensors/tls-go/internal/tlsrecord"
	"github.com/HarshaDevadiga17/CryptoBOM-Guard/sensors/tls-go/internal/tlsserver"
)

func TestBuildFindingsCorrelatesFullTLS12Session(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:       big.NewInt(11),
		Subject:            pkix.Name{CommonName: "payments.internal"},
		NotBefore:          time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:           time.Date(2028, 1, 1, 0, 0, 0, 0, time.UTC),
		SignatureAlgorithm: x509.SHA256WithRSA,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}

	observed := []capture.ObservedHandshake{
		{
			SrcEndpoint: "10.0.1.10:54321",
			DstEndpoint: "10.0.1.25:443",
			Timestamp:   time.Unix(1700000000, 0).UTC(),
			Messages: []tlsrecord.HandshakeMessage{
				{
					RecordVersion: 0x0301,
					Type:          tlsrecord.HandshakeClientHello,
					Body:          tlshello.BuildClientHello("payments.internal", []uint16{0x002f}, []uint16{0x0303}, []uint16{0x0017}, 0),
				},
			},
		},
		{
			SrcEndpoint: "10.0.1.25:443",
			DstEndpoint: "10.0.1.10:54321",
			Timestamp:   time.Unix(1700000001, 0).UTC(),
			Messages: []tlsrecord.HandshakeMessage{
				{
					RecordVersion: 0x0303,
					Type:          tlsrecord.HandshakeServerHello,
					Body:          tlsserver.BuildServerHello(0x0303, 0x002f, 0, 0),
				},
				{
					RecordVersion: 0x0303,
					Type:          tlsrecord.HandshakeCertificate,
					Body:          tlsserver.BuildCertificateMessage([][]byte{der}),
				},
			},
		},
	}

	findings := BuildFindings(observed)
	if len(findings) != 1 {
		t.Fatalf("expected 1 correlated finding, got %d", len(findings))
	}
	f := findings[0]
	if f.Asset.Location != "10.0.1.25:443" || f.Asset.SNI != "payments.internal" {
		t.Fatalf("unexpected asset: %+v", f.Asset)
	}
	if f.Crypto.CipherSuite != "TLS_RSA_WITH_AES_128_CBC_SHA" || f.Crypto.TLSVersion != "TLS 1.2" {
		t.Fatalf("unexpected negotiated crypto: %+v", f.Crypto)
	}
	if f.Crypto.KeySizeBits != 1024 || f.Crypto.Certificate == nil {
		t.Fatalf("expected 1024-bit certificate metadata, got %+v", f.Crypto)
	}
	if f.Timestamp != "2023-11-14T22:13:20Z" {
		t.Fatalf("expected earliest capture timestamp, got %s", f.Timestamp)
	}
}
