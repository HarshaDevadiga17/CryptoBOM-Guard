package main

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

func TestBuildFindingsExtractsClientServerAndCert(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:       big.NewInt(42),
		Subject:            pkix.Name{CommonName: "legacy-pay.internal"},
		NotBefore:          time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:           time.Date(2028, 1, 1, 0, 0, 0, 0, time.UTC),
		SignatureAlgorithm: x509.SHA256WithRSA,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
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
					Body:          tlshello.BuildClientHello("legacy-pay.internal", []uint16{0x002f}, []uint16{0x0303}, []uint16{0x0017}, 0),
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

	findings := buildFindings(observed)
	if len(findings) != 3 {
		t.Fatalf("expected 3 findings, got %d", len(findings))
	}
	if findings[0].Asset.SNI != "legacy-pay.internal" {
		t.Fatalf("expected ClientHello SNI, got %+v", findings[0].Asset)
	}
	if findings[1].Crypto.CipherSuite != "TLS_RSA_WITH_AES_128_CBC_SHA" {
		t.Fatalf("expected ServerHello cipher suite, got %+v", findings[1].Crypto)
	}
	if findings[2].Crypto.Certificate == nil || findings[2].Crypto.Certificate.PublicKeyBits != 1024 {
		t.Fatalf("expected Certificate 1024-bit RSA metadata, got %+v", findings[2].Crypto)
	}
}
