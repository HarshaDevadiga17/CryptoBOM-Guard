package tlsserver

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"
)

func generateTestRSACertDER(t *testing.T, bits int, cn string) []byte {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatalf("generate RSA-%d key: %v", bits, err)
	}

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1001),
		Subject: pkix.Name{
			CommonName: cn,
		},
		NotBefore:          time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:           time.Date(2028, 1, 1, 0, 0, 0, 0, time.UTC),
		SignatureAlgorithm: x509.SHA256WithRSA,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create self-signed certificate: %v", err)
	}
	return der
}

func TestParseServerHelloTLS12AndTLS13PQC(t *testing.T) {
	sh12 := BuildServerHello(0x0303, 0x002f, 0, 0)
	info12, err := ParseServerHello(sh12)
	if err != nil {
		t.Fatalf("ParseServerHello TLS 1.2 failed: %v", err)
	}
	if info12.NegotiatedVersion != "TLS 1.2" {
		t.Fatalf("expected TLS 1.2, got %s", info12.NegotiatedVersion)
	}
	if info12.CipherSuite != "TLS_RSA_WITH_AES_128_CBC_SHA" {
		t.Fatalf("unexpected cipher suite: %s", info12.CipherSuite)
	}

	sh13 := BuildServerHello(0x0303, 0x1301, 0x0304, 0x11ec)
	info13, err := ParseServerHello(sh13)
	if err != nil {
		t.Fatalf("ParseServerHello TLS 1.3 failed: %v", err)
	}
	if info13.NegotiatedVersion != "TLS 1.3" {
		t.Fatalf("expected TLS 1.3, got %s", info13.NegotiatedVersion)
	}
	if !info13.PQCHybridSelected || info13.KeyShareGroup == nil || info13.KeyShareGroup.Name != "X25519MLKEM768" {
		t.Fatalf("expected X25519MLKEM768 key share, got %+v", info13.KeyShareGroup)
	}
}

func TestParseCertificateMessageExtractsRSA1024Metadata(t *testing.T) {
	leafDER := generateTestRSACertDER(t, 1024, "payments.internal")
	msg := BuildCertificateMessage([][]byte{leafDER})

	chain, err := ParseCertificateMessage(msg)
	if err != nil {
		t.Fatalf("ParseCertificateMessage failed: %v", err)
	}
	if chain.ChainLength != 1 {
		t.Fatalf("expected chain length 1, got %d", chain.ChainLength)
	}
	if chain.Leaf.PublicKeyAlgorithm != "RSA" || chain.Leaf.PublicKeyBits != 1024 {
		t.Fatalf("expected RSA 1024-bit leaf cert, got %+v", chain.Leaf)
	}
	if chain.Leaf.Subject != "CN=payments.internal" {
		t.Fatalf("unexpected subject: %q", chain.Leaf.Subject)
	}
	if chain.Leaf.SignatureAlgorithm != "SHA256-RSA" {
		t.Fatalf("unexpected signature algorithm: %q", chain.Leaf.SignatureAlgorithm)
	}
}
