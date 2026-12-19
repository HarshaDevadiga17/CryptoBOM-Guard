package tlsserver

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"fmt"
	"time"

	"github.com/HarshaDevadiga17/CryptoBOM-Guard/sensors/tls-go/internal/finding"
)

type CertificateChainInfo struct {
	Leaf          finding.CertificateInfo
	ChainLength   int
	ChainSubjects []string
}

// ParseCertificateMessage parses a TLS 1.2 plaintext Certificate handshake body
// (3-byte total length followed by 3-byte length-prefixed DER X.509 certificates).
func ParseCertificateMessage(body []byte) (*CertificateChainInfo, error) {
	if len(body) < 3 {
		return nil, fmt.Errorf("certificate message too short (%d bytes)", len(body))
	}

	listLen := int(body[0])<<16 | int(body[1])<<8 | int(body[2])
	if listLen == 0 || 3+listLen > len(body) {
		return nil, fmt.Errorf("invalid certificate list length %d (body=%d)", listLen, len(body))
	}

	offset := 3
	end := 3 + listLen
	var chain []*x509.Certificate

	for offset < end {
		if offset+3 > end {
			return nil, fmt.Errorf("truncated certificate entry length")
		}
		certLen := int(body[offset])<<16 | int(body[offset+1])<<8 | int(body[offset+2])
		offset += 3
		if certLen == 0 || offset+certLen > end {
			return nil, fmt.Errorf("truncated certificate DER payload (%d bytes)", certLen)
		}
		cert, err := x509.ParseCertificate(body[offset : offset+certLen])
		if err != nil {
			return nil, fmt.Errorf("parse x509 certificate %d: %w", len(chain), err)
		}
		chain = append(chain, cert)
		offset += certLen
	}

	if len(chain) == 0 {
		return nil, fmt.Errorf("empty certificate chain")
	}

	subjects := make([]string, 0, len(chain))
	for _, c := range chain {
		subjects = append(subjects, c.Subject.String())
	}

	leaf := chain[0]
	pubAlgo, pubBits := extractPublicKeyMetadata(leaf)

	return &CertificateChainInfo{
		Leaf: finding.CertificateInfo{
			Subject:            leaf.Subject.String(),
			Issuer:             leaf.Issuer.String(),
			NotBefore:          leaf.NotBefore.UTC().Format(time.RFC3339),
			NotAfter:           leaf.NotAfter.UTC().Format(time.RFC3339),
			PublicKeyAlgorithm: pubAlgo,
			PublicKeyBits:      pubBits,
			SignatureAlgorithm: leaf.SignatureAlgorithm.String(),
		},
		ChainLength:   len(chain),
		ChainSubjects: subjects,
	}, nil
}

func extractPublicKeyMetadata(cert *x509.Certificate) (string, int) {
	switch pub := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		return "RSA", pub.N.BitLen()
	case *ecdsa.PublicKey:
		return "ECDSA", pub.Curve.Params().BitSize
	case ed25519.PublicKey:
		return "Ed25519", 256
	default:
		return cert.PublicKeyAlgorithm.String(), 0
	}
}
