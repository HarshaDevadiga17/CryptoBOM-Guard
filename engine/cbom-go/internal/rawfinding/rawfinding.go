package rawfinding

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
)

type CertificateInfo struct {
	Subject            string `json:"subject,omitempty"`
	Issuer             string `json:"issuer,omitempty"`
	NotBefore          string `json:"not_before,omitempty"`
	NotAfter           string `json:"not_after,omitempty"`
	PublicKeyAlgorithm string `json:"public_key_algorithm,omitempty"`
	PublicKeyBits      int    `json:"public_key_bits,omitempty"`
	SignatureAlgorithm string `json:"signature_algorithm,omitempty"`
}

type AssetInfo struct {
	Location    string `json:"location"`
	Language    string `json:"language,omitempty"`
	Line        int    `json:"line,omitempty"`
	Column      int    `json:"column,omitempty"`
	Symbol      string `json:"symbol,omitempty"`
	SrcEndpoint string `json:"src_endpoint,omitempty"`
	DstEndpoint string `json:"dst_endpoint,omitempty"`
	SNI         string `json:"sni,omitempty"`
}

type CryptoInfo struct {
	Primitive   string           `json:"primitive"`
	Algorithm   string           `json:"algorithm"`
	KeySizeBits int              `json:"key_size_bits,omitempty"`
	Mode        string           `json:"mode,omitempty"`
	Padding     string           `json:"padding,omitempty"`
	CipherSuite string           `json:"cipher_suite,omitempty"`
	TLSVersion  string           `json:"tls_version,omitempty"`
	Library     string           `json:"library,omitempty"`
	APICall     string           `json:"api_call,omitempty"`
	Certificate *CertificateInfo `json:"certificate,omitempty"`
}

type RawFinding struct {
	SchemaVersion string         `json:"schema_version"`
	FindingID     string         `json:"finding_id"`
	SourceType    string         `json:"source_type"`
	Timestamp     string         `json:"timestamp"`
	Asset         AssetInfo      `json:"asset"`
	Crypto        CryptoInfo     `json:"crypto"`
	Confidence    string         `json:"confidence"`
	Metadata      map[string]any `json:"metadata,omitempty"`
}

func LoadFile(path string) ([]RawFinding, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read findings %s: %w", path, err)
	}
	data = bytes.TrimPrefix(data, []byte{0xef, 0xbb, 0xbf})
	var out []RawFinding
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("parse findings %s: %w", path, err)
	}
	return out, nil
}
