package tlsserver

import (
	"bytes"
	"encoding/binary"
	"fmt"

	"github.com/HarshaDevadiga17/CryptoBOM-Guard/sensors/tls-go/internal/tlshello"
	"github.com/HarshaDevadiga17/CryptoBOM-Guard/sensors/tls-go/internal/tlsrecord"
)

const (
	extSupportedVersions uint16 = 0x002b
	extKeyShare          uint16 = 0x0033
)

// RFC 8446 Section 4.1.3 HelloRetryRequest sentinel random.
var helloRetryRequestRandom = []byte{
	0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11,
	0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
	0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e,
	0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
}

type ServerHelloInfo struct {
	LegacyVersion     uint16                   `json:"legacy_version"`
	NegotiatedVersion string                   `json:"negotiated_version"`
	CipherSuiteID     uint16                   `json:"cipher_suite_id"`
	CipherSuite       string                   `json:"cipher_suite"`
	KeyShareGroup     *tlshello.NamedGroupInfo `json:"key_share_group,omitempty"`
	IsHelloRetry      bool                     `json:"is_hello_retry"`
	PQCHybridSelected bool                     `json:"pqc_hybrid_selected"`
}

func ParseServerHello(body []byte) (*ServerHelloInfo, error) {
	// Minimum ServerHello: 2B legacy_version + 32B random + 1B session_id_len + 2B cipher_suite + 1B compression.
	if len(body) < 38 {
		return nil, fmt.Errorf("server hello too short (%d bytes)", len(body))
	}

	legacyVer := binary.BigEndian.Uint16(body[0:2])
	random := body[2:34]
	offset := 34

	sessionIDLen := int(body[offset])
	offset++
	if offset+sessionIDLen+3 > len(body) {
		return nil, fmt.Errorf("truncated server hello session id")
	}
	offset += sessionIDLen

	suiteID := binary.BigEndian.Uint16(body[offset : offset+2])
	offset += 2
	// Skip selected compression method (1 byte).
	offset++

	info := &ServerHelloInfo{
		LegacyVersion:     legacyVer,
		NegotiatedVersion: tlsrecord.FormatTLSVersion(legacyVer),
		CipherSuiteID:     suiteID,
		CipherSuite:       tlshello.CipherSuiteName(suiteID),
		IsHelloRetry:      bytes.Equal(random, helloRetryRequestRandom),
	}

	if offset == len(body) {
		return info, nil
	}
	if offset+2 > len(body) {
		return nil, fmt.Errorf("truncated server hello extensions length")
	}

	extTotalLen := int(binary.BigEndian.Uint16(body[offset : offset+2]))
	offset += 2
	if offset+extTotalLen > len(body) {
		return nil, fmt.Errorf("truncated server hello extensions")
	}

	extEnd := offset + extTotalLen
	for offset+4 <= extEnd {
		extType := binary.BigEndian.Uint16(body[offset : offset+2])
		extLen := int(binary.BigEndian.Uint16(body[offset+2 : offset+4]))
		offset += 4
		if offset+extLen > extEnd {
			return nil, fmt.Errorf("truncated server extension 0x%04x", extType)
		}
		extData := body[offset : offset+extLen]
		offset += extLen

		switch extType {
		case extSupportedVersions:
			if len(extData) >= 2 {
				ver := binary.BigEndian.Uint16(extData[0:2])
				info.NegotiatedVersion = tlsrecord.FormatTLSVersion(ver)
			}
		case extKeyShare:
			if len(extData) >= 2 {
				groupID := binary.BigEndian.Uint16(extData[0:2])
				name, isPQC := tlshello.NamedGroupName(groupID)
				info.KeyShareGroup = &tlshello.NamedGroupInfo{
					ID:    groupID,
					Name:  name,
					IsPQC: isPQC,
				}
				info.PQCHybridSelected = isPQC
			}
		}
	}

	return info, nil
}
