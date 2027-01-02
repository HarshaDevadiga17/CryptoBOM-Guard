package tlshello

import (
	"encoding/binary"
	"fmt"

	"github.com/HarshaDevadiga17/CryptoBOM-Guard/sensors/tls-go/internal/tlsrecord"
)

const (
	extServerName          uint16 = 0x0000
	extSupportedGroups     uint16 = 0x000a
	extSignatureAlgorithms uint16 = 0x000d
	extSupportedVersions   uint16 = 0x002b
	extKeyShare            uint16 = 0x0033
)

type CipherSuiteInfo struct {
	ID   uint16 `json:"id"`
	Name string `json:"name"`
}

type NamedGroupInfo struct {
	ID    uint16 `json:"id"`
	Name  string `json:"name"`
	IsPQC bool   `json:"is_pqc"`
}

type ClientHelloInfo struct {
	LegacyVersion     uint16            `json:"legacy_version"`
	LegacyVersionName string            `json:"legacy_version_name"`
	CipherSuites      []CipherSuiteInfo `json:"cipher_suites"`
	SNI               string            `json:"sni,omitempty"`
	SupportedVersions []string          `json:"supported_versions,omitempty"`
	SupportedGroups   []NamedGroupInfo  `json:"supported_groups,omitempty"`
	KeyShareGroups    []NamedGroupInfo  `json:"key_share_groups,omitempty"`
	SignatureAlgos    []string          `json:"signature_algorithms,omitempty"`
	PQCHybridOffered  bool              `json:"pqc_hybrid_offered"`
}

func IsGREASE(v uint16) bool {
	return (v&0x0f0f) == 0x0a0a && (v>>8) == (v&0xff)
}

func CipherSuiteName(id uint16) string {
	switch id {
	case 0x0004:
		return "TLS_RSA_WITH_RC4_128_MD5"
	case 0x0005:
		return "TLS_RSA_WITH_RC4_128_SHA"
	case 0x000a:
		return "TLS_RSA_WITH_3DES_EDE_CBC_SHA"
	case 0x002f:
		return "TLS_RSA_WITH_AES_128_CBC_SHA"
	case 0x0035:
		return "TLS_RSA_WITH_AES_256_CBC_SHA"
	case 0x003c:
		return "TLS_RSA_WITH_AES_128_CBC_SHA256"
	case 0x003d:
		return "TLS_RSA_WITH_AES_256_CBC_SHA256"
	case 0x009c:
		return "TLS_RSA_WITH_AES_128_GCM_SHA256"
	case 0x009d:
		return "TLS_RSA_WITH_AES_256_GCM_SHA384"
	case 0xc011:
		return "TLS_ECDHE_RSA_WITH_RC4_128_SHA"
	case 0xc012:
		return "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA"
	case 0xc013:
		return "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"
	case 0xc014:
		return "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA"
	case 0xc027:
		return "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256"
	case 0xc02f:
		return "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
	case 0xc030:
		return "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"
	case 0xc02b:
		return "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"
	case 0xc02c:
		return "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"
	case 0xcca8:
		return "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256"
	case 0xcca9:
		return "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256"
	case 0x1301:
		return "TLS_AES_128_GCM_SHA256"
	case 0x1302:
		return "TLS_AES_256_GCM_SHA384"
	case 0x1303:
		return "TLS_CHACHA20_POLY1305_SHA256"
	default:
		return fmt.Sprintf("0x%04x", id)
	}
}

func NamedGroupName(id uint16) (string, bool) {
	switch id {
	case 0x0017:
		return "secp256r1", false
	case 0x0018:
		return "secp384r1", false
	case 0x0019:
		return "secp521r1", false
	case 0x001d:
		return "x25519", false
	case 0x001e:
		return "x448", false
	case 0x0100:
		return "ffdhe2048", false
	case 0x0101:
		return "ffdhe3072", false
	case 0x0102:
		return "ffdhe4096", false
	case 0x11ec:
		return "X25519MLKEM768", true
	case 0x11ed:
		return "SecP256r1MLKEM768", true
	case 0x6399:
		return "X25519Kyber768Draft00", true
	case 0x639a:
		return "X25519Kyber512Draft00", true
	default:
		return fmt.Sprintf("0x%04x", id), false
	}
}

func signatureSchemeName(id uint16) string {
	switch id {
	case 0x0201:
		return "rsa_pkcs1_sha1"
	case 0x0203:
		return "ecdsa_sha1"
	case 0x0401:
		return "rsa_pkcs1_sha256"
	case 0x0403:
		return "ecdsa_secp256r1_sha256"
	case 0x0501:
		return "rsa_pkcs1_sha384"
	case 0x0503:
		return "ecdsa_secp384r1_sha384"
	case 0x0601:
		return "rsa_pkcs1_sha512"
	case 0x0804:
		return "rsa_pss_rsae_sha256"
	case 0x0805:
		return "rsa_pss_rsae_sha384"
	case 0x0806:
		return "rsa_pss_rsae_sha512"
	case 0x0807:
		return "ed25519"
	default:
		return fmt.Sprintf("0x%04x", id)
	}
}

func ParseClientHello(body []byte) (*ClientHelloInfo, error) {
	// Minimum ClientHello: 2B legacy_version + 32B random + 1B session_id_len.
	if len(body) < 35 {
		return nil, fmt.Errorf("client hello too short (%d bytes)", len(body))
	}

	legacyVer := binary.BigEndian.Uint16(body[0:2])
	info := &ClientHelloInfo{
		LegacyVersion:     legacyVer,
		LegacyVersionName: tlsrecord.FormatTLSVersion(legacyVer),
	}

	offset := 34
	sessionIDLen := int(body[offset])
	offset++
	if offset+sessionIDLen+2 > len(body) {
		return nil, fmt.Errorf("truncated session id")
	}
	offset += sessionIDLen

	cipherSuitesLen := int(binary.BigEndian.Uint16(body[offset : offset+2]))
	offset += 2
	if cipherSuitesLen%2 != 0 || offset+cipherSuitesLen+1 > len(body) {
		return nil, fmt.Errorf("invalid cipher suites length %d", cipherSuitesLen)
	}
	for i := 0; i < cipherSuitesLen; i += 2 {
		id := binary.BigEndian.Uint16(body[offset+i : offset+i+2])
		if IsGREASE(id) {
			continue
		}
		info.CipherSuites = append(info.CipherSuites, CipherSuiteInfo{
			ID:   id,
			Name: CipherSuiteName(id),
		})
	}
	offset += cipherSuitesLen

	compLen := int(body[offset])
	offset++
	if offset+compLen > len(body) {
		return nil, fmt.Errorf("truncated compression methods")
	}
	offset += compLen

	// Extensions are optional in older SSL/TLS ClientHello messages.
	if offset == len(body) {
		return info, nil
	}
	if offset+2 > len(body) {
		return nil, fmt.Errorf("truncated extensions length")
	}
	extTotalLen := int(binary.BigEndian.Uint16(body[offset : offset+2]))
	offset += 2
	if offset+extTotalLen > len(body) {
		return nil, fmt.Errorf("truncated extensions block")
	}

	extEnd := offset + extTotalLen
	for offset+4 <= extEnd {
		extType := binary.BigEndian.Uint16(body[offset : offset+2])
		extLen := int(binary.BigEndian.Uint16(body[offset+2 : offset+4]))
		offset += 4
		if offset+extLen > extEnd {
			return nil, fmt.Errorf("truncated extension 0x%04x", extType)
		}
		extData := body[offset : offset+extLen]
		offset += extLen

		switch extType {
		case extServerName:
			if sni := parseServerNameExt(extData); sni != "" {
				info.SNI = sni
			}
		case extSupportedVersions:
			info.SupportedVersions = parseSupportedVersionsExt(extData)
		case extSupportedGroups:
			groups, hasPQC := parseSupportedGroupsExt(extData)
			info.SupportedGroups = groups
			if hasPQC {
				info.PQCHybridOffered = true
			}
		case extKeyShare:
			shares, hasPQC := parseKeyShareExt(extData)
			info.KeyShareGroups = shares
			if hasPQC {
				info.PQCHybridOffered = true
			}
		case extSignatureAlgorithms:
			info.SignatureAlgos = parseSignatureAlgosExt(extData)
		}
	}

	return info, nil
}

func parseServerNameExt(data []byte) string {
	if len(data) < 2 {
		return ""
	}
	listLen := int(binary.BigEndian.Uint16(data[0:2]))
	if 2+listLen > len(data) {
		return ""
	}
	off := 2
	end := 2 + listLen
	for off+3 <= end {
		nameType := data[off]
		nameLen := int(binary.BigEndian.Uint16(data[off+1 : off+3]))
		off += 3
		if off+nameLen > end {
			return ""
		}
		if nameType == 0x00 {
			return string(data[off : off+nameLen])
		}
		off += nameLen
	}
	return ""
}

func parseSupportedVersionsExt(data []byte) []string {
	if len(data) < 1 {
		return nil
	}
	listLen := int(data[0])
	if listLen%2 != 0 || 1+listLen > len(data) {
		return nil
	}
	var out []string
	for off := 1; off+1 < 1+listLen; off += 2 {
		ver := binary.BigEndian.Uint16(data[off : off+2])
		if IsGREASE(ver) {
			continue
		}
		out = append(out, tlsrecord.FormatTLSVersion(ver))
	}
	return out
}

func parseSupportedGroupsExt(data []byte) ([]NamedGroupInfo, bool) {
	if len(data) < 2 {
		return nil, false
	}
	listLen := int(binary.BigEndian.Uint16(data[0:2]))
	if listLen%2 != 0 || 2+listLen > len(data) {
		return nil, false
	}
	var out []NamedGroupInfo
	hasPQC := false
	for off := 2; off+1 < 2+listLen; off += 2 {
		id := binary.BigEndian.Uint16(data[off : off+2])
		if IsGREASE(id) {
			continue
		}
		name, isPQC := NamedGroupName(id)
		if isPQC {
			hasPQC = true
		}
		out = append(out, NamedGroupInfo{ID: id, Name: name, IsPQC: isPQC})
	}
	return out, hasPQC
}

func parseKeyShareExt(data []byte) ([]NamedGroupInfo, bool) {
	if len(data) < 2 {
		return nil, false
	}
	listLen := int(binary.BigEndian.Uint16(data[0:2]))
	if 2+listLen > len(data) {
		return nil, false
	}
	off := 2
	end := 2 + listLen
	var out []NamedGroupInfo
	hasPQC := false
	for off+4 <= end {
		groupID := binary.BigEndian.Uint16(data[off : off+2])
		keyLen := int(binary.BigEndian.Uint16(data[off+2 : off+4]))
		off += 4
		if off+keyLen > end {
			break
		}
		off += keyLen
		if IsGREASE(groupID) {
			continue
		}
		name, isPQC := NamedGroupName(groupID)
		if isPQC {
			hasPQC = true
		}
		out = append(out, NamedGroupInfo{ID: groupID, Name: name, IsPQC: isPQC})
	}
	return out, hasPQC
}

func parseSignatureAlgosExt(data []byte) []string {
	if len(data) < 2 {
		return nil
	}
	listLen := int(binary.BigEndian.Uint16(data[0:2]))
	if listLen%2 != 0 || 2+listLen > len(data) {
		return nil
	}
	var out []string
	for off := 2; off+1 < 2+listLen; off += 2 {
		id := binary.BigEndian.Uint16(data[off : off+2])
		if IsGREASE(id) {
			continue
		}
		out = append(out, signatureSchemeName(id))
	}
	return out
}
