package cyclonedx

import (
	"fmt"
	"strconv"
	"strings"
)

type AlgorithmSpec struct {
	CanonicalName    string
	BOMRef           string
	OID              string
	CDXPrimitive     string
	ParameterSet     string
	Mode             string
	Padding          string
	CryptoFunctions  []string
	ClassicalBits    *int
	NISTQuantumLevel *int
	QuantumStatus    string
}

func intPtr(v int) *int {
	return &v
}

func NormalizeMode(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "":
		return ""
	case "cbc", "ecb", "ccm", "gcm", "cfb", "ofb", "ctr":
		return strings.ToLower(strings.TrimSpace(raw))
	default:
		return "other"
	}
}

func NormalizePadding(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "":
		return ""
	case "pkcs5", "pkcs5padding":
		return "pkcs5"
	case "pkcs7", "pkcs7padding":
		return "pkcs7"
	case "pkcs1", "pkcs1padding", "pkcs1v15":
		return "pkcs1v15"
	case "oaep", "oaeppadding":
		return "oaep"
	case "nopadding", "raw", "none":
		return "raw"
	default:
		return "other"
	}
}

func slugify(s string) string {
	var b strings.Builder
	prevDash := false
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			prevDash = false
		} else if !prevDash {
			b.WriteByte('-')
			prevDash = true
		}
	}
	return strings.Trim(b.String(), "-")
}

func LookupAlgorithmSpec(rawAlg, rawPrimitive, rawMode, rawPadding string, keyBits int) AlgorithmSpec {
	upper := strings.ToUpper(strings.TrimSpace(rawAlg))
	mode := NormalizeMode(rawMode)
	padding := NormalizePadding(rawPadding)

	spec := AlgorithmSpec{
		CanonicalName: strings.TrimSpace(rawAlg),
		CDXPrimitive:  fallbackCDXPrimitive(rawPrimitive),
		Mode:          mode,
		Padding:       padding,
		QuantumStatus: "unknown",
	}

	switch upper {
	case "MD5":
		spec.CanonicalName = "MD5"
		spec.OID = "1.2.840.113549.2.5"
		spec.CDXPrimitive = "hash"
		spec.ParameterSet = "128"
		spec.CryptoFunctions = []string{"digest"}
		spec.ClassicalBits = intPtr(64)
		spec.NISTQuantumLevel = intPtr(0)
		spec.QuantumStatus = "weak-classical"
	case "SHA-1", "SHA1":
		spec.CanonicalName = "SHA-1"
		spec.OID = "1.3.14.3.2.26"
		spec.CDXPrimitive = "hash"
		spec.ParameterSet = "160"
		spec.CryptoFunctions = []string{"digest"}
		spec.ClassicalBits = intPtr(80)
		spec.NISTQuantumLevel = intPtr(0)
		spec.QuantumStatus = "weak-classical"
	case "SHA-224", "SHA224":
		spec.CanonicalName = "SHA-224"
		spec.OID = "2.16.840.1.101.3.4.2.4"
		spec.CDXPrimitive = "hash"
		spec.ParameterSet = "224"
		spec.CryptoFunctions = []string{"digest"}
		spec.ClassicalBits = intPtr(112)
		spec.NISTQuantumLevel = intPtr(1)
		spec.QuantumStatus = "quantum-safe-l1"
	case "SHA-256", "SHA256":
		spec.CanonicalName = "SHA-256"
		spec.OID = "2.16.840.1.101.3.4.2.1"
		spec.CDXPrimitive = "hash"
		spec.ParameterSet = "256"
		spec.CryptoFunctions = []string{"digest"}
		spec.ClassicalBits = intPtr(128)
		spec.NISTQuantumLevel = intPtr(1)
		spec.QuantumStatus = "quantum-safe-l1"
	case "SHA-384", "SHA384":
		spec.CanonicalName = "SHA-384"
		spec.OID = "2.16.840.1.101.3.4.2.2"
		spec.CDXPrimitive = "hash"
		spec.ParameterSet = "384"
		spec.CryptoFunctions = []string{"digest"}
		spec.ClassicalBits = intPtr(192)
		spec.NISTQuantumLevel = intPtr(3)
		spec.QuantumStatus = "quantum-safe-l3"
	case "SHA-512", "SHA512":
		spec.CanonicalName = "SHA-512"
		spec.OID = "2.16.840.1.101.3.4.2.3"
		spec.CDXPrimitive = "hash"
		spec.ParameterSet = "512"
		spec.CryptoFunctions = []string{"digest"}
		spec.ClassicalBits = intPtr(256)
		spec.NISTQuantumLevel = intPtr(5)
		spec.QuantumStatus = "quantum-safe-l5"
	case "DES":
		spec.CanonicalName = "DES"
		spec.OID = "1.3.14.3.2.7"
		spec.CDXPrimitive = "block-cipher"
		spec.ParameterSet = "56"
		spec.CryptoFunctions = []string{"encrypt", "decrypt"}
		spec.ClassicalBits = intPtr(56)
		spec.NISTQuantumLevel = intPtr(0)
		spec.QuantumStatus = "weak-classical"
	case "3DES", "DESEDE", "TRIPLEDES":
		spec.CanonicalName = "3DES"
		spec.OID = "1.2.840.113549.3.7"
		spec.CDXPrimitive = "block-cipher"
		spec.ParameterSet = "168"
		spec.CryptoFunctions = []string{"encrypt", "decrypt"}
		spec.ClassicalBits = intPtr(112)
		spec.NISTQuantumLevel = intPtr(0)
		spec.QuantumStatus = "weak-classical"
	case "RC4", "ARC4":
		spec.CanonicalName = "RC4"
		spec.OID = "1.2.840.113549.3.4"
		spec.CDXPrimitive = "stream-cipher"
		spec.CryptoFunctions = []string{"encrypt", "decrypt"}
		spec.NISTQuantumLevel = intPtr(0)
		spec.QuantumStatus = "weak-classical"
	case "BLOWFISH":
		spec.CanonicalName = "Blowfish"
		spec.CDXPrimitive = "block-cipher"
		spec.CryptoFunctions = []string{"encrypt", "decrypt"}
		spec.NISTQuantumLevel = intPtr(0)
		spec.QuantumStatus = "weak-classical"
	case "AES":
		spec.CanonicalName = "AES"
		if mode == "gcm" || mode == "ccm" {
			spec.CDXPrimitive = "ae"
		} else {
			spec.CDXPrimitive = "block-cipher"
		}
		spec.CryptoFunctions = []string{"encrypt", "decrypt"}
		if keyBits > 0 {
			spec.ParameterSet = strconv.Itoa(keyBits)
			spec.ClassicalBits = intPtr(keyBits)
			switch {
			case keyBits >= 256:
				spec.NISTQuantumLevel = intPtr(5)
				spec.QuantumStatus = "quantum-safe-l5"
				if mode == "gcm" {
					spec.OID = "2.16.840.1.101.3.4.1.46"
				} else if mode == "cbc" {
					spec.OID = "2.16.840.1.101.3.4.1.42"
				}
			case keyBits >= 192:
				spec.NISTQuantumLevel = intPtr(3)
				spec.QuantumStatus = "quantum-safe-l3"
			default:
				spec.NISTQuantumLevel = intPtr(1)
				spec.QuantumStatus = "quantum-safe-l1"
				if mode == "cbc" {
					spec.OID = "2.16.840.1.101.3.4.1.2"
				}
			}
		} else {
			spec.OID = "2.16.840.1.101.3.4.1"
			spec.NISTQuantumLevel = intPtr(1)
			spec.QuantumStatus = "quantum-safe-l1"
		}
	case "CHACHA20":
		spec.CanonicalName = "ChaCha20"
		spec.CDXPrimitive = "stream-cipher"
		spec.ParameterSet = "256"
		spec.CryptoFunctions = []string{"encrypt", "decrypt"}
		spec.ClassicalBits = intPtr(256)
		spec.NISTQuantumLevel = intPtr(5)
		spec.QuantumStatus = "quantum-safe-l5"
	case "CHACHA20-POLY1305":
		spec.CanonicalName = "ChaCha20-Poly1305"
		spec.OID = "1.2.840.113549.1.9.16.3.18"
		spec.CDXPrimitive = "ae"
		spec.ParameterSet = "256"
		spec.CryptoFunctions = []string{"encrypt", "decrypt"}
		spec.ClassicalBits = intPtr(256)
		spec.NISTQuantumLevel = intPtr(5)
		spec.QuantumStatus = "quantum-safe-l5"
	case "RSA":
		spec.CanonicalName = "RSA"
		spec.OID = "1.2.840.113549.1.1.1"
		spec.CDXPrimitive = "pke"
		if rawPrimitive == "signature" {
			spec.CDXPrimitive = "signature"
			spec.CryptoFunctions = []string{"sign", "verify"}
		} else {
			spec.CryptoFunctions = []string{"keygen", "encrypt", "decrypt"}
		}
		if keyBits > 0 {
			spec.ParameterSet = strconv.Itoa(keyBits)
		}
		spec.NISTQuantumLevel = intPtr(0)
		spec.QuantumStatus = "quantum-vulnerable"
	case "ECDSA":
		spec.CanonicalName = "ECDSA"
		spec.OID = "1.2.840.10045.2.1"
		spec.CDXPrimitive = "signature"
		spec.CryptoFunctions = []string{"keygen", "sign", "verify"}
		if keyBits > 0 {
			spec.ParameterSet = strconv.Itoa(keyBits)
		}
		spec.NISTQuantumLevel = intPtr(0)
		spec.QuantumStatus = "quantum-vulnerable"
	case "ED25519":
		spec.CanonicalName = "Ed25519"
		spec.OID = "1.3.101.112"
		spec.CDXPrimitive = "signature"
		spec.ParameterSet = "256"
		spec.CryptoFunctions = []string{"keygen", "sign", "verify"}
		spec.NISTQuantumLevel = intPtr(0)
		spec.QuantumStatus = "quantum-vulnerable"
	case "X25519", "ECDHE", "ECDH", "DHE", "DH":
		spec.CanonicalName = upper
		spec.CDXPrimitive = "key-agree"
		spec.CryptoFunctions = []string{"keyderive"}
		spec.NISTQuantumLevel = intPtr(0)
		spec.QuantumStatus = "quantum-vulnerable"
	case "X25519MLKEM768", "SECP256R1MLKEM768", "X25519KYBER768DRAFT00", "ML-KEM-768":
		spec.CanonicalName = strings.TrimSpace(rawAlg)
		spec.CDXPrimitive = "kem"
		spec.ParameterSet = "768"
		spec.CryptoFunctions = []string{"keygen", "encapsulate", "decapsulate"}
		spec.NISTQuantumLevel = intPtr(3)
		spec.QuantumStatus = "pqc-hybrid"
	case "SHA1WITHRSA", "SHA1-RSA":
		spec.CanonicalName = "SHA1withRSA"
		spec.OID = "1.2.840.113549.1.1.5"
		spec.CDXPrimitive = "signature"
		spec.CryptoFunctions = []string{"sign", "verify"}
		spec.NISTQuantumLevel = intPtr(0)
		spec.QuantumStatus = "quantum-vulnerable"
	case "MD5WITHRSA", "MD5-RSA":
		spec.CanonicalName = "MD5withRSA"
		spec.OID = "1.2.840.113549.1.1.4"
		spec.CDXPrimitive = "signature"
		spec.CryptoFunctions = []string{"sign", "verify"}
		spec.NISTQuantumLevel = intPtr(0)
		spec.QuantumStatus = "quantum-vulnerable"
	case "SHA256WITHRSA", "SHA256-RSA":
		spec.CanonicalName = "SHA256withRSA"
		spec.OID = "1.2.840.113549.1.1.11"
		spec.CDXPrimitive = "signature"
		spec.CryptoFunctions = []string{"sign", "verify"}
		spec.NISTQuantumLevel = intPtr(0)
		spec.QuantumStatus = "quantum-vulnerable"
	default:
		if keyBits > 0 {
			spec.ParameterSet = strconv.Itoa(keyBits)
		}
	}

	displayParts := []string{spec.CanonicalName}
	if spec.ParameterSet != "" && !strings.Contains(strings.ToUpper(spec.CanonicalName), spec.ParameterSet) {
		displayParts = append(displayParts, spec.ParameterSet)
	}
	if spec.Mode != "" {
		displayParts = append(displayParts, strings.ToUpper(spec.Mode))
	}
	spec.CanonicalName = strings.Join(displayParts, "-")
	spec.BOMRef = fmt.Sprintf("crypto:alg:%s", slugify(spec.CanonicalName))

	return spec
}

func fallbackCDXPrimitive(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "hash":
		return "hash"
	case "symmetric-cipher":
		return "block-cipher"
	case "asymmetric-key":
		return "pke"
	case "key-exchange":
		return "key-agree"
	case "signature":
		return "signature"
	default:
		return "other"
	}
}
