package correlate

import (
	"fmt"
	"hash/fnv"
	"sort"
	"strings"
	"time"

	"github.com/HarshaDevadiga17/CryptoBOM-Guard/sensors/tls-go/internal/capture"
	"github.com/HarshaDevadiga17/CryptoBOM-Guard/sensors/tls-go/internal/finding"
	"github.com/HarshaDevadiga17/CryptoBOM-Guard/sensors/tls-go/internal/tlshello"
	"github.com/HarshaDevadiga17/CryptoBOM-Guard/sensors/tls-go/internal/tlsrecord"
	"github.com/HarshaDevadiga17/CryptoBOM-Guard/sensors/tls-go/internal/tlsserver"
)

type tlsSession struct {
	key            string
	clientEndpoint string
	serverEndpoint string
	timestamp      time.Time
	clientHello    *tlshello.ClientHelloInfo
	serverHello    *tlsserver.ServerHelloInfo
	certificate    *tlsserver.CertificateChainInfo
	observedTypes  []string
	rawFallback    []tlsrecord.HandshakeMessage
}

func canonicalFourTuple(epA, epB string) string {
	if epA <= epB {
		return epA + "<->" + epB
	}
	return epB + "<->" + epA
}

func deterministicID(prefix, key string) string {
	h := fnv.New32a()
	_, _ = h.Write([]byte(key))
	return fmt.Sprintf("%s-%08x", prefix, h.Sum32())
}

// BuildFindings correlates bidirectional ClientHello, ServerHello, and Certificate messages
// by 4-tuple into unified session RawFinding entries.
func BuildFindings(observed []capture.ObservedHandshake) []finding.RawFinding {
	sessions := make(map[string]*tlsSession)

	for _, stream := range observed {
		key := canonicalFourTuple(stream.SrcEndpoint, stream.DstEndpoint)
		sess, ok := sessions[key]
		if !ok {
			sess = &tlsSession{
				key:       key,
				timestamp: stream.Timestamp.UTC(),
			}
			sessions[key] = sess
		} else if !stream.Timestamp.IsZero() && (sess.timestamp.IsZero() || stream.Timestamp.Before(sess.timestamp)) {
			sess.timestamp = stream.Timestamp.UTC()
		}

		for _, msg := range stream.Messages {
			switch msg.Type {
			case tlsrecord.HandshakeClientHello:
				if ch, err := tlshello.ParseClientHello(msg.Body); err == nil {
					sess.clientHello = ch
					sess.clientEndpoint = stream.SrcEndpoint
					sess.serverEndpoint = stream.DstEndpoint
					sess.observedTypes = append(sess.observedTypes, "ClientHello")
					continue
				}
			case tlsrecord.HandshakeServerHello:
				if sh, err := tlsserver.ParseServerHello(msg.Body); err == nil {
					sess.serverHello = sh
					sess.serverEndpoint = stream.SrcEndpoint
					sess.clientEndpoint = stream.DstEndpoint
					sess.observedTypes = append(sess.observedTypes, "ServerHello")
					continue
				}
			case tlsrecord.HandshakeCertificate:
				if chain, err := tlsserver.ParseCertificateMessage(msg.Body); err == nil {
					sess.certificate = chain
					sess.serverEndpoint = stream.SrcEndpoint
					sess.clientEndpoint = stream.DstEndpoint
					sess.observedTypes = append(sess.observedTypes, "Certificate")
					continue
				}
			}
			if sess.serverEndpoint == "" {
				sess.clientEndpoint = stream.SrcEndpoint
				sess.serverEndpoint = stream.DstEndpoint
			}
			sess.rawFallback = append(sess.rawFallback, msg)
		}
	}

	findings := make([]finding.RawFinding, 0, len(sessions))
	for _, sess := range sessions {
		if sess.serverHello != nil || sess.certificate != nil {
			findings = append(findings, buildCorrelatedServerSession(sess))
			continue
		}
		if sess.clientHello != nil {
			findings = append(findings, buildClientOnlySession(sess))
			continue
		}
		for idx, msg := range sess.rawFallback {
			findings = append(findings, finding.RawFinding{
				SchemaVersion: "1.0.0",
				FindingID:     deterministicID(fmt.Sprintf("tls-rec-%d", idx+1), sess.key),
				SourceType:    "tls",
				Timestamp:     sess.timestamp.UTC().Format(time.RFC3339),
				Asset: finding.AssetInfo{
					Location:    sess.serverEndpoint,
					SrcEndpoint: sess.clientEndpoint,
					DstEndpoint: sess.serverEndpoint,
				},
				Crypto: finding.CryptoInfo{
					Primitive:  "tls-protocol",
					Algorithm:  tlsrecord.HandshakeTypeName(msg.Type),
					TLSVersion: tlsrecord.FormatTLSVersion(msg.RecordVersion),
				},
				Confidence: "medium",
				Metadata: map[string]any{
					"handshake_bytes":    len(msg.Body),
					"session_correlated": false,
				},
			})
		}
	}

	sort.Slice(findings, func(i, j int) bool {
		if findings[i].Timestamp != findings[j].Timestamp {
			return findings[i].Timestamp < findings[j].Timestamp
		}
		if findings[i].Asset.Location != findings[j].Asset.Location {
			return findings[i].Asset.Location < findings[j].Asset.Location
		}
		return findings[i].FindingID < findings[j].FindingID
	})

	return findings
}

func buildCorrelatedServerSession(sess *tlsSession) finding.RawFinding {
	orderedMsgs := canonicalMessageOrder(sess.observedTypes)
	meta := map[string]any{
		"session_correlated": true,
		"observed_messages":  orderedMsgs,
	}

	asset := finding.AssetInfo{
		Location:    sess.serverEndpoint,
		SrcEndpoint: sess.clientEndpoint,
		DstEndpoint: sess.serverEndpoint,
	}
	if sess.clientHello != nil {
		asset.SNI = sess.clientHello.SNI
		attachClientHelloMeta(meta, sess.clientHello)
	}

	crypto := finding.CryptoInfo{}
	if sess.serverHello != nil {
		sh := sess.serverHello
		crypto.Primitive = "cipher-suite"
		crypto.CipherSuite = sh.CipherSuite
		crypto.TLSVersion = sh.NegotiatedVersion
		if sh.KeyShareGroup != nil {
			crypto.Algorithm = sh.KeyShareGroup.Name
			meta["key_share_group"] = sh.KeyShareGroup.Name
		} else {
			crypto.Algorithm = inferKeyExchangeFromCipher(sh.CipherSuite)
		}
		meta["is_hello_retry"] = sh.IsHelloRetry
		meta["pqc_hybrid_selected"] = sh.PQCHybridSelected
	}

	if sess.certificate != nil {
		leaf := sess.certificate.Leaf
		if crypto.Primitive == "" {
			crypto.Primitive = "certificate"
			crypto.Algorithm = leaf.PublicKeyAlgorithm
		} else if sess.serverHello != nil && sess.serverHello.KeyShareGroup == nil && leaf.PublicKeyAlgorithm != "" {
			crypto.Algorithm = leaf.PublicKeyAlgorithm
		}
		crypto.KeySizeBits = leaf.PublicKeyBits
		crypto.Certificate = &leaf
		meta["chain_length"] = sess.certificate.ChainLength
		meta["chain_subjects"] = sess.certificate.ChainSubjects
	}

	return finding.RawFinding{
		SchemaVersion: "1.0.0",
		FindingID:     deterministicID("tls-sess", sess.clientEndpoint+"->"+sess.serverEndpoint),
		SourceType:    "tls",
		Timestamp:     sess.timestamp.UTC().Format(time.RFC3339),
		Asset:         asset,
		Crypto:        crypto,
		Confidence:    "high",
		Metadata:      meta,
	}
}

func buildClientOnlySession(sess *tlsSession) finding.RawFinding {
	ch := sess.clientHello
	tlsVersion := ch.LegacyVersionName
	if len(ch.SupportedVersions) > 0 {
		tlsVersion = ch.SupportedVersions[0]
	}

	primarySuite := ""
	if len(ch.CipherSuites) > 0 {
		primarySuite = ch.CipherSuites[0].Name
	}

	algorithm := "ClientHello"
	primitive := "tls-protocol"
	if len(ch.KeyShareGroups) > 0 {
		algorithm = ch.KeyShareGroups[0].Name
		primitive = "key-exchange"
	} else if len(ch.SupportedGroups) > 0 {
		algorithm = ch.SupportedGroups[0].Name
		primitive = "key-exchange"
	}

	meta := map[string]any{
		"session_correlated": false,
		"observed_messages":  sess.observedTypes,
	}
	attachClientHelloMeta(meta, ch)

	return finding.RawFinding{
		SchemaVersion: "1.0.0",
		FindingID:     deterministicID("tls-ch", sess.clientEndpoint+"->"+sess.serverEndpoint),
		SourceType:    "tls",
		Timestamp:     sess.timestamp.UTC().Format(time.RFC3339),
		Asset: finding.AssetInfo{
			Location:    sess.serverEndpoint,
			SrcEndpoint: sess.clientEndpoint,
			DstEndpoint: sess.serverEndpoint,
			SNI:         ch.SNI,
		},
		Crypto: finding.CryptoInfo{
			Primitive:   primitive,
			Algorithm:   algorithm,
			CipherSuite: primarySuite,
			TLSVersion:  tlsVersion,
		},
		Confidence: "high",
		Metadata:   meta,
	}
}

func attachClientHelloMeta(meta map[string]any, ch *tlshello.ClientHelloInfo) {
	suiteNames := make([]string, 0, len(ch.CipherSuites))
	for _, cs := range ch.CipherSuites {
		suiteNames = append(suiteNames, cs.Name)
	}
	groupNames := make([]string, 0, len(ch.SupportedGroups))
	for _, g := range ch.SupportedGroups {
		groupNames = append(groupNames, g.Name)
	}
	shareNames := make([]string, 0, len(ch.KeyShareGroups))
	for _, g := range ch.KeyShareGroups {
		shareNames = append(shareNames, g.Name)
	}

	meta["offered_cipher_suites"] = suiteNames
	meta["supported_versions"] = ch.SupportedVersions
	meta["supported_groups"] = groupNames
	meta["key_share_groups"] = shareNames
	meta["signature_algorithms"] = ch.SignatureAlgos
	meta["pqc_hybrid_offered"] = ch.PQCHybridOffered
}

func inferKeyExchangeFromCipher(suite string) string {
	switch {
	case strings.Contains(suite, "_ECDHE_"):
		return "ECDHE"
	case strings.Contains(suite, "_DHE_"):
		return "DHE"
	case strings.Contains(suite, "_RSA_"):
		return "RSA"
	default:
		return suite
	}
}

func canonicalMessageOrder(msgs []string) []string {
	rank := func(m string) int {
		switch m {
		case "ClientHello":
			return 0
		case "ServerHello":
			return 1
		case "Certificate":
			return 2
		default:
			return 3
		}
	}
	out := append([]string(nil), msgs...)
	sort.SliceStable(out, func(i, j int) bool {
		return rank(out[i]) < rank(out[j])
	})
	return out
}
