package cyclonedx

import (
	"fmt"
	"sort"
	"strings"

	"github.com/HarshaDevadiga17/CryptoBOM-Guard/engine/cbom-go/internal/rawfinding"
)

type cbomBuilder struct {
	components  map[string]*Component
	occSeen     map[string]map[string]struct{}
	propSeen    map[string]map[string]struct{}
	depGraph    map[string]map[string]struct{}
	rootRef     string
}

func newCBOMBuilder(serviceName string) *cbomBuilder {
	rootRef := "asset:" + slugify(serviceName)
	b := &cbomBuilder{
		components: make(map[string]*Component),
		occSeen:    make(map[string]map[string]struct{}),
		propSeen:   make(map[string]map[string]struct{}),
		depGraph:   make(map[string]map[string]struct{}),
		rootRef:    rootRef,
	}
	b.upsertComponent(&Component{
		Type:   "application",
		BOMRef: rootRef,
		Name:   serviceName,
	})
	return b
}

func (b *cbomBuilder) upsertComponent(c *Component) *Component {
	if existing, ok := b.components[c.BOMRef]; ok {
		return existing
	}
	b.components[c.BOMRef] = c
	return c
}

func (b *cbomBuilder) addDependency(parentRef, childRef string) {
	if parentRef == "" || childRef == "" || parentRef == childRef {
		return
	}
	set, ok := b.depGraph[parentRef]
	if !ok {
		set = make(map[string]struct{})
		b.depGraph[parentRef] = set
	}
	set[childRef] = struct{}{}
}

func (b *cbomBuilder) addProperty(bomRef, name, value string) {
	if value == "" {
		return
	}
	comp := b.components[bomRef]
	if comp == nil {
		return
	}
	seen, ok := b.propSeen[bomRef]
	if !ok {
		seen = make(map[string]struct{})
		b.propSeen[bomRef] = seen
	}
	key := name + "=" + value
	if _, exists := seen[key]; exists {
		return
	}
	seen[key] = struct{}{}
	comp.Properties = append(comp.Properties, Property{Name: name, Value: value})
}

func (b *cbomBuilder) addOccurrence(bomRef string, occ Occurrence) {
	if occ.Location == "" {
		return
	}
	comp := b.components[bomRef]
	if comp == nil {
		return
	}
	if comp.Evidence == nil {
		comp.Evidence = &Evidence{}
	}
	seen, ok := b.occSeen[bomRef]
	if !ok {
		seen = make(map[string]struct{})
		b.occSeen[bomRef] = seen
	}
	offKey := -1
	if occ.Offset != nil {
		offKey = *occ.Offset
	}
	key := fmt.Sprintf("%s:%d:%d:%s:%s", occ.Location, occ.Line, offKey, occ.Symbol, occ.AdditionalContext)
	if _, exists := seen[key]; exists {
		return
	}
	seen[key] = struct{}{}
	comp.Evidence.Occurrences = append(comp.Evidence.Occurrences, occ)
}

func buildOccurrence(f rawfinding.RawFinding) Occurrence {
	occ := Occurrence{
		Location: f.Asset.Location,
		Line:     f.Asset.Line,
		Symbol:   f.Asset.Symbol,
	}
	if f.Metadata != nil {
		if rawOff, ok := f.Metadata["section_offset"].(float64); ok {
			off := int(rawOff)
			occ.Offset = &off
		}
		if sec, ok := f.Metadata["section"].(string); ok && sec != "" {
			occ.AdditionalContext = "section=" + sec
		} else if layer, ok := f.Metadata["container_layer"].(string); ok && layer != "" {
			occ.AdditionalContext = "layer=" + layer
		}
	}
	return occ
}

func (b *cbomBuilder) ingest(f rawfinding.RawFinding) {
	parentRef := b.resolveParentAsset(f)
	occ := buildOccurrence(f)

	switch f.Crypto.Primitive {
	case "library-import":
		libName := f.Crypto.Library
		if libName == "" {
			libName = f.Crypto.Algorithm
		}
		libRef := "lib:" + slugify(libName)
		b.upsertComponent(&Component{
			Type:   "library",
			BOMRef: libRef,
			Name:   libName,
		})
		b.addProperty(libRef, "cryptobom:source_type", f.SourceType)
		b.addOccurrence(libRef, occ)
		b.addDependency(parentRef, libRef)
		return

	case "tls-protocol":
		protoRef := b.ensureTLSProtocol(f.Crypto.Algorithm, "", nil)
		b.addProperty(protoRef, "cryptobom:source_type", f.SourceType)
		b.addOccurrence(protoRef, occ)
		b.addDependency(parentRef, protoRef)
		return

	case "cipher-suite":
		var suiteAlgos []string
		if f.Crypto.Algorithm != "" && f.Crypto.Algorithm != f.Crypto.CipherSuite {
			algRef := b.ensureAlgorithm(f.Crypto.Algorithm, "key-exchange", "", "", f.Crypto.KeySizeBits, f, occ)
			suiteAlgos = append(suiteAlgos, algRef)
			b.addDependency(parentRef, algRef)
		}
		if f.Crypto.TLSVersion != "" {
			var suites []CipherSuite
			if f.Crypto.CipherSuite != "" {
				suites = append(suites, CipherSuite{
					Name:       f.Crypto.CipherSuite,
					Algorithms: suiteAlgos,
				})
			}
			protoRef := b.ensureTLSProtocol(f.Crypto.TLSVersion, f.Crypto.CipherSuite, suites)
			b.addProperty(protoRef, "cryptobom:source_type", f.SourceType)
			b.addOccurrence(protoRef, occ)
			b.addDependency(parentRef, protoRef)
		} else if f.Crypto.CipherSuite != "" || f.Crypto.Algorithm != "" {
			name := f.Crypto.CipherSuite
			if name == "" {
				name = f.Crypto.Algorithm
			}
			algRef := b.ensureAlgorithm(name, "other", "", "", 0, f, occ)
			b.addDependency(parentRef, algRef)
		}
		if f.Crypto.Certificate != nil {
			certRef := b.ensureCertificate(f.Crypto.Certificate, f, occ)
			b.addDependency(parentRef, certRef)
		}
		return

	case "certificate":
		if f.Crypto.Certificate != nil {
			certRef := b.ensureCertificate(f.Crypto.Certificate, f, occ)
			b.addDependency(parentRef, certRef)
		}
		return

	default:
		algRef := b.ensureAlgorithm(
			f.Crypto.Algorithm,
			f.Crypto.Primitive,
			f.Crypto.Mode,
			f.Crypto.Padding,
			f.Crypto.KeySizeBits,
			f,
			occ,
		)
		b.addDependency(parentRef, algRef)
	}
}

func (b *cbomBuilder) resolveParentAsset(f rawfinding.RawFinding) string {
	if f.Metadata != nil {
		if tag, ok := f.Metadata["image_tag"].(string); ok && tag != "" {
			cRef := "asset:container:" + slugify(tag)
			b.upsertComponent(&Component{
				Type:   "container",
				BOMRef: cRef,
				Name:   tag,
			})
			b.addDependency(b.rootRef, cRef)
			return cRef
		}
	}
	if f.SourceType == "tls" {
		epName := f.Asset.Location
		if f.Asset.SNI != "" {
			epName = fmt.Sprintf("%s (%s)", f.Asset.Location, f.Asset.SNI)
		}
		epRef := "asset:endpoint:" + slugify(f.Asset.Location)
		b.upsertComponent(&Component{
			Type:        "application",
			BOMRef:      epRef,
			Name:        epName,
			Description: "Observed TLS network endpoint",
		})
		b.addDependency(b.rootRef, epRef)
		return epRef
	}
	return b.rootRef
}

func (b *cbomBuilder) ensureAlgorithm(
	rawAlg, rawPrimitive, mode, padding string,
	keyBits int,
	f rawfinding.RawFinding,
	occ Occurrence,
) string {
	spec := LookupAlgorithmSpec(rawAlg, rawPrimitive, mode, padding, keyBits)
	b.upsertComponent(&Component{
		Type:   "cryptographic-asset",
		BOMRef: spec.BOMRef,
		Name:   spec.CanonicalName,
		CryptoProperties: &CryptoProperties{
			AssetType: "algorithm",
			OID:       spec.OID,
			AlgorithmProperties: &AlgorithmProperties{
				Primitive:                spec.CDXPrimitive,
				ParameterSetIdentifier:   spec.ParameterSet,
				Mode:                     spec.Mode,
				Padding:                  spec.Padding,
				CryptoFunctions:          spec.CryptoFunctions,
				ClassicalSecurityLevel:   spec.ClassicalBits,
				NISTQuantumSecurityLevel: spec.NISTQuantumLevel,
			},
		},
	})
	b.addProperty(spec.BOMRef, "cryptobom:quantum_status", spec.QuantumStatus)
	b.addProperty(spec.BOMRef, "cryptobom:source_type", f.SourceType)
	b.addOccurrence(spec.BOMRef, occ)
	return spec.BOMRef
}

func (b *cbomBuilder) ensureTLSProtocol(rawVersion, cipherName string, suites []CipherSuite) string {
	normVer := strings.TrimSpace(strings.TrimPrefix(rawVersion, "TLS "))
	protoRef := "crypto:proto:tls:" + slugify(normVer)
	if existing, ok := b.components[protoRef]; ok && existing.CryptoProperties != nil && existing.CryptoProperties.ProtocolProperties != nil {
		if cipherName != "" {
			already := false
			for _, cs := range existing.CryptoProperties.ProtocolProperties.CipherSuites {
				if cs.Name == cipherName {
					already = true
					break
				}
			}
			if !already {
				existing.CryptoProperties.ProtocolProperties.CipherSuites = append(
					existing.CryptoProperties.ProtocolProperties.CipherSuites,
					suites...,
				)
			}
		}
		return protoRef
	}

	b.upsertComponent(&Component{
		Type:   "cryptographic-asset",
		BOMRef: protoRef,
		Name:   "TLS " + normVer,
		CryptoProperties: &CryptoProperties{
			AssetType: "protocol",
			ProtocolProperties: &ProtocolProperties{
				Type:         "tls",
				Version:      normVer,
				CipherSuites: suites,
			},
		},
	})
	if normVer == "1.0" || normVer == "1.1" || strings.Contains(strings.ToLower(rawVersion), "ssl") {
		b.addProperty(protoRef, "cryptobom:quantum_status", "weak-classical")
	}
	return protoRef
}

func (b *cbomBuilder) ensureCertificate(cert *rawfinding.CertificateInfo, f rawfinding.RawFinding, occ Occurrence) string {
	pubAlgRef := b.ensureAlgorithm(cert.PublicKeyAlgorithm, "asymmetric-key", "", "", cert.PublicKeyBits, f, occ)

	keyRef := fmt.Sprintf("crypto:key:%s", slugify(fmt.Sprintf("%s-%d-%s", cert.PublicKeyAlgorithm, cert.PublicKeyBits, cert.Subject)))
	b.upsertComponent(&Component{
		Type:   "cryptographic-asset",
		BOMRef: keyRef,
		Name:   fmt.Sprintf("%s-%d Public Key (%s)", cert.PublicKeyAlgorithm, cert.PublicKeyBits, cert.Subject),
		CryptoProperties: &CryptoProperties{
			AssetType: "related-crypto-material",
			RelatedCryptoMaterialProperties: &RelatedCryptoMaterialProperties{
				Type:         "public-key",
				Size:         cert.PublicKeyBits,
				AlgorithmRef: pubAlgRef,
			},
		},
	})
	b.addDependency(keyRef, pubAlgRef)

	var sigAlgRef string
	if cert.SignatureAlgorithm != "" {
		sigAlgRef = b.ensureAlgorithm(cert.SignatureAlgorithm, "signature", "", "", 0, f, occ)
	}

	certRef := fmt.Sprintf("crypto:cert:%s", slugify(fmt.Sprintf("%s-%s-%d", cert.Subject, cert.PublicKeyAlgorithm, cert.PublicKeyBits)))
	certName := cert.Subject
	if certName == "" {
		certName = "X.509 Certificate"
	}
	b.upsertComponent(&Component{
		Type:   "cryptographic-asset",
		BOMRef: certRef,
		Name:   certName,
		CryptoProperties: &CryptoProperties{
			AssetType: "certificate",
			CertificateProperties: &CertificateProperties{
				SubjectName:           cert.Subject,
				IssuerName:            cert.Issuer,
				NotValidBefore:        cert.NotBefore,
				NotValidAfter:         cert.NotAfter,
				SignatureAlgorithmRef: sigAlgRef,
				SubjectPublicKeyRef:   keyRef,
			},
		},
	})
	b.addOccurrence(certRef, occ)
	b.addDependency(certRef, keyRef)
	if sigAlgRef != "" {
		b.addDependency(certRef, sigAlgRef)
	}
	return certRef
}

func (b *cbomBuilder) finalize(bom BOM) BOM {
	comps := make([]Component, 0, len(b.components))
	for _, c := range b.components {
		if c.Evidence != nil && len(c.Evidence.Occurrences) > 1 {
			sort.Slice(c.Evidence.Occurrences, func(i, j int) bool {
				if c.Evidence.Occurrences[i].Location != c.Evidence.Occurrences[j].Location {
					return c.Evidence.Occurrences[i].Location < c.Evidence.Occurrences[j].Location
				}
				return c.Evidence.Occurrences[i].Line < c.Evidence.Occurrences[j].Line
			})
		}
		comps = append(comps, *c)
	}

	sort.Slice(comps, func(i, j int) bool {
		if comps[i].BOMRef == b.rootRef {
			return true
		}
		if comps[j].BOMRef == b.rootRef {
			return false
		}
		return comps[i].BOMRef < comps[j].BOMRef
	})
	bom.Components = comps

	deps := make([]Dependency, 0, len(b.depGraph))
	for parent, childSet := range b.depGraph {
		children := make([]string, 0, len(childSet))
		for ch := range childSet {
			children = append(children, ch)
		}
		sort.Strings(children)
		deps = append(deps, Dependency{Ref: parent, DependsOn: children})
	}
	sort.Slice(deps, func(i, j int) bool {
		return deps[i].Ref < deps[j].Ref
	})
	bom.Dependencies = deps

	return bom
}
