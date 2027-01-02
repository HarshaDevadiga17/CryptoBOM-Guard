package tlshello

import "testing"

func TestParseClientHelloWithPQCHybridAndSNI(t *testing.T) {
	raw := BuildClientHello(
		"payments.internal",
		[]uint16{0x0a0a, 0x1301, 0xc02f, 0x002f}, // includes GREASE + TLS 1.3 + ECDHE + RSA
		[]uint16{0xaaaa, 0x0304, 0x0303},         // GREASE + TLS 1.3 + TLS 1.2
		[]uint16{0x11ec, 0x001d, 0x0017},         // X25519MLKEM768 + x25519 + secp256r1
		0x11ec,
	)

	info, err := ParseClientHello(raw)
	if err != nil {
		t.Fatalf("ParseClientHello failed: %v", err)
	}
	if info.SNI != "payments.internal" {
		t.Fatalf("expected SNI payments.internal, got %q", info.SNI)
	}
	if len(info.CipherSuites) != 3 {
		t.Fatalf("expected 3 non-GREASE cipher suites, got %d", len(info.CipherSuites))
	}
	if info.CipherSuites[0].Name != "TLS_AES_128_GCM_SHA256" {
		t.Fatalf("unexpected first cipher suite: %s", info.CipherSuites[0].Name)
	}
	if len(info.SupportedVersions) != 2 || info.SupportedVersions[0] != "TLS 1.3" {
		t.Fatalf("unexpected supported versions: %+v", info.SupportedVersions)
	}
	if !info.PQCHybridOffered {
		t.Fatal("expected PQCHybridOffered to be true")
	}
	if len(info.KeyShareGroups) != 1 || info.KeyShareGroups[0].Name != "X25519MLKEM768" {
		t.Fatalf("unexpected key share groups: %+v", info.KeyShareGroups)
	}
}

func TestParseClientHelloRejectsTruncatedInput(t *testing.T) {
	if _, err := ParseClientHello([]byte{0x03, 0x03}); err == nil {
		t.Fatal("expected error for truncated ClientHello")
	}
}
