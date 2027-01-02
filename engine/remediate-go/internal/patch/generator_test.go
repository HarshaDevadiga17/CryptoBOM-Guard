package patch

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGeneratePlanUpgradesNginxGoJavaAndPython(t *testing.T) {
	tmp := t.TempDir()

	write := func(rel, content string) {
		t.Helper()
		full := filepath.Join(tmp, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", full, err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatalf("write %s: %v", full, err)
		}
	}

	write("deploy/nginx.conf", `server {
    listen 443 ssl;
    ssl_protocols TLSv1 TLSv1.1 TLSv1.2;
    ssl_ciphers DES-CBC3-SHA:RC4-MD5;
}
`)
	write("pkg/server/tls.go", `package server

import "crypto/tls"

func NewTLS() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS10,
	}
}
`)
	write("src/Legacy.java", `class Legacy {
    void f() throws Exception {
        javax.crypto.Cipher.getInstance("DES/ECB/PKCS5Padding");
        java.security.MessageDigest.getInstance("MD5");
        kpg.initialize(1024);
    }
}
`)
	write("src/crypto.py", `import hashlib
def h(b):
    return hashlib.md5(b).hexdigest()
def h2(b):
    return hashlib.new("sha1", b).digest()
key = rsa.generate_private_key(public_exponent=65537, key_size=1024)
`)

	report := RiskReport{
		ServiceName:           "midproject-payments",
		QuantumReadinessScore: 21.1,
		Findings: []RiskFinding{
			{
				BOMRef:            "crypto:proto:tls:1-0",
				Name:              "TLS 1.0",
				Tier:              "tier-0",
				Severity:          "critical",
				RiskScore:         100,
				HNDLExposed:       true,
				MoscaUrgencyYears: 3,
				Locations:         []string{"pkg/server/tls.go"},
			},
		},
	}

	plan, err := GeneratePlan(tmp, report)
	if err != nil {
		t.Fatalf("GeneratePlan failed: %v", err)
	}
	if len(plan.Patches) != 4 {
		t.Fatalf("expected 4 patches, got %d", len(plan.Patches))
	}

	byPath := make(map[string]FilePatch)
	for _, p := range plan.Patches {
		byPath[p.FilePath] = p
		if p.UnifiedDiff == "" {
			t.Fatalf("expected non-empty unified diff for %s", p.FilePath)
		}
	}

	nginx := byPath["deploy/nginx.conf"]
	if !strings.Contains(nginx.UpdatedContent, "ssl_protocols TLSv1.3;") ||
		!strings.Contains(nginx.UpdatedContent, "ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;") {
		t.Fatalf("unexpected nginx updated content:\n%s", nginx.UpdatedContent)
	}

	goPatch := byPath["pkg/server/tls.go"]
	if !strings.Contains(goPatch.UpdatedContent, "MinVersion: tls.VersionTLS13,") ||
		!strings.Contains(goPatch.UpdatedContent, "tls.X25519MLKEM768") {
		t.Fatalf("unexpected go updated content:\n%s", goPatch.UpdatedContent)
	}
	if len(goPatch.RelatedBOMRefs) != 1 || goPatch.RelatedBOMRefs[0] != "crypto:proto:tls:1-0" {
		t.Fatalf("expected linked BOMRef on go patch, got %+v", goPatch.RelatedBOMRefs)
	}

	javaPatch := byPath["src/Legacy.java"]
	if !strings.Contains(javaPatch.UpdatedContent, "AES/GCM/NoPadding") ||
		!strings.Contains(javaPatch.UpdatedContent, `"SHA-256"`) ||
		!strings.Contains(javaPatch.UpdatedContent, ".initialize(3072)") {
		t.Fatalf("unexpected java updated content:\n%s", javaPatch.UpdatedContent)
	}

	pyPatch := byPath["src/crypto.py"]
	if !strings.Contains(pyPatch.UpdatedContent, "hashlib.sha256(b)") ||
		!strings.Contains(pyPatch.UpdatedContent, `hashlib.new("sha256"`) ||
		!strings.Contains(pyPatch.UpdatedContent, "key_size=3072") {
		t.Fatalf("unexpected python updated content:\n%s", pyPatch.UpdatedContent)
	}

	// Verify idempotency: applying patches and re-running must yield 0 patches.
	for _, p := range plan.Patches {
		full := filepath.Join(tmp, filepath.FromSlash(p.FilePath))
		if err := os.WriteFile(full, []byte(p.UpdatedContent), 0o644); err != nil {
			t.Fatalf("apply patch %s: %v", p.FilePath, err)
		}
	}
	secondPlan, err := GeneratePlan(tmp, report)
	if err != nil {
		t.Fatalf("second GeneratePlan failed: %v", err)
	}
	if len(secondPlan.Patches) != 0 {
		t.Fatalf("expected idempotent 0 patches after applying, got %d", len(secondPlan.Patches))
	}
}
