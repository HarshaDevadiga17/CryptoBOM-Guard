package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/HarshaDevadiga17/CryptoBOM-Guard/engine/remediate-go/internal/patch"
	"github.com/HarshaDevadiga17/CryptoBOM-Guard/engine/remediate-go/internal/vcs"
)

func TestMidProjectAuditRiskToPRPipelineEndToEnd(t *testing.T) {
	auditRoot := filepath.Join("..", "..", "..", "..", "testdata", "midproject-audit")
	report := patch.RiskReport{
		ServiceName:           "midproject-payments",
		QuantumReadinessScore: 21.1,
		Findings: []patch.RiskFinding{
			{
				BOMRef:            "crypto:proto:tls:1-0",
				Name:              "TLS 1.0",
				Tier:              "tier-0",
				Severity:          "critical",
				RiskScore:         100,
				HNDLExposed:       true,
				MoscaUrgencyYears: 3,
				Locations:         []string{"go/legacy_session.go"},
			},
			{
				BOMRef:            "crypto:alg:des-56-ecb",
				Name:              "DES-56-ECB",
				Tier:              "tier-0",
				Severity:          "critical",
				RiskScore:         100,
				HNDLExposed:       true,
				MoscaUrgencyYears: 3,
				Locations:         []string{"java/LegacyPaymentCrypto.java"},
			},
		},
	}

	plan, err := patch.GeneratePlan(auditRoot, report)
	if err != nil {
		t.Fatalf("GeneratePlan on midproject-audit failed: %v", err)
	}
	if len(plan.Patches) != 4 {
		t.Fatalf("expected 4 patches (nginx, go, java, python), got %d", len(plan.Patches))
	}

	byPath := make(map[string]patch.FilePatch)
	for _, fp := range plan.Patches {
		byPath[fp.FilePath] = fp
	}

	nginx := byPath["deploy/nginx-payments.conf"]
	if !strings.Contains(nginx.UpdatedContent, "ssl_protocols TLSv1.3;") ||
		!strings.Contains(nginx.UpdatedContent, "ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;") ||
		!strings.Contains(nginx.UpdatedContent, "TLS_AES_256_GCM_SHA384") {
		t.Fatalf("nginx-payments.conf not properly upgraded:\n%s", nginx.UpdatedContent)
	}

	javaPatch := byPath["src/java/LegacyPaymentCrypto.java"]
	if !strings.Contains(javaPatch.UpdatedContent, `"AES/GCM/NoPadding"`) ||
		!strings.Contains(javaPatch.UpdatedContent, ".initialize(3072)") {
		t.Fatalf("LegacyPaymentCrypto.java not properly upgraded:\n%s", javaPatch.UpdatedContent)
	}

	// Exercise opening a GitHub PR with the generated midproject-audit patches.
	var committedCount int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/repos/HarshaDevadiga17/CryptoBOM-Guard/git/ref/heads/main":
			_ = json.NewEncoder(w).Encode(map[string]any{"object": map[string]string{"sha": "main-sha"}})
		case r.Method == http.MethodPost && r.URL.Path == "/repos/HarshaDevadiga17/CryptoBOM-Guard/git/refs":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{}`))
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/repos/HarshaDevadiga17/CryptoBOM-Guard/contents/"):
			_ = json.NewEncoder(w).Encode(map[string]string{"sha": "old-sha"})
		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/repos/HarshaDevadiga17/CryptoBOM-Guard/contents/"):
			committedCount++
			_, _ = w.Write([]byte(`{"commit":{"sha":"new-sha"}}`))
		case r.Method == http.MethodPost && r.URL.Path == "/repos/HarshaDevadiga17/CryptoBOM-Guard/pulls":
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"number":   101,
				"html_url": "https://github.com/HarshaDevadiga17/CryptoBOM-Guard/pull/101",
			})
		default:
			t.Fatalf("unexpected request: %s %s", r.Method, r.URL.String())
		}
	}))
	defer srv.Close()

	res, err := vcs.NewGitHubClient("tok", srv.URL).OpenRemediationPR(
		context.Background(),
		vcs.GitHubPROptions{Repo: "HarshaDevadiga17/CryptoBOM-Guard", BaseBranch: "main"},
		plan,
	)
	if err != nil {
		t.Fatalf("OpenRemediationPR failed: %v", err)
	}
	if committedCount != 4 || res.Number != 101 {
		t.Fatalf("expected 4 files committed and PR #101, got committed=%d res=%+v", committedCount, res)
	}
}
