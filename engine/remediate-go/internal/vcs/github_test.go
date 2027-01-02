package vcs

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/HarshaDevadiga17/CryptoBOM-Guard/engine/remediate-go/internal/patch"
)

func TestGitHubClientOpenRemediationPR(t *testing.T) {
	var (
		branchCreated   bool
		committedFiles  = make(map[string]string)
		openedPRTitle   string
		openedPRHead    string
		openedPRBase    string
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-gh-token" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"message":"Bad credentials"}`))
			return
		}

		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/payments/git/ref/heads/main":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"object": map[string]string{"sha": "base-sha-123"},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/payments/git/refs":
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["ref"] != "refs/heads/cryptobom/pqc-remediation-midproject-payments" || body["sha"] != "base-sha-123" {
				t.Fatalf("unexpected branch ref payload: %+v", body)
			}
			branchCreated = true
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"ref":"refs/heads/cryptobom/pqc-remediation-midproject-payments"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/payments/contents/deploy/nginx.conf":
			_ = json.NewEncoder(w).Encode(map[string]string{"sha": "blob-sha-nginx"})
		case r.Method == http.MethodPut && r.URL.Path == "/repos/acme/payments/contents/deploy/nginx.conf":
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["sha"] != "blob-sha-nginx" {
				t.Fatalf("expected existing blob sha, got %q", body["sha"])
			}
			decoded, err := base64.StdEncoding.DecodeString(body["content"])
			if err != nil {
				t.Fatalf("decode base64 content: %v", err)
			}
			committedFiles["deploy/nginx.conf"] = string(decoded)
			_, _ = w.Write([]byte(`{"commit":{"sha":"commit-sha-1"}}`))
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/payments/pulls":
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			openedPRTitle = body["title"]
			openedPRHead = body["head"]
			openedPRBase = body["base"]
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"number":   42,
				"html_url": "https://github.com/acme/payments/pull/42",
			})
		default:
			t.Fatalf("unexpected request: %s %s", r.Method, r.URL.String())
		}
	}))
	defer srv.Close()

	plan := patch.RemediationPlan{
		ServiceName:   "midproject-payments",
		TargetPQC:     "X25519+ML-KEM-768",
		PRTitle:       "chore(pqc): migrate midproject-payments to hybrid X25519+ML-KEM-768",
		PRDescription: "## Summary\nUpgrades TLS to hybrid X25519+ML-KEM-768.",
		Patches: []patch.FilePatch{
			{
				RuleID:         "nginx-pqc-tls13",
				FilePath:       "deploy/nginx.conf",
				Title:          "Upgrade Nginx TLS to TLS 1.3 + hybrid X25519MLKEM768",
				UpdatedContent: "ssl_protocols TLSv1.3;\nssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;\n",
			},
		},
	}

	client := NewGitHubClient("test-gh-token", srv.URL)
	res, err := client.OpenRemediationPR(context.Background(), GitHubPROptions{
		Repo:       "acme/payments",
		BaseBranch: "main",
	}, plan)
	if err != nil {
		t.Fatalf("OpenRemediationPR failed: %v", err)
	}

	if !branchCreated || res.Number != 42 || res.FilesCommitted != 1 {
		t.Fatalf("unexpected PR result: %+v", res)
	}
	if !strings.Contains(committedFiles["deploy/nginx.conf"], "X25519MLKEM768") {
		t.Fatalf("expected PQC curve in committed file, got %q", committedFiles["deploy/nginx.conf"])
	}
	if openedPRHead != "cryptobom/pqc-remediation-midproject-payments" || openedPRBase != "main" || openedPRTitle != plan.PRTitle {
		t.Fatalf("unexpected PR metadata: title=%q head=%q base=%q", openedPRTitle, openedPRHead, openedPRBase)
	}
}

func TestGitHubClientRejectsMissingTokenOrInvalidRepo(t *testing.T) {
	plan := patch.RemediationPlan{
		ServiceName: "svc",
		Patches:     []patch.FilePatch{{FilePath: "a.conf", UpdatedContent: "x"}},
	}
	c := NewGitHubClient("", "http://127.0.0.1:0")
	if _, err := c.OpenRemediationPR(context.Background(), GitHubPROptions{Repo: "acme/svc"}, plan); err == nil {
		t.Fatal("expected error for missing token")
	}
	c.Token = "tok"
	if _, err := c.OpenRemediationPR(context.Background(), GitHubPROptions{Repo: "invalid-repo"}, plan); err == nil {
		t.Fatal("expected error for invalid repo format")
	}
}
