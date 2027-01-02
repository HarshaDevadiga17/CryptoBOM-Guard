package vcs

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/HarshaDevadiga17/CryptoBOM-Guard/engine/remediate-go/internal/patch"
)

func TestGitLabClientOpenRemediationMR(t *testing.T) {
	var (
		branchCreated bool
		commitActions int
		openedMRTitle string
		openedSource  string
		openedTarget  string
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("PRIVATE-TOKEN") != "test-gl-token" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"message":"401 Unauthorized"}`))
			return
		}

		// Use RawPath when present to verify URL-encoded group%2Fpayments path.
		rawPath := r.URL.EscapedPath()
		switch {
		case r.Method == http.MethodPost && rawPath == "/api/v4/projects/acme%2Fpayments/repository/branches":
			if r.URL.Query().Get("branch") != "cryptobom/pqc-remediation-midproject-payments" || r.URL.Query().Get("ref") != "main" {
				t.Fatalf("unexpected branch query: %s", r.URL.RawQuery)
			}
			branchCreated = true
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"name":"cryptobom/pqc-remediation-midproject-payments"}`))
		case r.Method == http.MethodGet && rawPath == "/api/v4/projects/acme%2Fpayments/repository/files/deploy%2Fnginx.conf":
			_, _ = w.Write([]byte(`{"file_path":"deploy/nginx.conf"}`))
		case r.Method == http.MethodGet && rawPath == "/api/v4/projects/acme%2Fpayments/repository/files/pkg%2Ftls.go":
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"message":"404 File Not Found"}`))
		case r.Method == http.MethodPost && rawPath == "/api/v4/projects/acme%2Fpayments/repository/commits":
			var body struct {
				Branch  string `json:"branch"`
				Actions []struct {
					Action   string `json:"action"`
					FilePath string `json:"file_path"`
					Content  string `json:"content"`
				} `json:"actions"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Fatalf("decode commit body: %v", err)
			}
			commitActions = len(body.Actions)
			if body.Actions[0].Action != "update" || !strings.Contains(body.Actions[0].Content, "X25519MLKEM768") {
				t.Fatalf("unexpected first commit action: %+v", body.Actions[0])
			}
			if body.Actions[1].Action != "create" {
				t.Fatalf("expected second commit action 'create', got %+v", body.Actions[1])
			}
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":"commit-abc"}`))
		case r.Method == http.MethodPost && rawPath == "/api/v4/projects/acme%2Fpayments/merge_requests":
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			openedMRTitle = body["title"]
			openedSource = body["source_branch"]
			openedTarget = body["target_branch"]
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"iid":     19,
				"web_url": "https://gitlab.com/acme/payments/-/merge_requests/19",
			})
		default:
			t.Fatalf("unexpected gitlab request: %s %s", r.Method, rawPath)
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
				FilePath:       "deploy/nginx.conf",
				UpdatedContent: "ssl_protocols TLSv1.3;\nssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;\n",
			},
			{
				FilePath:       "pkg/tls.go",
				UpdatedContent: "MinVersion: tls.VersionTLS13,\n",
			},
		},
	}

	client := NewGitLabClient("test-gl-token", srv.URL)
	res, err := client.OpenRemediationMR(context.Background(), GitLabMROptions{
		ProjectID:    "acme/payments",
		TargetBranch: "main",
	}, plan)
	if err != nil {
		t.Fatalf("OpenRemediationMR failed: %v", err)
	}
	if !branchCreated || commitActions != 2 || res.Provider != "gitlab" || res.Number != 19 {
		t.Fatalf("unexpected MR result: %+v", res)
	}
	if openedSource != "cryptobom/pqc-remediation-midproject-payments" || openedTarget != "main" || openedMRTitle != plan.PRTitle {
		t.Fatalf("unexpected MR metadata: title=%q src=%q tgt=%q", openedMRTitle, openedSource, openedTarget)
	}
}

func TestGitLabClientRejectsMissingTokenOrProject(t *testing.T) {
	plan := patch.RemediationPlan{
		ServiceName: "svc",
		Patches:     []patch.FilePatch{{FilePath: "a.conf", UpdatedContent: "x"}},
	}
	c := NewGitLabClient("", "http://127.0.0.1:0")
	if _, err := c.OpenRemediationMR(context.Background(), GitLabMROptions{ProjectID: "acme/svc"}, plan); err == nil {
		t.Fatal("expected error for missing token")
	}
	c.Token = "tok"
	if _, err := c.OpenRemediationMR(context.Background(), GitLabMROptions{ProjectID: ""}, plan); err == nil {
		t.Fatal("expected error for missing project ID")
	}
}
