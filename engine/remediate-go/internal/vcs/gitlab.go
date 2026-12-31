package vcs

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/HarshaDevadiga17/CryptoBOM-Guard/engine/remediate-go/internal/patch"
)

type GitLabClient struct {
	BaseURL    string
	Token      string
	HTTPClient *http.Client
}

type GitLabMROptions struct {
	ProjectID    string // "group/project" or numeric ID
	TargetBranch string
	BranchName   string
}

func NewGitLabClient(token, baseURL string) *GitLabClient {
	if baseURL == "" {
		baseURL = "https://gitlab.com/api/v4"
	}
	trimmed := strings.TrimRight(baseURL, "/")
	if !strings.HasSuffix(trimmed, "/api/v4") {
		trimmed += "/api/v4"
	}
	return &GitLabClient{
		BaseURL: trimmed,
		Token:   token,
		HTTPClient: &http.Client{
			Timeout: 30 * time.Second,
		},
	}
}

func (c *GitLabClient) OpenRemediationMR(ctx context.Context, opts GitLabMROptions, plan patch.RemediationPlan) (PRResult, error) {
	if len(plan.Patches) == 0 {
		return PRResult{}, fmt.Errorf("no patches in remediation plan")
	}
	project := strings.TrimSpace(opts.ProjectID)
	if project == "" {
		return PRResult{}, fmt.Errorf("GitLab project ID/path is required (--gitlab-project)")
	}
	if c.Token == "" {
		return PRResult{}, fmt.Errorf("GitLab token is required (--token or GITLAB_TOKEN)")
	}

	targetBranch := opts.TargetBranch
	if targetBranch == "" {
		targetBranch = "main"
	}
	sourceBranch := opts.BranchName
	if sourceBranch == "" {
		sourceBranch = "cryptobom/pqc-remediation-" + slugBranch(plan.ServiceName)
	}

	projEscaped := url.PathEscape(project)

	// 1. Create remediation branch from targetBranch (tolerate already-existing branch).
	branchPath := fmt.Sprintf(
		"/projects/%s/repository/branches?branch=%s&ref=%s",
		projEscaped,
		url.QueryEscape(sourceBranch),
		url.QueryEscape(targetBranch),
	)
	if err := c.doJSON(ctx, http.MethodPost, branchPath, nil, nil); err != nil {
		if !strings.Contains(err.Error(), "Branch already exists") {
			return PRResult{}, fmt.Errorf("create branch %s: %w", sourceBranch, err)
		}
	}

	// 2. Build atomic commit actions across all patched files.
	type commitAction struct {
		Action   string `json:"action"`
		FilePath string `json:"file_path"`
		Content  string `json:"content"`
	}
	actions := make([]commitAction, 0, len(plan.Patches))
	for _, fp := range plan.Patches {
		action := "update"
		exists, err := c.fileExists(ctx, projEscaped, fp.FilePath, sourceBranch)
		if err != nil {
			return PRResult{}, err
		}
		if !exists {
			action = "create"
		}
		actions = append(actions, commitAction{
			Action:   action,
			FilePath: fp.FilePath,
			Content:  fp.UpdatedContent,
		})
	}

	commitBody := map[string]any{
		"branch":         sourceBranch,
		"commit_message": fmt.Sprintf("chore(pqc): migrate %s to hybrid %s", plan.ServiceName, plan.TargetPQC),
		"actions":        actions,
	}
	commitPath := fmt.Sprintf("/projects/%s/repository/commits", projEscaped)
	if err := c.doJSON(ctx, http.MethodPost, commitPath, commitBody, nil); err != nil {
		return PRResult{}, fmt.Errorf("commit remediation patches: %w", err)
	}

	// 3. Open Merge Request.
	mrBody := map[string]string{
		"source_branch": sourceBranch,
		"target_branch": targetBranch,
		"title":         plan.PRTitle,
		"description":   plan.PRDescription,
	}
	var mrResp struct {
		IID    int    `json:"iid"`
		WebURL string `json:"web_url"`
	}
	mrPath := fmt.Sprintf("/projects/%s/merge_requests", projEscaped)
	if err := c.doJSON(ctx, http.MethodPost, mrPath, mrBody, &mrResp); err != nil {
		return PRResult{}, fmt.Errorf("open merge request: %w", err)
	}

	return PRResult{
		Provider:       "gitlab",
		Number:         mrResp.IID,
		HTMLURL:        mrResp.WebURL,
		Branch:         sourceBranch,
		BaseBranch:     targetBranch,
		FilesCommitted: len(actions),
	}, nil
}

func (c *GitLabClient) fileExists(ctx context.Context, projEscaped, filePath, ref string) (bool, error) {
	p := fmt.Sprintf(
		"/projects/%s/repository/files/%s?ref=%s",
		projEscaped,
		url.PathEscape(filePath),
		url.QueryEscape(ref),
	)
	err := c.doJSON(ctx, http.MethodGet, p, nil, nil)
	if err != nil {
		if strings.Contains(err.Error(), "404") {
			return false, nil
		}
		return false, fmt.Errorf("check gitlab file %s: %w", filePath, err)
	}
	return true, nil
}

func (c *GitLabClient) doJSON(ctx context.Context, method, path string, reqBody any, respOut any) error {
	headers := map[string]string{
		"PRIVATE-TOKEN": c.Token,
		"Accept":        "application/json",
	}
	return doJSONRequest(ctx, c.HTTPClient, "gitlab", method, c.BaseURL+path, headers, reqBody, respOut)
}
