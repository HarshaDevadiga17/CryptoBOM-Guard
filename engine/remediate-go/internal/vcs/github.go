package vcs

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/HarshaDevadiga17/CryptoBOM-Guard/engine/remediate-go/internal/patch"
)

type PRResult struct {
	Provider       string `json:"provider"`
	Number         int    `json:"number"`
	HTMLURL        string `json:"html_url"`
	Branch         string `json:"branch"`
	BaseBranch     string `json:"base_branch"`
	FilesCommitted int    `json:"files_committed"`
}

type GitHubClient struct {
	BaseURL    string
	Token      string
	HTTPClient *http.Client
}

type GitHubPROptions struct {
	Repo       string // "owner/repo"
	BaseBranch string
	BranchName string
}

func NewGitHubClient(token, baseURL string) *GitHubClient {
	if baseURL == "" {
		baseURL = "https://api.github.com"
	}
	return &GitHubClient{
		BaseURL: strings.TrimRight(baseURL, "/"),
		Token:   token,
		HTTPClient: &http.Client{
			Timeout: 30 * time.Second,
		},
	}
}

func (c *GitHubClient) OpenRemediationPR(ctx context.Context, opts GitHubPROptions, plan patch.RemediationPlan) (PRResult, error) {
	if len(plan.Patches) == 0 {
		return PRResult{}, fmt.Errorf("no patches in remediation plan")
	}
	parts := strings.Split(strings.TrimSpace(opts.Repo), "/")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return PRResult{}, fmt.Errorf("invalid GitHub repo %q: expected owner/repo", opts.Repo)
	}
	if c.Token == "" {
		return PRResult{}, fmt.Errorf("GitHub token is required (--token or GITHUB_TOKEN)")
	}

	owner, repo := parts[0], parts[1]
	baseBranch := opts.BaseBranch
	if baseBranch == "" {
		baseBranch = "main"
	}
	branch := opts.BranchName
	if branch == "" {
		branch = "cryptobom/pqc-remediation-" + slugBranch(plan.ServiceName)
	}

	// 1. Resolve base branch HEAD SHA.
	var refResp struct {
		Object struct {
			SHA string `json:"sha"`
		} `json:"object"`
	}
	refPath := fmt.Sprintf("/repos/%s/%s/git/ref/heads/%s", url.PathEscape(owner), url.PathEscape(repo), url.PathEscape(baseBranch))
	if err := c.doJSON(ctx, http.MethodGet, refPath, nil, &refResp); err != nil {
		return PRResult{}, fmt.Errorf("get base branch %s: %w", baseBranch, err)
	}
	if refResp.Object.SHA == "" {
		return PRResult{}, fmt.Errorf("empty SHA for base branch %s", baseBranch)
	}

	// 2. Create remediation branch (tolerating already-existing branch).
	createRefBody := map[string]string{
		"ref": "refs/heads/" + branch,
		"sha": refResp.Object.SHA,
	}
	createRefPath := fmt.Sprintf("/repos/%s/%s/git/refs", url.PathEscape(owner), url.PathEscape(repo))
	if err := c.doJSON(ctx, http.MethodPost, createRefPath, createRefBody, nil); err != nil {
		if !strings.Contains(err.Error(), "422") {
			return PRResult{}, fmt.Errorf("create branch %s: %w", branch, err)
		}
	}

	// 3. Commit each patched file onto the remediation branch.
	committed := 0
	for _, fp := range plan.Patches {
		existingSHA, err := c.getFileSHA(ctx, owner, repo, fp.FilePath, branch)
		if err != nil {
			return PRResult{}, err
		}

		putBody := map[string]string{
			"message": fmt.Sprintf("chore(pqc): %s (%s)", fp.Title, fp.FilePath),
			"content": base64.StdEncoding.EncodeToString([]byte(fp.UpdatedContent)),
			"branch":  branch,
		}
		if existingSHA != "" {
			putBody["sha"] = existingSHA
		}

		contentsPath := fmt.Sprintf("/repos/%s/%s/contents/%s", url.PathEscape(owner), url.PathEscape(repo), escapePathSegments(fp.FilePath))
		if err := c.doJSON(ctx, http.MethodPut, contentsPath, putBody, nil); err != nil {
			return PRResult{}, fmt.Errorf("commit file %s: %w", fp.FilePath, err)
		}
		committed++
	}

	// 4. Open Pull Request.
	prBody := map[string]string{
		"title": plan.PRTitle,
		"head":  branch,
		"base":  baseBranch,
		"body":  plan.PRDescription,
	}
	var prResp struct {
		Number  int    `json:"number"`
		HTMLURL string `json:"html_url"`
	}
	pullsPath := fmt.Sprintf("/repos/%s/%s/pulls", url.PathEscape(owner), url.PathEscape(repo))
	if err := c.doJSON(ctx, http.MethodPost, pullsPath, prBody, &prResp); err != nil {
		return PRResult{}, fmt.Errorf("open pull request: %w", err)
	}

	return PRResult{
		Provider:       "github",
		Number:         prResp.Number,
		HTMLURL:        prResp.HTMLURL,
		Branch:         branch,
		BaseBranch:     baseBranch,
		FilesCommitted: committed,
	}, nil
}

func (c *GitHubClient) getFileSHA(ctx context.Context, owner, repo, filePath, ref string) (string, error) {
	p := fmt.Sprintf(
		"/repos/%s/%s/contents/%s?ref=%s",
		url.PathEscape(owner),
		url.PathEscape(repo),
		escapePathSegments(filePath),
		url.QueryEscape(ref),
	)
	var resp struct {
		SHA string `json:"sha"`
	}
	err := c.doJSON(ctx, http.MethodGet, p, nil, &resp)
	if err != nil {
		if strings.Contains(err.Error(), "404") {
			return "", nil
		}
		return "", fmt.Errorf("lookup file sha for %s: %w", filePath, err)
	}
	return resp.SHA, nil
}

func (c *GitHubClient) doJSON(ctx context.Context, method, path string, reqBody any, respOut any) error {
	var bodyReader io.Reader
	if reqBody != nil {
		encoded, err := json.Marshal(reqBody)
		if err != nil {
			return err
		}
		bodyReader = bytes.NewReader(encoded)
	}

	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, bodyReader)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("github API %s %s returned %d: %s", method, path, resp.StatusCode, strings.TrimSpace(string(respBytes)))
	}

	if respOut != nil && len(respBytes) > 0 {
		if err := json.Unmarshal(respBytes, respOut); err != nil {
			return fmt.Errorf("decode github response: %w", err)
		}
	}
	return nil
}

func escapePathSegments(p string) string {
	segs := strings.Split(strings.TrimPrefix(p, "/"), "/")
	for i := range segs {
		segs[i] = url.PathEscape(segs[i])
	}
	return strings.Join(segs, "/")
}

func slugBranch(s string) string {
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
	res := strings.Trim(b.String(), "-")
	if res == "" {
		return "service"
	}
	return res
}
