package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/HarshaDevadiga17/CryptoBOM-Guard/engine/remediate-go/internal/patch"
	"github.com/HarshaDevadiga17/CryptoBOM-Guard/engine/remediate-go/internal/vcs"
)

type cliOutput struct {
	Plan patch.RemediationPlan `json:"plan"`
	PR   *vcs.PRResult         `json:"pr,omitempty"`
}

func main() {
	repoPath := flag.String("repo", ".", "Path to target repository directory")
	reportPath := flag.String("report", "", "Optional path to Quantum Risk Report JSON")
	provider := flag.String("provider", "dry-run", "Remediation mode: dry-run, github, or gitlab")
	githubRepo := flag.String("github-repo", "", "GitHub repository in owner/repo format")
	githubAPI := flag.String("github-api", "", "Optional GitHub API base URL (defaults to https://api.github.com)")
	gitlabProject := flag.String("gitlab-project", "", "GitLab project ID or group/project path")
	gitlabAPI := flag.String("gitlab-api", "", "Optional GitLab base URL (defaults to https://gitlab.com/api/v4)")
	baseBranch := flag.String("base", "main", "Base branch for Pull/Merge Request")
	branchName := flag.String("branch", "", "Optional target branch name for Pull/Merge Request")
	token := flag.String("token", "", "VCS API token (or set GITHUB_TOKEN / GITLAB_TOKEN env var)")
	outputPath := flag.String("output", "", "Optional output JSON file path (prints to stdout if omitted)")
	flag.Parse()

	var (
		report patch.RiskReport
		err    error
	)
	if *reportPath != "" {
		report, err = patch.LoadRiskReport(*reportPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "cryptobom-remediate error: %v\n", err)
			os.Exit(1)
		}
	}

	plan, err := patch.GeneratePlan(*repoPath, report)
	if err != nil {
		fmt.Fprintf(os.Stderr, "cryptobom-remediate error: %v\n", err)
		os.Exit(1)
	}

	var prResult *vcs.PRResult
	switch *provider {
	case "dry-run":
		// Preview only.
	case "github":
		if len(plan.Patches) == 0 {
			fmt.Fprintln(os.Stderr, "cryptobom-remediate: no patches needed; skipping GitHub PR creation")
			break
		}
		tok := *token
		if tok == "" {
			tok = os.Getenv("GITHUB_TOKEN")
		}
		client := vcs.NewGitHubClient(tok, *githubAPI)
		res, err := client.OpenRemediationPR(context.Background(), vcs.GitHubPROptions{
			Repo:       *githubRepo,
			BaseBranch: *baseBranch,
			BranchName: *branchName,
		}, plan)
		if err != nil {
			fmt.Fprintf(os.Stderr, "cryptobom-remediate github error: %v\n", err)
			os.Exit(1)
		}
		prResult = &res
	case "gitlab":
		if len(plan.Patches) == 0 {
			fmt.Fprintln(os.Stderr, "cryptobom-remediate: no patches needed; skipping GitLab MR creation")
			break
		}
		tok := *token
		if tok == "" {
			tok = os.Getenv("GITLAB_TOKEN")
		}
		client := vcs.NewGitLabClient(tok, *gitlabAPI)
		res, err := client.OpenRemediationMR(context.Background(), vcs.GitLabMROptions{
			ProjectID:    *gitlabProject,
			TargetBranch: *baseBranch,
			BranchName:   *branchName,
		}, plan)
		if err != nil {
			fmt.Fprintf(os.Stderr, "cryptobom-remediate gitlab error: %v\n", err)
			os.Exit(1)
		}
		prResult = &res
	default:
		fmt.Fprintf(os.Stderr, "cryptobom-remediate: unsupported provider %q (use dry-run, github, or gitlab)\n", *provider)
		os.Exit(2)
	}

	payload := any(plan)
	if prResult != nil {
		payload = cliOutput{Plan: plan, PR: prResult}
	}
	encoded, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to encode remediation output: %v\n", err)
		os.Exit(1)
	}

	if *outputPath != "" {
		if dir := filepath.Dir(*outputPath); dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				fmt.Fprintf(os.Stderr, "failed to create output dir %s: %v\n", dir, err)
				os.Exit(1)
			}
		}
		if err := os.WriteFile(*outputPath, append(encoded, '\n'), 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "failed to write %s: %v\n", *outputPath, err)
			os.Exit(1)
		}
		return
	}

	fmt.Println(string(encoded))
}
