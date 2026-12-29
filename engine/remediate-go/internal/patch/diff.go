package patch

import (
	"fmt"
	"strings"
)

// BuildUnifiedDiff computes a readable unified diff between original and updated text.
func BuildUnifiedDiff(filePath, original, updated string) string {
	if original == updated {
		return ""
	}
	a := splitLines(original)
	b := splitLines(updated)

	// LCS dynamic programming table for clean minimal line diffs.
	m, n := len(a), len(b)
	dp := make([][]int, m+1)
	for i := range dp {
		dp[i] = make([]int, n+1)
	}
	for i := m - 1; i >= 0; i-- {
		for j := n - 1; j >= 0; j-- {
			if a[i] == b[j] {
				dp[i][j] = dp[i+1][j+1] + 1
			} else if dp[i+1][j] >= dp[i][j+1] {
				dp[i][j] = dp[i+1][j]
			} else {
				dp[i][j] = dp[i][j+1]
			}
		}
	}

	type diffOp struct {
		kind byte
		line string
	}
	var ops []diffOp
	i, j := 0, 0
	for i < m && j < n {
		if a[i] == b[j] {
			ops = append(ops, diffOp{' ', a[i]})
			i++
			j++
		} else if dp[i+1][j] >= dp[i][j+1] {
			ops = append(ops, diffOp{'-', a[i]})
			i++
		} else {
			ops = append(ops, diffOp{'+', b[j]})
			j++
		}
	}
	for i < m {
		ops = append(ops, diffOp{'-', a[i]})
		i++
	}
	for j < n {
		ops = append(ops, diffOp{'+', b[j]})
		j++
	}

	var out strings.Builder
	fmt.Fprintf(&out, "--- a/%s\n+++ b/%s\n", filePath, filePath)
	fmt.Fprintf(&out, "@@ -1,%d +1,%d @@\n", m, n)
	for _, op := range ops {
		fmt.Fprintf(&out, "%c%s\n", op.kind, op.line)
	}
	return out.String()
}

func splitLines(s string) []string {
	norm := strings.ReplaceAll(s, "\r\n", "\n")
	norm = strings.TrimSuffix(norm, "\n")
	if norm == "" {
		return nil
	}
	return strings.Split(norm, "\n")
}
