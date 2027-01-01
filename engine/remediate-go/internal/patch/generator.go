package patch

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

const TargetPQCHybrid = "X25519+ML-KEM-768"

var (
	reNginxProto  = regexp.MustCompile(`(?m)^([ \t]*)ssl_protocols\s+[^;]*;`)
	reNginxCurve  = regexp.MustCompile(`(?m)^([ \t]*)ssl_ecdh_curve\s+[^;]*;`)
	reNginxCipher = regexp.MustCompile(`(?m)^([ \t]*)ssl_ciphers\s+[^;]*;`)

	reGoMinVer = regexp.MustCompile(`(?m)^([ \t]*)MinVersion:\s*tls\.Version(?:SSL30|TLS10|TLS11|TLS12)\s*,?`)
	reGoCurves = regexp.MustCompile(`(?m)^([ \t]*)CurvePreferences:\s*\[[^\]]*\]\s*,?`)

	reJavaCipher        = regexp.MustCompile(`Cipher\.getInstance\(\s*"(?:DES|DESede|3DES|RC4|Blowfish)[^"]*"\s*\)`)
	reJavaCipherLiteral = regexp.MustCompile(`"(?:DES|DESede|3DES|RC4|Blowfish)/(?:ECB|CBC|CFB|OFB)/[^"]*"`)
	reJavaDigest        = regexp.MustCompile(`MessageDigest\.getInstance\(\s*"(?:MD5|SHA-1|SHA1)"\s*\)`)
	reJavaKey1024       = regexp.MustCompile(`\.initialize\(\s*1024\s*\)`)

	rePyHashCall = regexp.MustCompile(`\bhashlib\.(md5|sha1)\(`)
	rePyHashNew  = regexp.MustCompile(`hashlib\.new\(\s*(['"])(?:md5|MD5|sha1|SHA1|sha-1|SHA-1)['"]`)
	rePyKey1024  = regexp.MustCompile(`key_size\s*=\s*1024\b`)
)

var ignoredDirs = map[string]bool{
	".git": true, "target": true, "node_modules": true, "__pycache__": true, ".venv": true, "dist": true,
}

func GeneratePlan(repoRoot string, report RiskReport) (RemediationPlan, error) {
	serviceName := report.ServiceName
	if serviceName == "" {
		serviceName = filepath.Base(repoRoot)
	}

	var patches []FilePatch
	err := filepath.WalkDir(repoRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if ignoredDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		ext := strings.ToLower(filepath.Ext(d.Name()))
		if ext != ".conf" && ext != ".go" && ext != ".java" && ext != ".py" {
			return nil
		}

		raw, readErr := os.ReadFile(path)
		if readErr != nil {
			return readErr
		}
		rel, relErr := filepath.Rel(repoRoot, path)
		if relErr != nil {
			rel = path
		}
		rel = filepath.ToSlash(rel)

		if fp, changed := patchFileContent(rel, ext, string(raw), report); changed {
			patches = append(patches, fp)
		}
		return nil
	})
	if err != nil {
		return RemediationPlan{}, fmt.Errorf("walk repo %s: %w", repoRoot, err)
	}

	sort.Slice(patches, func(i, j int) bool {
		return patches[i].FilePath < patches[j].FilePath
	})

	plan := RemediationPlan{
		ServiceName: serviceName,
		TargetPQC:   TargetPQCHybrid,
		Patches:     patches,
		PRTitle:     fmt.Sprintf("chore(pqc): migrate %s to hybrid %s and remediate HNDL vulnerabilities", serviceName, TargetPQCHybrid),
	}
	plan.PRDescription = buildPRDescription(plan, report)
	return plan, nil
}

func patchFileContent(relPath, ext, content string, report RiskReport) (FilePatch, bool) {
	var (
		updated string
		ruleID  string
		title   string
		desc    string
	)

	switch ext {
	case ".conf":
		updated, ruleID, title, desc = patchNginxConfig(content)
	case ".go":
		updated, ruleID, title, desc = patchGoTLS(content)
	case ".java":
		updated, ruleID, title, desc = patchJavaCrypto(content)
	case ".py":
		updated, ruleID, title, desc = patchPythonCrypto(content)
	default:
		return FilePatch{}, false
	}

	if updated == content {
		return FilePatch{}, false
	}

	diff := BuildUnifiedDiff(relPath, content, updated)
	return FilePatch{
		RuleID:         ruleID,
		FilePath:       relPath,
		Title:          title,
		Description:    desc,
		RelatedBOMRefs: matchRelatedBOMRefs(relPath, report),
		UpdatedContent: updated,
		UnifiedDiff:    diff,
	}, true
}

func patchNginxConfig(content string) (string, string, string, string) {
	updated := content
	changed := false

	if reNginxProto.MatchString(updated) {
		next := reNginxProto.ReplaceAllString(updated, "${1}ssl_protocols TLSv1.3;")
		if next != updated {
			updated = next
			changed = true
		}
	}

	if reNginxCurve.MatchString(updated) {
		next := reNginxCurve.ReplaceAllString(updated, "${1}ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;")
		if next != updated {
			updated = next
			changed = true
		}
	} else if strings.Contains(updated, "ssl_protocols TLSv1.3;") {
		updated = reNginxProto.ReplaceAllString(
			updated,
			"${1}ssl_protocols TLSv1.3;\n${1}ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;",
		)
		changed = true
	}

	if reNginxCipher.MatchString(updated) {
		line := reNginxCipher.FindString(updated)
		upper := strings.ToUpper(line)
		if strings.Contains(upper, "DES") || strings.Contains(upper, "RC4") || strings.Contains(upper, "MD5") || strings.Contains(upper, "CBC") {
			updated = reNginxCipher.ReplaceAllString(
				updated,
				"${1}ssl_ciphers TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256;",
			)
			changed = true
		}
	}

	if !changed {
		return content, "", "", ""
	}
	return updated,
		"nginx-pqc-tls13",
		"Upgrade Nginx TLS to TLS 1.3 + hybrid X25519MLKEM768",
		"Enforces TLS 1.3, enables hybrid PQC key exchange (X25519MLKEM768), and removes legacy CBC/RC4/DES ciphers."
}

func patchGoTLS(content string) (string, string, string, string) {
	updated := content
	changed := false

	if reGoMinVer.MatchString(updated) {
		next := reGoMinVer.ReplaceAllString(updated, "${1}MinVersion: tls.VersionTLS13,")
		if next != updated {
			updated = next
			changed = true
		}
	}

	if strings.Contains(updated, "tls.Config") && !strings.Contains(updated, "X25519MLKEM768") {
		if reGoCurves.MatchString(updated) {
			updated = reGoCurves.ReplaceAllString(
				updated,
				"${1}CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256},",
			)
			changed = true
		} else if strings.Contains(updated, "MinVersion: tls.VersionTLS13,") {
			reMin13 := regexp.MustCompile(`(?m)^([ \t]*)MinVersion:\s*tls\.VersionTLS13,`)
			updated = reMin13.ReplaceAllString(
				updated,
				"${1}MinVersion: tls.VersionTLS13,\n${1}CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256},",
			)
			changed = true
		}
	}

	if !changed {
		return content, "", "", ""
	}
	return updated,
		"go-tls-pqc-hybrid",
		"Upgrade Go tls.Config to TLS 1.3 + X25519MLKEM768",
		"Sets MinVersion to tls.VersionTLS13 and configures hybrid PQC CurvePreferences (X25519MLKEM768)."
}

func patchJavaCrypto(content string) (string, string, string, string) {
	updated := reJavaCipher.ReplaceAllString(content, `Cipher.getInstance("AES/GCM/NoPadding")`)
	updated = reJavaCipherLiteral.ReplaceAllString(updated, `"AES/GCM/NoPadding"`)
	updated = reJavaDigest.ReplaceAllString(updated, `MessageDigest.getInstance("SHA-256")`)
	updated = reJavaKey1024.ReplaceAllString(updated, `.initialize(3072)`)
	if updated == content {
		return content, "", "", ""
	}
	return updated,
		"java-crypto-hardening",
		"Replace weak Java ciphers/hashes/RSA-1024",
		"Upgrades DES/3DES/RC4 to AES/GCM/NoPadding, MD5/SHA-1 to SHA-256, and 1024-bit keys to 3072-bit."
}

func patchPythonCrypto(content string) (string, string, string, string) {
	updated := rePyHashCall.ReplaceAllString(content, "hashlib.sha256(")
	updated = rePyHashNew.ReplaceAllString(updated, `hashlib.new(${1}sha256${1}`)
	updated = rePyKey1024.ReplaceAllString(updated, "key_size=3072")
	if updated == content {
		return content, "", "", ""
	}
	return updated,
		"python-crypto-hardening",
		"Replace weak Python hashes and 1024-bit RSA keys",
		"Upgrades hashlib.md5/sha1 to sha256 and raises RSA key_size from 1024 to 3072."
}

func matchRelatedBOMRefs(relPath string, report RiskReport) []string {
	var refs []string
	for _, f := range report.Findings {
		if !f.HNDLExposed && f.Severity != "critical" && f.Severity != "high" {
			continue
		}
		for _, loc := range f.Locations {
			if loc == relPath || strings.HasSuffix(relPath, loc) || strings.HasSuffix(loc, relPath) {
				refs = append(refs, f.BOMRef)
				break
			}
		}
	}
	sort.Strings(refs)
	return refs
}

func buildPRDescription(plan RemediationPlan, report RiskReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "## CryptoBOM-Guard Automated PQC & Crypto-Agility Remediation\n\n")
	fmt.Fprintf(&b, "- **Target Service:** `%s`\n", plan.ServiceName)
	fmt.Fprintf(&b, "- **Target PQC Baseline:** `%s`\n", plan.TargetPQC)
	if report.QuantumReadinessScore > 0 || len(report.Findings) > 0 {
		fmt.Fprintf(&b, "- **Current Quantum Readiness Score:** `%.1f / 100`\n", report.QuantumReadinessScore)
	}
	fmt.Fprintf(&b, "- **Files Patched:** `%d`\n\n", len(plan.Patches))

	if len(plan.Patches) > 0 {
		b.WriteString("### Patched Files\n\n")
		b.WriteString("| File | Rule | Summary |\n| :--- | :--- | :--- |\n")
		for _, p := range plan.Patches {
			fmt.Fprintf(&b, "| `%s` | `%s` | %s |\n", p.FilePath, p.RuleID, p.Title)
		}
		b.WriteString("\n")
	}

	hndlCount := 0
	for _, f := range report.Findings {
		if f.HNDLExposed {
			if hndlCount == 0 {
				b.WriteString("### Top Harvest-Now-Decrypt-Later (HNDL) Findings Addressed\n\n")
				b.WriteString("| Component | Tier | Mosca Urgency | Severity | Score |\n| :--- | :--- | :--- | :--- | :--- |\n")
			}
			if hndlCount < 8 {
				fmt.Fprintf(&b, "| `%s` | `%s` | `%+d yrs` | **%s** | `%d` |\n", f.Name, f.Tier, f.MoscaUrgencyYears, f.Severity, f.RiskScore)
			}
			hndlCount++
		}
	}

	return b.String()
}
