package verify

import (
	"fmt"
	"math"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/model"
)

var (
	secretTokenPatterns = []struct {
		name string
		re   *regexp.Regexp
	}{
		{"OpenAI/Anthropic API key", regexp.MustCompile(`\b(?:sk-proj-|sk-ant-)[A-Za-z0-9_-]{20,}(?:[A-Za-z0-9])`)},
		{"Stripe Live Secret Key", regexp.MustCompile(`\bsk_live_[A-Za-z0-9]{20,}\b`)},
		{"Secret API key (sk-*)", regexp.MustCompile(`\bsk-[A-Za-z0-9]{32,}\b`)},
		{"GitHub token", regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{59,})\b`)},
		{"AWS Access Key ID", regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`)},
	}
	pemHeaderRe = regexp.MustCompile(`-----BEGIN (?:ENCRYPTED |RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----`)
	pemBodyRe   = regexp.MustCompile(`[A-Za-z0-9+/=]{32,}`)

	// Dedicated suppression detector (deliberately EXCLUDES `loup:allow` and `@ts-expect-error`!)
	rawSuppressionRe = regexp.MustCompile(`(?i)(//\s*nolint\b|//\s*@ts-ignore\b|//\s*eslint-disable(?:-next-line|-line)?\b|#\s*type:\s*ignore\b|#\s*noqa\b|#\[allow\([^\]]+\)\])`)
)

// CheckSecretsOnly runs ONLY RAW_SECRET_IN_CODE (HardBlocker), usable even on exclude_paths files!
func CheckSecretsOnly(relPath string, baseBytes, headBytes []byte) []model.Finding {
	return checkSecretsInternal(relPath, baseBytes, headBytes, false)
}

// CheckSecretsAndSuppressionSpike runs diff-delta checks on newly added production lines:
// - RAW_SECRET_IN_CODE (HardBlocker): strict prefixes + Shannon entropy >= 3.8 + mixed classes, skipping tests/fixtures/md/placeholders.
// - SUPPRESSION_SPIKE (Advisory, promotes in strict): >= 2 newly added unjustified suppressions in a non-test file.
func CheckSecretsAndSuppressionSpike(relPath string, baseBytes, headBytes []byte) []model.Finding {
	return checkSecretsInternal(relPath, baseBytes, headBytes, true)
}

func checkSecretsInternal(relPath string, baseBytes, headBytes []byte, checkSuppressions bool) []model.Finding {
	relPath = strings.ReplaceAll(filepath.ToSlash(relPath), `\`, "/")
	if len(headBytes) == 0 || isSecretExcludedPath(relPath) {
		return nil
	}

	headNorm := strings.ReplaceAll(string(headBytes), "\r\n", "\n")
	baseNorm := strings.ReplaceAll(string(baseBytes), "\r\n", "\n")
	added := diffAddedLines(baseNorm, headNorm)
	if len(added) == 0 {
		return nil
	}
	lines := strings.Split(headNorm, "\n")

	var findings []model.Finding
	unjustifiedSuppressions := 0
	firstSuppLine := 0

	for i, line := range lines {
		ln := i + 1
		if _, ok := added[ln]; !ok {
			continue
		}

		// 1. PEM private key with >= 1 base64 body line (handles both multi-line AND single-line `\n`-escaped/quoted PEMs!)
		if loc := pemHeaderRe.FindStringIndex(line); loc != nil {
			afterHeader := line[loc[1]:]
			hasSameLineBody := strings.Contains(afterHeader, `\n`) && pemBodyRe.MatchString(afterHeader)
			hasNextLineBody := false
			if i+1 < len(lines) {
				cleanedNext := strings.Trim(strings.TrimSpace(lines[i+1]), "\"'`+,;\\")
				hasNextLineBody = len(cleanedNext) >= 32 && pemBodyRe.MatchString(cleanedNext)
			}
			if hasSameLineBody || hasNextLineBody {
				findings = append(findings, model.Finding{
					RuleID:      "RAW_SECRET_IN_CODE",
					Category:    "agent-sec",
					Severity:    model.SevBlocker,
					HardBlocker: true,
					File:        relPath,
					Line:        ln,
					Message:     "Hardcoded PEM private key detected in added source code",
					FixHint:     "Remove the private key immediately and load credentials from environment/secrets manager.",
				})
			}
		}

		// 2. High-entropy secret prefixes (Shannon entropy >= 3.8 + mixed character classes + not placeholder)
		for _, sp := range secretTokenPatterns {
			for _, tok := range sp.re.FindAllString(line, -1) {
				if isPlaceholderSecret(tok) {
					continue
				}
				if shannonEntropy(tok) >= 3.8 && hasMixedCharClasses(tok) {
					findings = append(findings, model.Finding{
						RuleID:      "RAW_SECRET_IN_CODE",
						Category:    "agent-sec",
						Severity:    model.SevBlocker,
						HardBlocker: true,
						File:        relPath,
						Line:        ln,
						Message:     fmt.Sprintf("Hardcoded %s detected in added code (entropy %.2f)", sp.name, shannonEntropy(tok)),
						FixHint:     "Revoke/rotate this key and inject it via environment variable instead of committing it.",
					})
					break
				}
			}
		}

		// 3. Unjustified suppression spike on production files (skips tests, loup:allow, @ts-expect-error)
		if checkSuppressions && !astcore.IsTestFile(relPath) && !astcore.IsTestHelperFile(relPath) && !isDocOrConfigPath(relPath) {
			if rawSuppressionRe.MatchString(line) && !strings.Contains(line, "loup:allow") && !strings.Contains(line, "@ts-expect-error") {
				prevLine := ""
				if i > 0 {
					prevLine = lines[i-1]
				}
				if !hasSuppressionJustification(line, prevLine) {
					unjustifiedSuppressions++
					if firstSuppLine == 0 {
						firstSuppLine = ln
					}
				}
			}
		}
	}

	if checkSuppressions && unjustifiedSuppressions >= 2 {
		findings = append(findings, model.Finding{
			RuleID:   "SUPPRESSION_SPIKE",
			Category: "prod-integrity",
			Severity: model.SevAdvisory,
			File:     relPath,
			Line:     firstSuppLine,
			Message:  fmt.Sprintf("Added %d unjustified linter/type suppressions in %s", unjustifiedSuppressions, relPath),
			FixHint:  "Fix the underlying diagnostic or add a concise justification comment on the same or preceding line.",
		})
	}
	return findings
}

// isSecretExcludedPath checks exact directory segment boundaries (`HasPrefix(l, seg) || Contains(l, "/"+seg)`)
// so `eval/` NEVER falsely excludes `internal/retrieval/`!
func isSecretExcludedPath(relPath string) bool {
	l := strings.ToLower(relPath)
	if astcore.IsTestFile(l) || astcore.IsTestHelperFile(l) || strings.HasSuffix(l, ".md") || strings.HasSuffix(l, ".txt") {
		return true
	}
	for _, seg := range []string{"testdata/", "fixtures/", "eval/", "mocks/"} {
		if strings.HasPrefix(l, seg) || strings.Contains(l, "/"+seg) {
			return true
		}
	}
	return false
}

func isPlaceholderSecret(tok string) bool {
	l := strings.ToLower(tok)
	for _, marker := range []string{"example", "dummy", "fake", "placeholder", "your_", "xxxx", "000000", "123456", "testkey"} {
		if strings.Contains(l, marker) {
			return true
		}
	}
	return false
}

func shannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	freq := make(map[byte]int, 32)
	for i := 0; i < len(s); i++ {
		freq[s[i]]++
	}
	n := float64(len(s))
	var ent float64
	for _, c := range freq {
		p := float64(c) / n
		ent -= p * math.Log2(p)
	}
	return ent
}

func hasMixedCharClasses(s string) bool {
	var lower, upper, digit bool
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z':
			lower = true
		case c >= 'A' && c <= 'Z':
			upper = true
		case c >= '0' && c <= '9':
			digit = true
		}
	}
	classes := 0
	if lower {
		classes++
	}
	if upper {
		classes++
	}
	if digit {
		classes++
	}
	return classes >= 2
}

func hasSuppressionJustification(line, prevLine string) bool {
	loc := rawSuppressionRe.FindStringIndex(line)
	if loc != nil {
		tail := strings.TrimSpace(line[loc[1]:])
		tail = strings.TrimLeft(tail, ":-/ ")
		if len(tail) >= 8 {
			return true
		}
	}
	pt := strings.TrimSpace(prevLine)
	if (strings.HasPrefix(pt, "//") || strings.HasPrefix(pt, "#")) && len(pt) >= 12 && !rawSuppressionRe.MatchString(pt) {
		return true
	}
	return false
}
