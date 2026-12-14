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
		{"Slack token", regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{16,}\b`)},
		{"Google API key", regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`)},
		{"GitLab token", regexp.MustCompile(`\bglpat-[A-Za-z0-9_-]{20,}\b`)},
		{"SendGrid API key", regexp.MustCompile(`\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b`)},
		{"HuggingFace token", regexp.MustCompile(`\bhf_[A-Za-z0-9]{30,}\b`)},
	}
	// Dedicated DB URL matcher capturing (user, password, host) so entropy/placeholders check STRICTLY the password
	// (handling `@` inside real passwords and NEVER false-blocking `postgres://postgres:postgres@localhost:5432`!).
	dbURLCredRe = regexp.MustCompile(`(?i)\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://([^:\s/@"'${}]*):([^\s"'${}]{8,})@([A-Za-z0-9._:-]+)`)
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
	headNorm := strings.ReplaceAll(string(headBytes), "\r\n", "\n")
	baseNorm := strings.ReplaceAll(string(baseBytes), "\r\n", "\n")
	return checkSecretsInternalWithAdded(relPath, headNorm, diffAddedLines(baseNorm, headNorm), checkSuppressions)
}

func checkSecretsInternalWithAdded(relPath, headNorm string, added map[int]string, checkSuppressions bool) []model.Finding {
	relPath = strings.ReplaceAll(filepath.ToSlash(relPath), `\`, "/")
	if headNorm == "" || len(added) == 0 || isSecretHardExcludedPath(relPath) {
		return nil
	}
	isSoftTestOrDoc := isSecretExcludedPath(relPath)
	hardBlock := !isSoftTestOrDoc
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
					HardBlocker: hardBlock,
					File:        relPath,
					Line:        ln,
					Message:     "Hardcoded PEM private key detected in added source code",
					FixHint:     "Remove the private key immediately and load credentials from environment/secrets manager.",
				})
				continue
			}
		}

		// 2. O(N) Aho-Corasick prefiltered 60+ Gitleaks-grade vendor rules + Base64 PEM probe!
		if ruleName, matched := scanLineVendorSecretsAC(line); matched {
			findings = append(findings, model.Finding{
				RuleID:      "RAW_SECRET_IN_CODE",
				Category:    "agent-sec",
				Severity:    model.SevBlocker,
				HardBlocker: hardBlock,
				File:        relPath,
				Line:        ln,
				Message:     fmt.Sprintf("Hardcoded %s detected in added code", ruleName),
				FixHint:     "Revoke/rotate this key and inject it via environment variable instead of committing it.",
			})
			continue
		}

		// Skip DB URL & generic secret & suppression checks on test/doc files to guarantee 0% FP on test suites/docs!
		if isSoftTestOrDoc {
			continue
		}

		// 2b. Database URL with high-entropy non-placeholder password against non-local host!
		dbMatched := false
		for _, m := range dbURLCredRe.FindAllStringSubmatch(line, -1) {
			if len(m) < 4 {
				continue
			}
			pass, host := m[2], m[3]
			if isLocalDevDBHost(host) || isDBPlaceholderPassword(pass) {
				continue
			}
			if shannonEntropy(pass) >= 3.4 && hasMixedCharClasses(pass) {
				findings = append(findings, model.Finding{
					RuleID:      "RAW_SECRET_IN_CODE",
					Category:    "agent-sec",
					Severity:    model.SevBlocker,
					HardBlocker: true,
					File:        relPath,
					Line:        ln,
					Message:     fmt.Sprintf("Hardcoded database credentials detected in URL targeting %q (password entropy %.2f)", host, shannonEntropy(pass)),
					FixHint:     "Remove hardcoded database credentials and inject DATABASE_URL via environment/secrets manager.",
				})
				dbMatched = true
				break
			}
		}

		// 2c. Generic hardcoded secret assignment -> STRICTLY AdvisoryOnly: true (never blocks or promotes!)
		if !dbMatched {
			if advMsg, ok := scanLineGenericSecretAdvisory(line); ok {
				findings = append(findings, model.Finding{
					RuleID:       "GENERIC_HARDCODED_SECRET",
					Category:     "agent-sec",
					Severity:     model.SevAdvisory,
					AdvisoryOnly: true,
					File:         relPath,
					Line:         ln,
					Message:      advMsg,
					FixHint:      "Move real credentials to environment/secrets manager, or ignore if this is a public non-secret identifier.",
				})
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

// isSecretHardExcludedPath fully excludes fixtures, testdata, evals, mocks, and example templates.
func isSecretHardExcludedPath(relPath string) bool {
	l := strings.ToLower(relPath)
	if strings.HasSuffix(l, ".example") || strings.HasSuffix(l, ".sample") || strings.HasSuffix(l, ".env.template") {
		return true
	}
	for _, seg := range []string{"testdata/", "fixtures/", "eval/", "mocks/"} {
		if strings.HasPrefix(l, seg) || strings.Contains(l, "/"+seg) {
			return true
		}
	}
	return false
}

// isSecretExcludedPath checks exact directory segment boundaries (`HasPrefix(l, seg) || Contains(l, "/"+seg)`)
// so `eval/` NEVER falsely excludes `internal/retrieval/`!
func isSecretExcludedPath(relPath string) bool {
	l := strings.ToLower(relPath)
	if astcore.IsTestFile(l) || astcore.IsTestHelperFile(l) ||
		strings.HasSuffix(l, ".md") || strings.HasSuffix(l, ".txt") ||
		strings.HasSuffix(l, ".example") || strings.HasSuffix(l, ".sample") ||
		strings.HasSuffix(l, ".env.template") {
		return true
	}
	for _, seg := range []string{"testdata/", "fixtures/", "eval/", "mocks/"} {
		if strings.HasPrefix(l, seg) || strings.Contains(l, "/"+seg) {
			return true
		}
	}
	return false
}

func isLocalDevDBHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if idx := strings.IndexByte(h, ':'); idx > 0 {
		h = h[:idx]
	}
	switch h {
	case "localhost", "127.0.0.1", "0.0.0.0", "::1", "db", "postgres", "postgresql", "mysql", "mariadb", "redis", "mongo", "mongodb", "rabbitmq", "amqp", "host.docker.internal":
		return true
	}
	for _, pre := range []string{"postgres-", "db-", "mysql-", "mariadb-", "redis-", "mongo-", "local-"} {
		if strings.HasPrefix(h, pre) {
			return true
		}
	}
	return strings.HasSuffix(h, ".local") || strings.HasSuffix(h, ".localhost") || strings.HasSuffix(h, ".example") || strings.HasSuffix(h, ".example.com")
}

func isDBPlaceholderPassword(pass string) bool {
	if strings.ContainsAny(pass, "<>%[]{}") || isPlaceholderSecret(pass) {
		return true
	}
	switch strings.ToLower(strings.TrimSpace(pass)) {
	case "password", "postgres", "postgresql", "changeme", "secret", "localdev", "development", "devpassword", "admin123", "root1234", "qwerty123":
		return true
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
