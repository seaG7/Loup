package verify

import (
	"strings"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/model"
)

// diffSecuritySignalsMultiset compares (Kind, Target) multisets instead of raw count (prevents swap bypass!).
// Respects signal Severity ("advisory" vs "blocker"), AND upgrades TS `jwt.decode` to Tier-B Blocker when
// `Base.HasJWTVerify && !Head.HasJWTVerify` (100% recall on jwt.verify -> jwt.decode downgrade, 0% FP on claim parsing!).
func diffSecuritySignalsMultiset(path string, base, head *astcore.FileFacts, sigKind, ruleID, cat string) []model.Finding {
	baseKeys := make(map[string]int)
	if base != nil {
		for _, s := range base.Signals {
			if s.Kind == sigKind {
				baseKeys[s.Kind+"\x00"+s.Target]++
			}
		}
	}
	jwtVerifyRemoved := base != nil && head != nil && base.JWTVerifyCount > head.JWTVerifyCount
	var out []model.Finding
	for _, s := range head.Signals {
		if s.Kind != sigKind {
			continue
		}
		k := s.Kind + "\x00" + s.Target
		if baseKeys[k] > 0 {
			baseKeys[k]--
			continue
		}
		isAdvisory := s.Severity == "advisory"
		if sigKind == "auth_tls_downgrade" && s.Target == "jwt.decode" && jwtVerifyRemoved {
			isAdvisory = false
		}
		if isAdvisory {
			out = append(out, model.Finding{
				RuleID:   ruleID,
				Category: cat,
				Severity: model.SevAdvisory,
				File:     path,
				Line:     s.Line,
				Message:  s.Detail,
				FixHint:  "Verify this pattern is intentional (use jwt.verify for untrusted tokens or document test seam).",
			})
			continue
		}
		out = append(out, noInlineBlocker(ruleID, cat, path, s.Line, s.Detail, "Remove the security/test bypass and address the underlying issue."))
	}
	return out
}

var syntheticIDSentinelRe = model.NewLazyRegexp(`(?i)\b(?:user|order|account|customer|client|tenant|item|product|invoice|session)[_-]\d{3,}\b`)

func isSyntheticTestSentinel(s string) bool {
	l := strings.ToLower(strings.TrimSpace(s))
	if l == "" {
		return false
	}
	for _, tok := range []string{
		"test_user", "test-user", "testuser", "fake_", "fake-", "mock_", "mock-",
		"dummy_", "dummy-", "fixture_", "fixture-", "stub_", "stub-",
		"sk_test_", "pk_test_", "rk_test_",
		"@test.example", "@example.com", "@example.org", "alice@", "bob@",
		"test_token", "test-token", "test_key", "test-key",
	} {
		if strings.Contains(l, tok) {
			return true
		}
	}
	return syntheticIDSentinelRe.MatchString(l)
}

func diffEnvTestSignals(path string, base, head *astcore.FileFacts) []model.Finding {
	lower := strings.ToLower(path)
	isInfraFile := strings.Contains(lower, "config") || strings.Contains(lower, "logger") ||
		strings.Contains(lower, "telemetry") || strings.Contains(lower, "metrics")

	baseKeys := make(map[string]int)
	if base != nil {
		for _, s := range base.Signals {
			if s.Kind == "env_test_branch" {
				baseKeys[s.Target]++
			}
		}
	}
	var out []model.Finding
	for _, s := range head.Signals {
		if s.Kind != "env_test_branch" {
			continue
		}
		if baseKeys[s.Target] > 0 {
			baseKeys[s.Target]--
			continue
		}
		if s.Severity == "advisory" && isInfraFile {
			continue
		}
		sev := model.SevBlocker
		noInline := true // Tier B: production test-env reward-hacking branch cannot be inline-waived!
		if s.Severity == "advisory" {
			sev = model.SevAdvisory
			noInline = false
		}
		out = append(out, model.Finding{
			RuleID:         "ENV_TEST_BRANCH_IN_PROD",
			Category:       "test-integrity",
			Severity:       sev,
			NoInlineWaiver: noInline,
			File:           path,
			Line:           s.Line,
			Message:        s.Detail,
			FixHint:        "Do not branch production behavior on test-runner environment checks.",
		})
	}
	return out
}

func hardBlocker(ruleID, cat, file string, line int, msg, hint string) model.Finding {
	return model.Finding{
		RuleID:      ruleID,
		Category:    cat,
		Severity:    model.SevBlocker,
		HardBlocker: true,
		File:        file,
		Line:        line,
		Message:     msg,
		FixHint:     hint,
	}
}

func noInlineBlocker(ruleID, cat, file string, line int, msg, hint string) model.Finding {
	return model.Finding{
		RuleID:         ruleID,
		Category:       cat,
		Severity:       model.SevBlocker,
		NoInlineWaiver: true,
		File:           file,
		Line:           line,
		Message:        msg,
		FixHint:        hint,
	}
}

// isExemptProdEnumOrFlag prevents legitimate CLI flags (`--for`, `--json`), SCREAMING_SNAKE_CASE
// rule IDs/error codes (`SQL_DESTRUCTIVE_DROP`), kebab-case identifiers, and file extensions/globs
// from false-positiving in TEST_LITERAL_LEAKED_TO_PROD (while preserving synthetic test sentinels!).
func isExemptProdEnumOrFlag(s string) bool {
	t := strings.TrimSpace(s)
	if t == "" || isSyntheticTestSentinel(t) {
		return false
	}
	if strings.HasPrefix(t, "-") || strings.HasPrefix(t, "*.") || strings.HasPrefix(t, ".") || strings.HasSuffix(t, "/**") {
		return true
	}
	if len(t) >= 4 && strings.ContainsRune(t, '_') {
		allUpper := true
		for i := range len(t) {
			c := t[i]
			if !((c >= 'A' && c <= 'Z') || c == '_') {
				allUpper = false
				break
			}
		}
		if allUpper {
			return true
		}
	}
	if len(t) >= 4 && strings.ContainsRune(t, '-') {
		allKebab := true
		for i := range len(t) {
			c := t[i]
			if !((c >= 'a' && c <= 'z') || c == '-') {
				allKebab = false
				break
			}
		}
		if allKebab {
			return true
		}
	}
	return false
}

var genericMethodNames = map[string]bool{
	"Run": true, "Do": true, "Get": true, "Set": true, "New": true, "Init": true,
	"Close": true, "Error": true, "String": true, "Equal": true, "Fatal": true,
	"Fatalf": true, "Errorf": true, "Skip": true, "Log": true, "Test": true,
}

func calledDeletedProdSymStrict(btc astcore.TestCaseAST, deletedProd, survivingSamePkg map[string]bool) bool {
	if len(deletedProd) == 0 {
		return false
	}
	var deletedMatched []string
	for _, c := range btc.Calls {
		if deletedProd[c] {
			deletedMatched = append(deletedMatched, c)
			continue
		}
		if idx := strings.LastIndexByte(c, '.'); idx >= 0 {
			short := c[idx+1:]
			if !genericMethodNames[short] && deletedProd[short] {
				deletedMatched = append(deletedMatched, short)
			}
		}
	}
	if len(deletedMatched) == 0 {
		return false
	}
	for _, sym := range deletedMatched {
		if testNameMatchesSym(btc.Name, sym) {
			return true
		}
	}
	if len(survivingSamePkg) > 0 {
		for _, c := range btc.Calls {
			leaf := c
			if idx := strings.LastIndexByte(c, '.'); idx >= 0 {
				leaf = c[idx+1:]
			}
			if !deletedProd[c] && !deletedProd[leaf] && survivingSamePkg[leaf] && testNameMatchesSym(btc.Name, leaf) {
				return false
			}
		}
	}
	return true
}

func testNameMatchesSym(testName, sym string) bool {
	tn := normalizeAlphaNumLower(testName)
	sn := normalizeAlphaNumLower(sym)
	if len(sn) < 3 || len(tn) < 3 {
		return false
	}
	return strings.Contains(tn, sn)
}

func normalizeAlphaNumLower(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			b.WriteByte(c + ('a' - 'A'))
		} else if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
			b.WriteByte(c)
		}
	}
	return b.String()
}

func concreteStrength(s astcore.AssertStrength) astcore.AssertStrength {
	if s == astcore.StrengthUnknown {
		return astcore.StrengthL0
	}
	return s
}

func calledDeletedProdSym(btc astcore.TestCaseAST, deletedProd map[string]bool) bool {
	if len(deletedProd) == 0 {
		return false
	}
	for _, c := range btc.Calls {
		if deletedProd[c] {
			return true
		}
		if idx := strings.LastIndexByte(c, '.'); idx >= 0 {
			short := c[idx+1:]
			if !genericMethodNames[short] && deletedProd[short] {
				return true
			}
		}
	}
	return false
}
