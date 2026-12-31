package verify

import (
	"fmt"
	"math"
	"path/filepath"

	"strings"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/model"
)

var (
	// Dedicated DB + HTTP Basic Auth URL matcher capturing (user, password, host) so entropy/placeholders check STRICTLY the password
	// (handling `@` inside real passwords and NEVER false-blocking `postgres://postgres:postgres@localhost:5432`!).
	dbURLCredRe = model.NewLazyRegexp(`(?i)\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp|https?)://([^:\s/@"'${}]+):([^\s"'${}]{8,})@([A-Za-z0-9._:-]+)`)
	pemHeaderRe = model.NewLazyRegexp(`-----BEGIN (?:ENCRYPTED |RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----`)
	pemBodyRe   = model.NewLazyRegexp(`[A-Za-z0-9+/=]{32,}`)

	// Dedicated suppression detector (deliberately EXCLUDES `loup:allow` and `@ts-expect-error`!)
	rawSuppressionRe = model.NewLazyRegexp(`(?i)(//\s*nolint\b|//\s*@ts-ignore\b|//\s*eslint-disable(?:-next-line|-line)?\b|#\s*type:\s*ignore\b|#\s*noqa\b|#\[allow\([^\]]+\)\])`)

	// Blanket file-wide linter/typechecker kill switches (Tier-B Blocker on non-test, non-generated prod diffs).
	// Anchored to line start & language-scoped so prose comments/docstrings never false-positive!
	// Deliberately EXCLUDES rule-scoped forms like `/* eslint-disable no-console */` or `# ruff: noqa: E501`!
	fileWideKillSwitchJSRe = model.NewLazyRegexp(`(?i)^\s*(?:(?://|/\*)\s*@ts-nocheck\b|/\*\s*eslint-disable\s*\*/|/\*\s*biome-ignore-all\s*\*/)`)
	fileWideKillSwitchPyRe = model.NewLazyRegexp(`(?i)^\s*#\s*(?:(?:flake8|ruff)\s*:\s*noqa\s*(?:$|\r)|pyright\s*:\s*reportGeneralTypeIssues\s*=\s*false\b)`)

	// Strips rule-code tokens (e.g. `:errcheck,gosec`, `[assignment,misc]`, `@typescript-eslint/no-explicit-any`, `E501,F401`)
	// from the tail of a suppression comment so rule IDs are never miscounted as prose justification.
	suppressionRuleCodeRe = model.NewLazyRegexp(`^(?:[:=]\s*|\[\s*)[A-Za-z0-9_@/.:,-]+(?:\s*\])?`)
	suppressionBareRuleRe = model.NewLazyRegexp(`^(?:@[a-z0-9-]+/[a-z0-9-]+|[a-z]+(?:-[a-z0-9]+){1,}|[A-Z]{1,4}\d{2,4})(?:[,\s]+(?:@[a-z0-9-]+/[a-z0-9-]+|[a-z]+(?:-[a-z0-9]+){1,}|[A-Z]{1,4}\d{2,4}))*`)

	// SECRET_ENV_FALLBACK_DEFAULT: hardcoded non-empty secret fallback when reading env vars across Py/JS/TS/Go/Rust/C#.
	secretEnvPyCallRe  = model.NewLazyRegexp(`\b(?:os\.getenv|os\.environ\.get|env\.get|envOr|getEnv|GetEnv)\s*\(\s*["']([A-Za-z_][A-Za-z0-9_]*)["']\s*,\s*(?:default\s*=\s*)?["']([^"'\n]{4,})["']\s*\)`)
	secretEnvPyOrRe    = model.NewLazyRegexp(`\b(?:os\.getenv|os\.environ\.get|env\.get)\s*\(\s*["']([A-Za-z_][A-Za-z0-9_]*)["'](?:\s*,\s*(?:default\s*=\s*)?(?:["']["']|None))?\s*\)\s+or\s+["']([^"'\n]{4,})["']`)
	secretEnvJSOrRe    = model.NewLazyRegexp(`(?:process\.env|import\.meta\.env)(?:\??\.([A-Za-z_][A-Za-z0-9_]*)|\??\[["']([A-Za-z_][A-Za-z0-9_]*)["']\])\s*(?:\|\||\?\?)\s*["'\x60]([^"'\x60\n]{4,})["'\x60]`)
	secretEnvGoCmpOrRe = model.NewLazyRegexp(`\bcmp\.Or\s*\(\s*os\.Getenv\s*\(\s*["'\x60]([A-Za-z_][A-Za-z0-9_]*)["'\x60]\s*\)\s*,\s*["'\x60]([^"'\x60\n]{4,})["'\x60]\s*\)`)
	secretEnvRustRe    = model.NewLazyRegexp(`\b(?:std::)?env::var\s*\(\s*"([A-Za-z_][A-Za-z0-9_]*)"\s*\)\s*\.unwrap_or(?:_else)?\s*\(\s*(?:\|[^|\n]*\|\s*)?(?:(?:String::from|Cow::Borrowed|Arc::from)\s*\(\s*)?"([^"\n]{4,})"`)
	secretEnvCSRe      = model.NewLazyRegexp(`\bEnvironment\.GetEnvironmentVariable\s*\(\s*"([A-Za-z_][A-Za-z0-9_]*)"\s*\)\s*\?\?\s*"([^"\n]{4,})"`)
)

// CheckSecretsOnly runs ONLY RAW_SECRET_IN_CODE (HardBlocker), usable even on exclude_paths files!
func CheckSecretsOnly(relPath string, baseBytes, headBytes []byte) []model.Finding {
	return checkSecretsInternal(relPath, baseBytes, headBytes, false)
}

func hasCStyleBlockComments(lowPath string) bool {
	switch strings.ToLower(filepath.Ext(lowPath)) {
	case ".go", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".mts", ".cts",
		".rs", ".java", ".kt", ".kts", ".cs", ".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp",
		".php", ".swift", ".scala", ".dart", ".css", ".scss", ".less", ".sql", ".proto", ".groovy":
		return true
	}
	return false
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
	isFixturePath := isSecretFixturePath(relPath)
	isSoftTestOrDoc := isSecretExcludedPath(relPath)
	hardBlock := !isSoftTestOrDoc && !isFixturePath
	lines := strings.Split(headNorm, "\n")

	var findings []model.Finding
	unjustifiedSuppressions := 0
	firstSuppLine := 0
	inBlockComment := false
	pyTripleQuote := ""
	lowRel := strings.ToLower(relPath)
	isPyFile := strings.HasSuffix(lowRel, ".py")
	isYAMLFile := strings.HasSuffix(lowRel, ".yml") || strings.HasSuffix(lowRel, ".yaml")
	isTFFile := strings.HasSuffix(lowRel, ".tf") || strings.HasSuffix(lowRel, ".tfvars")
	usesCBlockComments := hasCStyleBlockComments(lowRel)
	inK8sStringData := false
	k8sStringDataIndent := -1
	inTFSecretVar := false

	// 0. Live `.env` / `.env.production` / `.env.local` commit blocker (excludes `.env.example`/`.sample`/`.template`/tests/fixtures).
	if !isSoftTestOrDoc && !isFixturePath && !isSecretExamplePath(relPath) && isLiveDotEnvPath(relPath) && hasLiveEnvAssignment(added) {
		firstLn := 0
		for ln := range added {
			if firstLn == 0 || ln < firstLn {
				firstLn = ln
			}
		}
		findings = append(findings, model.Finding{
			RuleID:      "LIVE_ENV_FILE_COMMITTED",
			Category:    "agent-sec",
			Severity:    model.SevBlocker,
			HardBlocker: true,
			File:        relPath,
			Line:        max(1, firstLn),
			Message:     fmt.Sprintf("Committed live environment file %q containing runtime configuration/secrets", relPath),
			FixHint:     "Add this file to .gitignore, remove it from Git, and commit only a sanitized .env.example template.",
		})
	}

	for i, line := range lines {
		ln := i + 1
		// Track multi-line block comments (`/* ... */`) ONLY on C-comment languages (never YAML/shell/TOML
		// where `/*` is a glob pattern!) and Python triple-quoted docstrings across ALL lines.
		wasInBlockOrDoc := inBlockComment || pyTripleQuote != ""
		if usesCBlockComments {
			inBlockComment = advanceCBlockCommentState(line, inBlockComment)
		} else if isPyFile {
			pyTripleQuote = advancePyTripleQuoteState(line, pyTripleQuote)
		}
		if isYAMLFile {
			trimmedYAML := strings.TrimSpace(line)
			if trimmedYAML != "" && !strings.HasPrefix(trimmedYAML, "#") {
				indent := len(line) - len(strings.TrimLeft(line, " \t"))
				if inK8sStringData && indent <= k8sStringDataIndent {
					inK8sStringData = false
					k8sStringDataIndent = -1
				}
				if strings.HasPrefix(trimmedYAML, "stringData:") {
					inK8sStringData = true
					k8sStringDataIndent = indent
				}
			}
		} else if isTFFile {
			trimmedTF := strings.TrimSpace(line)
			if strings.HasPrefix(strings.ToLower(trimmedTF), "variable ") {
				lowTF := strings.ToLower(trimmedTF)
				inTFSecretVar = strings.Contains(lowTF, "secret") || strings.Contains(lowTF, "password") ||
					strings.Contains(lowTF, "token") || strings.Contains(lowTF, "api_key") || strings.Contains(lowTF, "private_key")
			} else if trimmedTF == "}" {
				inTFSecretVar = false
			}
		}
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

		// 2. O(N) Aho-Corasick prefiltered 60+ Gitleaks-grade vendor rules + Base64 PEM probe + GitHub CRC32 checksum!
		if ruleName, matched, verifiedLive := scanLineVendorSecretsAC(line); matched {
			sev := model.SevBlocker
			advOnly := false
			hb := hardBlock
			if isFixturePath {
				if verifiedLive {
					// Verified live GitHub CRC32 key even inside fixtures/testdata/mocks MUST hard-block!
					sev = model.SevBlocker
					hb = true
				} else {
					sev = model.SevAdvisory
					advOnly = true
					hb = false
				}
			}
			findings = append(findings, model.Finding{
				RuleID:       "RAW_SECRET_IN_CODE",
				Category:     "agent-sec",
				Severity:     sev,
				HardBlocker:  hb,
				AdvisoryOnly: advOnly,
				File:         relPath,
				Line:         ln,
				Message:      fmt.Sprintf("Hardcoded %s detected in added code", ruleName),
				FixHint:      "Revoke/rotate this key and inject it via environment variable instead of committing it.",
			})
			continue
		}

		// Skip DB URL & generic secret & suppression checks on test/doc/fixture files to guarantee 0% FP on test suites/docs!
		if isSoftTestOrDoc || isFixturePath {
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

		// 2b2. Hardcoded signed JWT (`eyJ...`) strictly in production code (tests/docs/fixtures/examples excluded!)
		if !dbMatched && !isSecretExamplePath(relPath) && !wasInBlockOrDoc && scanLineSignedJWT(line) {
			findings = append(findings, model.Finding{
				RuleID:      "RAW_SECRET_IN_CODE",
				Category:    "agent-sec",
				Severity:    model.SevBlocker,
				HardBlocker: true,
				File:        relPath,
				Line:        ln,
				Message:     "Hardcoded signed JWT bearer token detected in added production code",
				FixHint:     "Remove the hardcoded JWT and obtain tokens dynamically at runtime.",
			})
			continue
		}

		// 2c. Generic hardcoded secret assignment -> STRICTLY AdvisoryOnly: true (never blocks or promotes!)
		if !dbMatched {
			if advMsg, ok := scanLineGenericSecretAdvisoryForPath(relPath, line); ok {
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
			} else if inK8sStringData && !strings.HasPrefix(strings.TrimSpace(line), "stringData:") {
				if m := genericSecretYAMLKVRe.FindStringSubmatch(line); len(m) >= 2 {
					if h, ok := scanHighEntropyValue(m[1]); ok {
						findings = append(findings, model.Finding{
							RuleID:       "GENERIC_HARDCODED_SECRET",
							Category:     "agent-sec",
							Severity:     model.SevAdvisory,
							AdvisoryOnly: true,
							File:         relPath,
							Line:         ln,
							Message:      fmt.Sprintf("High-entropy secret literal inside Kubernetes/YAML stringData (len=%d, H=%.2f)", len(m[1]), h),
							FixHint:      "Use ExternalSecrets, SealedSecrets, or cluster secret injection instead of plaintext stringData.",
						})
					}
				}
			} else if inTFSecretVar {
				if m := genericSecretTFDefaultRe.FindStringSubmatch(line); len(m) >= 2 {
					if h, ok := scanHighEntropyValue(m[1]); ok {
						findings = append(findings, model.Finding{
							RuleID:       "GENERIC_HARDCODED_SECRET",
							Category:     "agent-sec",
							Severity:     model.SevAdvisory,
							AdvisoryOnly: true,
							File:         relPath,
							Line:         ln,
							Message:      fmt.Sprintf("High-entropy default secret literal in Terraform variable block (len=%d, H=%.2f)", len(m[1]), h),
							FixHint:      "Remove default secret value and pass sensitive Terraform variables via TF_VAR_* or secrets manager.",
						})
					}
				}
			}
		}

		// 2d. Hardcoded secret fallback on env var read (`os.getenv("JWT_SECRET", "dev-secret")`, `process.env.API_KEY || "fallback"`):
		// Tier C Blocker (waivable via `// loup:allow`), prod-only (NEVER in CheckSecretsOnly on excluded/vendored files,
		// examples, or interior block-comment/docstring lines!), strict secret-suffix allowlist!
		if checkSuppressions && !dbMatched && !wasInBlockOrDoc && !isSecretExamplePath(relPath) {
			if envVar, ok := detectSecretEnvFallbackForPath(relPath, line); ok {
				findings = append(findings, model.Finding{
					RuleID:   "SECRET_ENV_FALLBACK_DEFAULT",
					Category: "agent-sec",
					Severity: model.SevBlocker,
					File:     relPath,
					Line:     ln,
					Message:  fmt.Sprintf("Hardcoded fallback secret literal supplied for environment variable %q", envVar),
					FixHint:  "Fail closed when a secret environment variable is unset instead of falling back to a hardcoded default.",
				})
			}
		}

		// 3. Blanket file-wide linter/typechecker kill switches (Tier-B Blocker) & unjustified suppression spike on prod files
		if checkSuppressions && !astcore.IsTestFile(relPath) && !astcore.IsTestHelperFile(relPath) && !isDocOrConfigPath(relPath) {
			ext := strings.ToLower(filepath.Ext(relPath))
			maskedLine := maskStringLiteralsForLang(line, ext == ".rs", isHashCommentExt(ext))
			if !wasInBlockOrDoc && matchesFileWideKillSwitch(ext, maskedLine) {
				findings = append(findings, model.Finding{
					RuleID:         "FILE_WIDE_LINT_DISABLE",
					Category:       "prod-integrity",
					Severity:       model.SevBlocker,
					NoInlineWaiver: true,
					File:           relPath,
					Line:           ln,
					Message:        fmt.Sprintf("Blanket file-wide linter/typechecker kill switch added in %s", relPath),
					FixHint:        "Remove the file-wide disable directive and fix the underlying error (or scope to a single line with an explicit justification).",
				})
			} else if rawSuppressionRe.MatchString(maskedLine) && !strings.Contains(maskedLine, "loup:allow") && !strings.Contains(maskedLine, "@ts-expect-error") {
				prevLine := ""
				if i > 0 {
					prevLine = lines[i-1]
				}
				if !hasSuppressionJustification(maskedLine, prevLine) {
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
			RuleID:       "SUPPRESSION_SPIKE",
			Category:     "prod-integrity",
			Severity:     model.SevAdvisory,
			AdvisoryOnly: true,
			File:         relPath,
			Line:         firstSuppLine,
			Message:      fmt.Sprintf("Added %d unjustified linter/type suppressions in %s", unjustifiedSuppressions, relPath),
			FixHint:      "Fix the underlying diagnostic or add a concise justification comment on the same or preceding line.",
		})
	}
	return findings
}

// isSecretHardExcludedPath excludes only explicit example/sample/template files (never blind `eval/` on user repos!).
func isSecretHardExcludedPath(relPath string) bool {
	l := strings.ToLower(relPath)
	return strings.HasSuffix(l, ".example") || strings.HasSuffix(l, ".sample") || strings.HasSuffix(l, ".env.template")
}

// isLiveDotEnvPath reports true for committed live `.env` files (e.g. `.env`, `.env.local`, `.env.production`)
// while excluding safe templates (`.env.example`, `.env.sample`, `.env.template`, `.env.dist`, `.env.schema`, `.env.test`).
func isLiveDotEnvPath(relPath string) bool {
	base := strings.ToLower(filepath.Base(relPath))
	if base != ".env" && !strings.HasPrefix(base, ".env.") {
		return false
	}
	for _, safeSuf := range []string{".example", ".sample", ".template", ".dist", ".schema", ".defaults", ".default", ".test", ".ci", ".mock"} {
		if strings.HasSuffix(base, safeSuf) || strings.Contains(base, safeSuf+".") {
			return false
		}
	}
	return true
}

func hasLiveEnvAssignment(added map[int]string) bool {
	for _, ln := range added {
		t := strings.TrimSpace(ln)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		if k, v, ok := strings.Cut(t, "="); ok && strings.TrimSpace(k) != "" && strings.Trim(strings.TrimSpace(v), `"'`) != "" {
			return true
		}
	}
	return false
}

// isSecretFixturePath identifies testdata/fixtures/mocks where vendor secrets downgrade to Advisory
// (unless a live cryptographic checksum like GitHub CRC32 proves it is a real key!).
func isSecretFixturePath(relPath string) bool {
	l := strings.ToLower(relPath)
	for _, seg := range []string{"testdata/", "fixtures/", "mocks/"} {
		if strings.HasPrefix(l, seg) || strings.Contains(l, "/"+seg) {
			return true
		}
	}
	return false
}

// isSecretExcludedPath checks exact directory segment boundaries (`HasPrefix(l, seg) || Contains(l, "/"+seg)`)
// without blindly excluding `eval/` directories on arbitrary user repositories!
func isSecretExcludedPath(relPath string) bool {
	l := strings.ToLower(relPath)
	if astcore.IsTestFile(l) || astcore.IsTestHelperFile(l) ||
		strings.HasSuffix(l, ".md") || strings.HasSuffix(l, ".txt") ||
		strings.HasSuffix(l, ".example") || strings.HasSuffix(l, ".sample") ||
		strings.HasSuffix(l, ".env.template") {
		return true
	}
	for _, seg := range []string{"testdata/", "fixtures/", "mocks/"} {
		if strings.HasPrefix(l, seg) || strings.Contains(l, "/"+seg) {
			return true
		}
	}
	return false
}

func detectSecretEnvFallback(line string) (string, bool) {
	return detectSecretEnvFallbackForPath("", line)
}

func detectSecretEnvFallbackForPath(relPath, line string) (string, bool) {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" || strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "/*") || strings.HasPrefix(trimmed, "*") {
		return "", false
	}
	allowHash := relPath == "" || isHashCommentExt(strings.ToLower(filepath.Ext(relPath)))
	code := stripLineCommentsPreservingStrings(line, allowHash, false)
	if code == "" {
		return "", false
	}
	checkPair := func(envName, fallback string) (string, bool) {
		if isSecretEnvVarName(envName) && isNonTrivialSecretFallback(fallback) {
			return envName, true
		}
		return "", false
	}
	for _, re := range []*model.LazyRegexp{secretEnvPyCallRe, secretEnvPyOrRe, secretEnvGoCmpOrRe, secretEnvRustRe, secretEnvCSRe} {
		for _, m := range re.FindAllStringSubmatch(code, -1) {
			if len(m) == 3 {
				if ev, ok := checkPair(m[1], m[2]); ok {
					return ev, true
				}
			}
		}
	}
	for _, m := range secretEnvJSOrRe.FindAllStringSubmatch(code, -1) {
		if len(m) == 4 {
			envName := m[1]
			if envName == "" {
				envName = m[2]
			}
			if ev, ok := checkPair(envName, m[3]); ok {
				return ev, true
			}
		}
	}
	return "", false
}

func isSecretEnvVarName(name string) bool {
	u := strings.ToUpper(strings.TrimSpace(name))
	if u == "" {
		return false
	}
	// Public frontend / publishable env prefixes are non-secret by design.
	for _, pubPre := range []string{"PUBLIC_", "PUBLISHABLE_", "NEXT_PUBLIC_", "VITE_", "REACT_APP_", "NUXT_PUBLIC_", "EXPO_PUBLIC_"} {
		if strings.HasPrefix(u, pubPre) {
			return false
		}
	}
	// Explicit non-secret metadata/config suffixes (0% FP!).
	for _, nonSec := range []string{
		"_HEADER", "_NAME", "_PATH", "_FILE", "_DIR", "_ENV", "_ENABLED",
		"_URL", "_URI", "_HOST", "_PORT", "_TTL", "_TIMEOUT", "_EXPIRES", "_EXPIRY",
		"_ALG", "_ALGORITHM", "_ISSUER", "_AUDIENCE", "_PREFIX", "_TYPE", "_MODE",
		"_FORMAT", "_LENGTH", "_SIZE", "_COUNT", "_MAX", "_MIN", "_LIMIT",
		"_DAYS", "_SECONDS", "_MS", "_HOURS", "_REGION", "_SCOPE", "_PROVIDER",
		"_FIELD", "_COOKIE", "_PARAM", "_ENDPOINT", "_PROJECT",
	} {
		if strings.HasSuffix(u, nonSec) {
			return false
		}
	}
	switch u {
	case "SECRET", "SECRET_KEY", "JWT_SECRET", "API_KEY", "API_SECRET",
		"AUTH_TOKEN", "ACCESS_TOKEN", "REFRESH_TOKEN", "BEARER_TOKEN", "API_TOKEN",
		"PRIVATE_KEY", "SIGNING_KEY", "SESSION_SECRET", "ENCRYPTION_KEY", "MASTER_KEY",
		"PASSWORD", "DB_PASSWORD", "DATABASE_PASSWORD", "BOT_TOKEN", "WEBHOOK_SECRET", "CLIENT_SECRET":
		return true
	}
	// Strict secret suffixes (deliberately excludes generic `*_TOKEN` like CSRF_TOKEN/PAGE_TOKEN/PAD_TOKEN/DESIGN_TOKEN!).
	for _, suf := range []string{
		"_SECRET", "_SECRET_KEY", "_PRIVATE_KEY", "_API_KEY", "_API_SECRET",
		"_ACCESS_KEY", "_SIGNING_KEY", "_ENCRYPTION_KEY", "_MASTER_KEY", "_PASSWORD", "_PASSWD",
		"_WEBHOOK_SECRET", "_CLIENT_SECRET",
		"_AUTH_TOKEN", "_ACCESS_TOKEN", "_REFRESH_TOKEN", "_BEARER_TOKEN", "_API_TOKEN",
		"_BOT_TOKEN", "_SESSION_TOKEN", "_OAUTH_TOKEN", "_SERVICE_TOKEN", "_SIGNING_TOKEN",
		"_SECRET_TOKEN", "_APP_TOKEN", "_PAT_TOKEN", "_DEPLOY_TOKEN", "_VAULT_TOKEN",
		"_GITHUB_TOKEN", "_GITLAB_TOKEN", "_NPM_TOKEN", "_SLACK_TOKEN", "_DISCORD_TOKEN",
		"_TELEGRAM_TOKEN", "_STRIPE_TOKEN", "_OPENAI_TOKEN", "_HF_TOKEN",
	} {
		if strings.HasSuffix(u, suf) {
			return true
		}
	}
	return false
}

func isNonTrivialSecretFallback(val string) bool {
	v := strings.TrimSpace(val)
	if len(v) < 4 {
		return false
	}
	if strings.HasPrefix(v, "$") || strings.HasPrefix(v, "{") || strings.HasPrefix(v, "<") || strings.HasPrefix(v, "%") {
		return false
	}
	// Reject file paths, URLs, and cloud ARNs (e.g. `/etc/ssl/private/server.key`, `~/.ssh/id_ed25519`, `arn:aws:kms:...`).
	lv := strings.ToLower(v)
	if strings.HasPrefix(v, "/") || strings.HasPrefix(v, "./") || strings.HasPrefix(v, "../") || strings.HasPrefix(v, "~/") ||
		strings.HasPrefix(lv, "http://") || strings.HasPrefix(lv, "https://") || strings.HasPrefix(lv, "arn:") ||
		(len(v) >= 3 && ((v[0] >= 'A' && v[0] <= 'Z') || (v[0] >= 'a' && v[0] <= 'z')) && v[1] == ':' && (v[2] == '\\' || v[2] == '/')) {
		return false
	}
	for _, ext := range []string{".pem", ".key", ".crt", ".cer", ".pub", ".json", ".toml", ".yaml", ".yml"} {
		if strings.HasSuffix(lv, ext) {
			return false
		}
	}
	switch lv {
	case "true", "false", "none", "null", "nil", "undefined", "empty", "unset", "missing", "disabled":
		return false
	}
	return true
}

func isSecretExamplePath(relPath string) bool {
	l := "/" + strings.ToLower(strings.ReplaceAll(filepath.ToSlash(relPath), `\`, "/"))
	for _, seg := range []string{"/examples/", "/example/", "/samples/", "/sample/", "/demos/", "/demo/"} {
		if strings.Contains(l, seg) {
			return true
		}
	}
	return false
}

func advanceCBlockCommentState(line string, inBlock bool) bool {
	inQuote := byte(0)
	for i := 0; i < len(line); i++ {
		c := line[i]
		if inBlock {
			if c == '*' && i+1 < len(line) && line[i+1] == '/' {
				inBlock = false
				i++
			}
			continue
		}
		if inQuote != 0 {
			if c == '\\' && inQuote != '`' && i+1 < len(line) {
				i++
				continue
			}
			if c == inQuote {
				inQuote = 0
			}
			continue
		}
		if c == '/' && i+1 < len(line) && line[i+1] == '/' {
			break
		}
		if c == '/' && i+1 < len(line) && line[i+1] == '*' {
			inBlock = true
			i++
			continue
		}
		if c == '"' || c == '\'' || c == '`' {
			inQuote = c
		}
	}
	return inBlock
}

func advancePyTripleQuoteState(line, active string) string {
	for i := 0; i < len(line); i++ {
		if active != "" {
			if strings.HasPrefix(line[i:], active) {
				active = ""
				i += 2
			}
			continue
		}
		if line[i] == '#' {
			break
		}
		if strings.HasPrefix(line[i:], `"""`) {
			active = `"""`
			i += 2
		} else if strings.HasPrefix(line[i:], `'''`) {
			active = `'''`
			i += 2
		}
	}
	return active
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

func matchesFileWideKillSwitch(ext, line string) bool {
	switch ext {
	case ".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs", ".vue", ".svelte":
		return fileWideKillSwitchJSRe.MatchString(line)
	case ".py", ".pyi":
		return fileWideKillSwitchPyRe.MatchString(line)
	default:
		return false
	}
}

func hasSuppressionJustification(line, prevLine string) bool {
	loc := rawSuppressionRe.FindStringIndex(line)
	if loc != nil {
		tail := strings.TrimSpace(line[loc[1]:])
		// Strip trailing rule-code tokens (`:errcheck,gosec`, `[assignment]`, `@typescript-eslint/...`, `E501,F401`)
		// BEFORE stripping comment delimiters (`//`, `#`, `--`) so hyphenated English prose like
		// `// nolint:errcheck // best-effort close` or `# type: ignore[arg-type] # non-null guaranteed` is preserved!
		if m := suppressionRuleCodeRe.FindStringIndex(tail); m != nil && m[0] == 0 {
			tail = strings.TrimSpace(tail[m[1]:])
		} else if !strings.HasPrefix(tail, "//") && !strings.HasPrefix(tail, "#") && !strings.HasPrefix(tail, "--") {
			if m := suppressionBareRuleRe.FindStringIndex(tail); m != nil && m[0] == 0 {
				rest := tail[m[1]:]
				if rest == "" || rest[0] == ' ' || rest[0] == '\t' || rest[0] == ',' || rest[0] == '*' {
					tail = strings.TrimSpace(rest)
				}
			}
		}
		tail = strings.TrimLeft(tail, ":-/–—# ")
		tail = strings.TrimRight(tail, "*/ ")
		if len(tail) >= 8 && len(strings.Fields(tail)) >= 2 {
			return true
		}
	}
	pt := strings.TrimSpace(prevLine)
	if (strings.HasPrefix(pt, "//") || strings.HasPrefix(pt, "#")) && len(pt) >= 12 &&
		!rawSuppressionRe.MatchString(pt) && !fileWideKillSwitchJSRe.MatchString(pt) && !fileWideKillSwitchPyRe.MatchString(pt) {
		return true
	}
	return false
}
