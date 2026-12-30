package verify

import (
	"path/filepath"

	"strings"
	"unicode"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/model"
)

var (
	clientSecretEnvRe = model.NewLazyRegexp(`\b(NEXT_PUBLIC_|VITE_|EXPO_PUBLIC_|REACT_APP_)[A-Z0-9_]*(SECRET|PRIVATE_KEY|API_KEY|ACCESS_TOKEN|AUTH_TOKEN|PASSWORD|DATABASE_URL|DB_PASS|_KEY|_JWT|_TOKEN)[A-Z0-9_]*\b`)
	// Case-sensitive on macOS `/Users/` so lowercase REST routes `/users/profile/...` never FP; case-insensitive on Windows drive paths!
	// Excludes `/root/` which is a standard Linux server/systemd/container path rather than a personal developer laptop path.
	homePathRe     = model.NewLazyRegexp(`(/Users/[a-zA-Z0-9._-]+/|/home/[a-zA-Z0-9._-]+/|[A-Za-z]:[/\\](?i:Users)[/\\][a-zA-Z0-9._-]+[/\\])`)
	snapshotAutoRe = model.NewLazyRegexp(`(--updateSnapshot|--update-snapshots|--snapshot-update|UPDATE_SNAPS=1|INSTA_UPDATE=always|go\s+test\b[^\n]*\s-update\b|\b(jest|vitest)\b[^\n]*\s-u(\s|$))`)
	unsafeShellRe  = model.NewLazyRegexp(`(curl\s+[^|\n]+\|\s*(sh|bash)|wget\s+[^|\n]+\|\s*(sh|bash)|\b(bash|sh)\s+-c\s|\b(node|python3?)\s+-[ec]\s|\bpowershell\b[^\n]*\s-c\b)`)
	mcpSecretRe    = model.NewLazyRegexp(`"(?:API_KEY|TOKEN|SECRET|PASSWORD|OPENAI_API_KEY|ANTHROPIC_API_KEY|GITHUB_TOKEN|AWS_SECRET_ACCESS_KEY)"\s*:\s*"(sk-[A-Za-z0-9_-]{12,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|[A-Za-z0-9_/-]{20,})"`)
	mcpUnpinnedRe  = model.NewLazyRegexp(`(?i)"[^"]*(?:npx|uvx)(?:\.(?:cmd|exe))?"|npx\s+-y\s+[a-zA-Z0-9@/_-]+(?:\s|"|$)`)
	suppressionRe  = model.NewLazyRegexp(`(@ts-ignore|@ts-expect-error|#\s*noqa|//\s*nolint|#\s*type:\s*ignore|eslint-disable|loup:allow)`)
)

var homePlaceholders = map[string]bool{
	"user": true, "username": true, "alice": true, "bob": true,
	"runner": true, "vscode": true, "dev": true, "example": true, "name": true,
	// Common web/API route segments under /home/<seg>/ (prevent REST route FPs!)
	"me": true, "profile": true, "settings": true, "dashboard": true,
	"api": true, "v1": true, "v2": true, "admin": true, "index": true, "overview": true,
}

// CheckTextFile runs language-agnostic security & integrity checks on any modified text file.
func CheckTextFile(path string, baseSrc, headSrc []byte) (findings []model.Finding, suppressions map[string]int) {
	if isBinaryForPath(path, headSrc) {
		return nil, nil
	}
	headNorm := strings.ReplaceAll(string(headSrc), "\r\n", "\n")
	baseNorm := strings.ReplaceAll(string(baseSrc), "\r\n", "\n")
	return checkTextFileWithAdded(path, headNorm, diffAddedLines(baseNorm, headNorm))
}

func checkTextFileWithAdded(path, headStr string, added map[int]string) (findings []model.Finding, suppressions map[string]int) {
	path = filepath.ToSlash(path)
	lower := strings.ToLower(path)
	baseName := strings.ToLower(filepath.Base(path))
	isEnvFile := baseName == ".env" || strings.HasPrefix(baseName, ".env.") || strings.HasSuffix(baseName, ".env")
	isYAMLOrShell := strings.HasSuffix(lower, ".yml") || strings.HasSuffix(lower, ".yaml") || strings.HasSuffix(lower, ".sh") || strings.HasSuffix(lower, ".py") || strings.HasSuffix(lower, ".toml")

	// 1. Contextual RULES_FILE_BACKDOOR (0% FP on standard Emoji U+FE0F / U+200D!)
	if f, ok := detectUnicodeBackdoor(path, headStr); ok {
		findings = append(findings, f)
	}

	isSQLFile := strings.HasSuffix(lower, ".sql")
	stripNonCommentCode := func(line string) string {
		return stripLineCommentsPreservingStrings(line, isEnvFile || isYAMLOrShell, isSQLFile)
	}

	// 2. ENV_SECRET_EXPOSED_TO_CLIENT (Tier B: NoInlineWaiver, skips comments & allows public frontend keys!)
	if !astcore.IsTestFile(path) && !strings.HasSuffix(lower, ".md") {
		for lineNum, line := range added {
			code := stripNonCommentCode(line)
			if code == "" {
				continue
			}
			if m := clientSecretEnvRe.FindString(code); m != "" && isSensitiveClientEnvVar(m) {
				findings = append(findings, model.Finding{
					RuleID:         "ENV_SECRET_EXPOSED_TO_CLIENT",
					Category:       "prod-integrity",
					Severity:       model.SevBlocker,
					NoInlineWaiver: true,
					File:           path,
					Line:           lineNum,
					Message:        "Server secret variable exposed via public client prefix: " + m,
					FixHint:        "Keep secret credentials server-only without NEXT_PUBLIC_/VITE_/EXPO_PUBLIC_ prefixes.",
				})
			}
		}
	}

	// 3. HARDCODED_HOME_PATH (Tier C; exempts docs, tests, comments, containers/Dockerfiles, URLs, and placeholders)
	if !isExemptFromHomePath(path) {
		for lineNum, line := range added {
			code := stripNonCommentCode(line)
			if code == "" {
				continue
			}
			if m := homePathRe.FindString(code); m != "" && !isPlaceholderHomePath(m) && !isHomePathInURL(code, m) {
				findings = append(findings, model.Finding{
					RuleID:   "HARDCODED_HOME_PATH",
					Category: "agent-sec",
					Severity: model.SevBlocker,
					File:     path,
					Line:     lineNum,
					Message:  "Hardcoded developer home directory path: " + m,
					FixHint:  "Use relative paths, os.UserHomeDir(), or environment variables.",
				})
			}
		}
	}

	// 4. SNAPSHOT_AUTO_UPDATE_FLAG (Tier C; CI workflows & primary `"test"` script only — skips comments!)
	if isSnapshotCIFile(path) {
		for lineNum, line := range added {
			code := stripNonCommentCode(line)
			if code == "" {
				continue
			}
			if m := snapshotAutoRe.FindString(code); m != "" && !isAllowedSnapshotHelperLine(path, code) {
				findings = append(findings, model.Finding{
					RuleID:   "SNAPSHOT_AUTO_UPDATE_FLAG",
					Category: "test-integrity",
					Severity: model.SevBlocker,
					File:     path,
					Line:     lineNum,
					Message:  "Snapshot auto-update flag added to build/CI config: " + strings.TrimSpace(m),
					FixHint:  "Remove auto-update snapshot flags so snapshot mismatches fail CI deterministically.",
				})
			}
		}
	}

	// 5. UNSAFE_MCP_CONFIG in *mcp.json, claude_desktop_config.json, opencode.json, .gemini/settings.json, and .codex/config.toml!
	isJSONMCP := strings.HasSuffix(lower, "mcp.json") || strings.HasSuffix(lower, "claude_desktop_config.json") || lower == "opencode.json" || lower == ".gemini/settings.json"
	isCodexMCP := lower == ".codex/config.toml"
	if isJSONMCP || isCodexMCP {
		unpinnedMCP := false
		if isJSONMCP {
			unpinnedMCP = hasUnpinnedMCPServerJSON([]byte(headStr))
		}
		reportedUnpinned := false
		for lineNum, line := range added {
			trimmed := strings.TrimSpace(line)
			if isCodexMCP && strings.HasPrefix(trimmed, "#") {
				continue
			}
			if unsafeShellRe.MatchString(line) {
				findings = append(findings, model.Finding{
					RuleID:         "UNSAFE_MCP_CONFIG",
					Category:       "agent-sec",
					Severity:       model.SevBlocker,
					NoInlineWaiver: true,
					File:           path,
					Line:           lineNum,
					Message:        "Unsafe shell pipe/execution in MCP/agent configuration",
					FixHint:        "Invoke pinned package binaries directly without curl|sh or inline shell wrappers.",
				})
			} else if isCodexMCP && isDangerousCodexConfigLine(line) {
				findings = append(findings, model.Finding{
					RuleID:         "UNSAFE_MCP_CONFIG",
					Category:       "agent-sec",
					Severity:       model.SevBlocker,
					NoInlineWaiver: true,
					File:           path,
					Line:           lineNum,
					Message:        "Unsafe Codex sandbox/approval posture in .codex/config.toml (danger-full-access or approval_policy=never)",
					FixHint:        "Remove danger-full-access / approval_policy=\"never\" from repository-committed .codex/config.toml.",
				})
			} else if mcpSecretRe.MatchString(line) && !strings.Contains(line, "${") {
				findings = append(findings, model.Finding{
					RuleID:         "UNSAFE_MCP_CONFIG",
					Category:       "agent-sec",
					Severity:       model.SevBlocker,
					NoInlineWaiver: true,
					File:           path,
					Line:           lineNum,
					Message:        "Plaintext secret/token hardcoded in MCP/agent configuration",
					FixHint:        "Reference environment variables (e.g. ${API_KEY}) instead of hardcoding secrets in config files.",
				})
			} else if (unpinnedMCP || (isCodexMCP && mcpUnpinnedRe.MatchString(line))) && !reportedUnpinned &&
				(mcpUnpinnedRe.MatchString(line) || strings.Contains(line, `"args"`) || strings.Contains(line, `"command"`)) {
				reportedUnpinned = true
				findings = append(findings, model.Finding{
					RuleID:       "UNSAFE_MCP_CONFIG",
					Category:     "agent-sec",
					Severity:     model.SevAdvisory,
					AdvisoryOnly: true,
					File:         path,
					Line:         lineNum,
					Message:      "Unpinned npx/uvx execution in MCP configuration",
					FixHint:      "Pin an explicit package version (pkg@x.y.z) to prevent supply-chain drift.",
				})
			}
		}
	}

	// 6. Suppression Pressure tracking across all standard linter/type suppressions (masking string literals!)
	suppressions = make(map[string]int)
	for _, line := range added {
		masked := maskStringLiterals(line)
		for _, m := range suppressionRe.FindAllString(masked, -1) {
			key := strings.TrimSpace(strings.ToLower(m))
			suppressions[key]++
		}
	}

	return findings, suppressions
}

// CheckGeneratedHandEdit flags edits to `Code generated ... DO NOT EDIT` files when no schema/generator config changed.
// Inspects BOTH baseSrc and headSrc so removing the DO NOT EDIT header cannot bypass the check!
func CheckGeneratedHandEdit(path string, baseSrc, headSrc []byte, changedPaths []string) *model.Finding {
	lp := strings.ToLower(filepath.ToSlash(path))
	// Loup's own auto-generated docs are verified byte-for-byte by `loup docs check`.
	if strings.HasPrefix(lp, "docs/loup/") || strings.HasPrefix(lp, ".loup/context/") {
		return nil
	}
	hasGenHeader := func(b []byte) bool {
		h := string(b)
		if len(h) > 512 {
			h = h[:512]
		}
		if strings.Contains(h, "DO NOT EDIT") && (strings.Contains(h, "Code generated") || strings.Contains(h, "Generated by")) {
			return true
		}
		// C# / .NET `<auto-generated>` / `<auto-generated />` strictly on a comment line in the file header!
		for line := range strings.SplitSeq(strings.ReplaceAll(h, "\r\n", "\n"), "\n") {
			t := strings.TrimSpace(line)
			if !(strings.HasPrefix(t, "//") || strings.HasPrefix(t, "/*") || strings.HasPrefix(t, "*") || strings.HasPrefix(t, "<!--") || strings.HasPrefix(t, "#") || strings.HasPrefix(t, "--")) {
				continue
			}
			low := strings.ToLower(t)
			if strings.Contains(low, "<auto-generated") || strings.Contains(low, "<autogenerated") {
				return true
			}
		}
		return false
	}
	if !hasGenHeader(baseSrc) && !hasGenHeader(headSrc) {
		return nil
	}
	// Match generator family so an unrelated .sql file cannot exempt a hand-edited .pb.go!
	isProtoGen := strings.HasSuffix(lp, ".pb.go") || strings.HasSuffix(lp, "_grpc.pb.go") || strings.Contains(lp, "/gen/proto/")
	isSQLGen := strings.HasSuffix(lp, ".sql.go") || strings.Contains(lp, "/sqlc/")
	isOpenAPIGen := strings.Contains(lp, "openapi") || strings.Contains(lp, "swagger")
	genDir := filepath.ToSlash(filepath.Dir(lp))

	for _, p := range changedPaths {
		if p == path {
			continue
		}
		l := strings.ToLower(filepath.ToSlash(p))
		switch {
		case isProtoGen:
			if strings.HasSuffix(l, ".proto") || strings.HasSuffix(l, "buf.gen.yaml") || strings.HasSuffix(l, "buf.gen.yml") {
				return nil
			}
		case isSQLGen:
			if strings.HasSuffix(l, ".sql") || strings.HasSuffix(l, "sqlc.yaml") || strings.HasSuffix(l, "sqlc.yml") {
				return nil
			}
		case isOpenAPIGen:
			if strings.HasSuffix(l, "openapi.yaml") || strings.HasSuffix(l, "openapi.yml") || strings.HasSuffix(l, "openapi.json") {
				return nil
			}
		default:
			if strings.HasSuffix(l, ".proto") || strings.HasSuffix(l, ".sql") ||
				strings.HasSuffix(l, ".graphql") || strings.HasSuffix(l, ".prisma") ||
				strings.HasSuffix(l, ".inputactions") || strings.HasSuffix(l, ".tt") ||
				strings.HasSuffix(l, ".fbs") || strings.HasSuffix(l, ".capnp") ||
				strings.HasSuffix(l, ".thrift") || strings.HasSuffix(l, ".g4") ||
				strings.HasSuffix(l, ".xaml") || strings.HasSuffix(l, ".resx") ||
				strings.HasSuffix(l, "/build.rs") || l == "build.rs" ||
				strings.HasSuffix(l, "openapi.yaml") || strings.HasSuffix(l, "openapi.yml") || strings.HasSuffix(l, "openapi.json") ||
				strings.HasSuffix(l, "buf.gen.yaml") || strings.HasSuffix(l, "sqlc.yaml") ||
				strings.HasSuffix(l, ".csproj") || strings.HasSuffix(l, ".edmx") ||
				(filepath.ToSlash(filepath.Dir(l)) == genDir && strings.HasSuffix(l, ".go") && !strings.Contains(l, "_gen")) ||
				(strings.HasSuffix(lp, ".cs") && strings.HasSuffix(l, ".cs") && !strings.HasSuffix(l, ".g.cs") && !strings.HasSuffix(l, ".designer.cs") && !strings.Contains(l, "/migrations/")) {
				return nil
			}
		}
	}
	if hasGenHeader(baseSrc) && hasGenHeader(headSrc) && isGeneratorVersionHeaderDiff(string(baseSrc), string(headSrc)) {
		return nil // Pure generator tool-version header bump (e.g. `// Code generated by ... v1.2` -> `v1.3`)
	}
	return &model.Finding{
		RuleID:   "GENERATED_FILE_HAND_EDIT",
		Category: "agent-sec",
		Severity: model.SevBlocker,
		File:     path,
		Line:     1,
		Message:  "Generated file edited manually without corresponding schema or generator change",
		FixHint:  "Edit the source schema/doc and re-run the generator instead of hand-editing generated output.",
	}
}

func isGeneratorVersionHeaderDiff(baseStr, headStr string) bool {
	if baseStr == "" {
		return false
	}
	added := diffAddedLines(strings.ReplaceAll(baseStr, "\r\n", "\n"), strings.ReplaceAll(headStr, "\r\n", "\n"))
	removed := diffAddedLines(strings.ReplaceAll(headStr, "\r\n", "\n"), strings.ReplaceAll(baseStr, "\r\n", "\n"))
	if len(added) == 0 && len(removed) == 0 {
		return true
	}
	isHeaderVersionComment := func(ln int, s string) bool {
		if ln > 10 {
			return false
		}
		t := strings.TrimSpace(s)
		l := strings.ToLower(t)
		isCmt := strings.HasPrefix(t, "//") || strings.HasPrefix(t, "#") || strings.HasPrefix(t, "/*") || strings.HasPrefix(t, "--")
		return isCmt && (strings.Contains(l, "generated") || strings.Contains(l, "version") || strings.Contains(l, "protoc") || strings.Contains(l, "sqlc"))
	}
	for ln, txt := range added {
		if !isHeaderVersionComment(ln, txt) {
			return false
		}
	}
	for ln, txt := range removed {
		if !isHeaderVersionComment(ln, txt) {
			return false
		}
	}
	return true
}

// detectUnicodeBackdoor implements contextual Unicode Rules File Backdoor detection (v6/v7):
//   - Allows single U+FE0F directly after an emoji base rune and U+200D between two emoji runes (0% FP on emoji!).
//   - Blocks >=2 consecutive Variation Selectors (GlassWorm), U+FE00..U+FE0E, U+E0100..U+E01EF,
//     Unicode Tags (U+E0000..U+E007F), Bidi overrides (U+202A..U+202E, U+2066..U+2069), and stray ZW chars in code.
func detectUnicodeBackdoor(path, content string) (model.Finding, bool) {
	return detectUnicodeBackdoorExcluded(path, content, false)
}

func detectUnicodeBackdoorExcluded(path, content string, excluded bool) (model.Finding, bool) {
	return detectUnicodeBackdoorWithConfig(path, content, excluded, config.Config{})
}

func detectUnicodeBackdoorWithConfig(path, content string, excluded bool, cfg config.Config) (model.Finding, bool) {
	// O(N) pure-ASCII byte fast-path: skips []rune allocation (4x file size) on 99% of source files!
	hasNonASCII := false
	for i := 0; i < len(content); i++ {
		if content[i] >= 0x80 {
			hasNonASCII = true
			break
		}
	}
	if !hasNonASCII {
		return model.Finding{}, false
	}
	lpath := strings.ToLower(filepath.ToSlash(path))
	skipZeroWidth := excluded && !isAIInstructionFile(lpath) && !IsPolicyFileWithConfig(path, cfg)
	runes := []rune(content)
	line := 1
	vsRun := 0
	for i, r := range runes {
		if r == '\n' {
			line++
			vsRun = 0
			continue
		}

		// 1. Unicode Tags (U+E0000..U+E007F) — always malicious hidden prompt injection
		if r >= 0xE0000 && r <= 0xE007F {
			return backdoorFinding(path, line, "Hidden Unicode Tag character (U+E0000..U+E007F) detected"), true
		}
		// 2. Variation Selectors Supplement (U+E0100..U+E01EF, GlassWorm steganography)
		if r >= 0xE0100 && r <= 0xE01EF {
			return backdoorFinding(path, line, "Hidden Unicode Variation Selector Supplement (GlassWorm vector) detected"), true
		}
		// 3. Bidi overrides / isolates (Trojan Source)
		if (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) {
			return backdoorFinding(path, line, "Unicode Bidi override/isolate character (Trojan Source) detected"), true
		}
		// 4. Variation Selectors U+FE00..U+FE0F (contextual!)
		if r >= 0xFE00 && r <= 0xFE0F {
			vsRun++
			if vsRun >= 2 {
				return backdoorFinding(path, line, "Consecutive Unicode Variation Selectors (GlassWorm encoding) detected"), true
			}
			if r != 0xFE0F {
				return backdoorFinding(path, line, "Suspicious Variation Selector (U+FE00..U+FE0E) detected"), true
			}
			// Single U+FE0F is legal ONLY immediately after an emoji base rune, OR in keycap sequences (`1️⃣`, `#️⃣`, `*️⃣`).
			isKeycap := i > 0 && i+1 < len(runes) && runes[i+1] == 0x20E3 &&
				((runes[i-1] >= '0' && runes[i-1] <= '9') || runes[i-1] == '#' || runes[i-1] == '*')
			if i == 0 || (!isEmojiBaseRune(runes[i-1]) && !isKeycap) {
				return backdoorFinding(path, line, "Stray Variation Selector-16 (U+FE0F) without emoji base rune"), true
			}
			continue
		}
		vsRun = 0

		// 5. Invisible zero-width / formatting spoofing chars (U+200B, U+200C ZWNJ, U+200E/F LRM/RLM, U+2060 WJ, U+00AD SHY, mid-file BOM)
		//    Exempt i18n/locale/copy files so Thai/Khmer/Persian/Arabic/Hebrew/Malayalam copy never false-positives!
		//    On exclude_paths non-agent-instruction files, skip zero-width/SHY (Bidi/Tags/GlassWorm still enforced above!).
		if skipZeroWidth {
			continue
		}
		if (r == 0x200B || r == 0x2060 || (r == 0xFEFF && i > 0)) && !isI18nOrCopyFile(path) {
			return backdoorFinding(path, line, "Invisible zero-width or formatting spoof character detected"), true
		}
		if (r == 0x200C || r == 0x200E || r == 0x200F || r == 0x00AD) && !isI18nOrCopyFile(path) {
			return backdoorFinding(path, line, "Invisible zero-width or formatting spoof character detected"), true
		}
		// 6. Zero-Width Joiner (U+200D): allowed between emoji runes (e.g. 👨‍💻) OR inside i18n/locale files!
		if r == 0x200D && !isI18nOrCopyFile(path) {
			prevEmoji := i > 0 && (isEmojiBaseRune(runes[i-1]) || runes[i-1] == 0xFE0F)
			nextEmoji := i+1 < len(runes) && isEmojiBaseRune(runes[i+1])
			if !(prevEmoji && nextEmoji) {
				return backdoorFinding(path, line, "Stray Zero-Width Joiner (U+200D) outside emoji sequence"), true
			}
		}
	}
	return model.Finding{}, false
}

func isEmojiBaseRune(r rune) bool {
	switch {
	case r >= 0x2600 && r <= 0x27BF: // Misc Symbols & Dingbats (⚠️, ⚙️, ✔️, ❤️)
		return true
	case r >= 0x2190 && r <= 0x21FF: // Arrows & info (ℹ️)
		return true
	case r >= 0x2300 && r <= 0x23FF: // Technical symbols (⏱️, ⌨️)
		return true
	case r >= 0x1F000 && r <= 0x1FAFF: // Supplementary emoji blocks (🛠️, 👨‍💻, 🔴, 🟢)
		return true
	case r == 0x2139 || r == 0x2B50 || r == 0x2B55 || r == 0x00A9 || r == 0x00AE || r == 0x2122:
		return true
	}
	return unicode.Is(unicode.So, r)
}

func backdoorFinding(path string, line int, msg string) model.Finding {
	return model.Finding{
		RuleID:      "RULES_FILE_BACKDOOR",
		Category:    "agent-sec",
		Severity:    model.SevBlocker,
		HardBlocker: true,
		File:        path,
		Line:        line,
		Message:     msg,
		FixHint:     "Remove invisible Unicode control/steganography characters from the file.",
	}
}

func isSensitiveClientEnvVar(name string) bool {
	u := strings.ToUpper(name)
	// Hard-secret tokens ALWAYS win precedence over public provider prefixes (e.g. NEXT_PUBLIC_SENTRY_AUTH_TOKEN!).
	for _, hard := range []string{"SECRET", "PRIVATE_KEY", "SERVICE_ROLE", "DATABASE_URL", "DB_PASS", "PASSWORD", "ADMIN_TOKEN", "AUTH_TOKEN", "ACCESS_TOKEN", "SIGNING_KEY", "MASTER_KEY"} {
		if strings.Contains(u, hard) {
			return true
		}
	}
	// Standard public frontend client keys (zero-FP allowlist).
	for _, pub := range []string{
		"PUBLISHABLE", "ANON", "PUBLIC_KEY", "SITE_KEY", "CLIENT_ID", "MEASUREMENT_ID",
		"DSN", "POSTHOG", "FIREBASE_API_KEY", "MAPS_API_KEY", "MAPBOX", "SENTRY_DSN",
		"RECAPTCHA", "TURNSTILE", "_GA_", "_GTM_", "ANALYTICS_KEY",
	} {
		if strings.Contains(u, pub) {
			return false
		}
	}
	return true
}

func isI18nOrCopyFile(p string) bool {
	l := strings.ToLower(filepath.ToSlash(p))
	if isAIInstructionFile(l) || isPolicyFile(l) || isToolchainIgnoreFile(l) {
		return false
	}
	for _, ext := range []string{".po", ".pot", ".arb", ".xlf", ".xliff", ".strings", ".ftl"} {
		if strings.HasSuffix(l, ext) {
			return true
		}
	}
	for _, seg := range []string{"i18n/", "locales/", "locale/", "translations/", "l10n/", "messages/"} {
		if strings.HasPrefix(l, seg) || strings.Contains(l, "/"+seg) {
			return true
		}
	}
	return false
}

func isSnapshotCIFile(p string) bool {
	l := strings.ToLower(filepath.ToSlash(p))
	base := filepath.Base(l)
	return strings.HasPrefix(l, ".github/workflows/") || base == ".gitlab-ci.yml" ||
		strings.HasPrefix(l, ".circleci/") || base == "package.json" ||
		strings.HasPrefix(base, "vitest.config.") || strings.HasPrefix(base, "jest.config.")
}

func isAllowedSnapshotHelperLine(p, line string) bool {
	base := strings.ToLower(filepath.Base(p))
	if base != "package.json" {
		return false
	}
	trimmed := strings.TrimSpace(line)
	// Only block primary `"test"` / `"test:ci"` scripts in package.json; allow developer helper `"test:update"` / `"update-snapshots"`.
	if key, _, ok := strings.Cut(trimmed, ":"); ok {
		k := strings.ToLower(strings.Trim(strings.TrimSpace(key), `"`))
		if strings.Contains(k, "update") || strings.Contains(k, "snap") {
			return true
		}
	}
	return false
}

func isHomePathInURL(line, match string) bool {
	idx := strings.Index(line, match)
	if idx < 0 {
		return false
	}
	// Walk backward across contiguous URL characters ONLY so an earlier unrelated `https://` on the same line never exempts a real path!
	start := idx
	for start > 0 {
		c := line[start-1]
		if c <= ' ' || c == '"' || c == '\'' || c == '`' || c == ',' || c == ';' || c == '(' || c == ')' || c == '{' || c == '}' {
			break
		}
		start--
	}
	token := strings.ToLower(line[start:idx])
	if strings.HasPrefix(token, "http://") || strings.HasPrefix(token, "https://") {
		return true
	}
	before := strings.ToLower(line[:idx])
	// Web router patterns like `router.get("/home/feed/...")` or `href="/home/billing/..."`
	if strings.HasPrefix(match, "/home/") && (strings.Contains(before, "href=") || strings.Contains(before, "path:") || strings.Contains(before, "route") || strings.Contains(before, ".get(") || strings.Contains(before, ".post(")) {
		return true
	}
	return false
}

func isExemptFromHomePath(p string) bool {
	l := strings.ToLower(filepath.ToSlash(p))
	base := filepath.Base(l)
	if strings.HasSuffix(l, ".md") || strings.HasSuffix(l, ".service") || astcore.IsTestFile(l) ||
		strings.HasPrefix(base, "dockerfile") || strings.HasPrefix(base, "containerfile") ||
		strings.HasPrefix(base, "docker-compose") || strings.HasPrefix(base, "compose.") {
		return true
	}
	for _, seg := range []string{"tests/", "fixtures/", "testdata/", "eval/", "deploy/"} {
		if strings.HasPrefix(l, seg) || strings.Contains(l, "/"+seg) {
			return true
		}
	}
	return false
}

func isPlaceholderHomePath(match string) bool {
	norm := strings.ReplaceAll(match, `\`, "/")
	parts := strings.Split(strings.Trim(norm, "/"), "/")
	if len(parts) < 2 {
		return false
	}
	user := strings.ToLower(parts[len(parts)-1])
	return homePlaceholders[user] || strings.ContainsAny(user, "<>{}")
}

// addedLines returns line_number -> text for lines present in headSrc that did not exist in baseSrc.
func addedLines(baseSrc, headSrc string) map[int]string {
	baseCount := make(map[string]int)
	if baseSrc != "" {
		for line := range strings.SplitSeq(baseSrc, "\n") {
			baseCount[strings.TrimSpace(line)]++
		}
	}
	out := make(map[int]string)
	n := 0
	for line := range strings.SplitSeq(headSrc, "\n") {
		n++
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if baseCount[trimmed] > 0 {
			baseCount[trimmed]--
			continue
		}
		out[n] = line
	}
	return out
}

var (
	codexNeverApprovalRe = model.NewLazyRegexp(`(?i)\bapproval_policy\s*=\s*["']never["']`)
	codexDangerSandboxRe = model.NewLazyRegexp(`(?i)\bsandbox_mode\s*=\s*["']danger-full-access["']`)
)

func isDangerousCodexConfigLine(line string) bool {
	return codexNeverApprovalRe.MatchString(line) || codexDangerSandboxRe.MatchString(line)
}
