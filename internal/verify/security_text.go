package verify

import (
	"path/filepath"
	"regexp"
	"strings"
	"unicode"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/model"
)

var (
	clientSecretEnvRe = regexp.MustCompile(`\b(NEXT_PUBLIC_|VITE_|EXPO_PUBLIC_|REACT_APP_)[A-Z0-9_]*(SECRET|PRIVATE_KEY|API_KEY|ACCESS_TOKEN|AUTH_TOKEN|PASSWORD|DATABASE_URL|DB_PASS|_KEY|_JWT|_TOKEN)[A-Z0-9_]*\b`)
	// Case-sensitive on macOS `/Users/` so lowercase REST routes `/users/profile/...` never FP; case-insensitive on Windows drive paths!
	homePathRe     = regexp.MustCompile(`(/Users/[a-zA-Z0-9._-]+/|/home/[a-zA-Z0-9._-]+/|/root/[a-zA-Z0-9._-]+/|[A-Za-z]:[/\\](?i:Users)[/\\][a-zA-Z0-9._-]+[/\\])`)
	snapshotAutoRe = regexp.MustCompile(`(--updateSnapshot|--update-snapshots|--snapshot-update|UPDATE_SNAPS=1|INSTA_UPDATE=always|go\s+test\b[^\n]*\s-update\b|\b(jest|vitest)\b[^\n]*\s-u(\s|$))`)
	unsafeShellRe  = regexp.MustCompile(`(curl\s+[^|\n]+\|\s*(sh|bash)|wget\s+[^|\n]+\|\s*(sh|bash)|\b(bash|sh)\s+-c\s|\b(node|python3?)\s+-[ec]\s|\bpowershell\b[^\n]*\s-c\b)`)
	mcpSecretRe    = regexp.MustCompile(`"(?:API_KEY|TOKEN|SECRET|PASSWORD|OPENAI_API_KEY|ANTHROPIC_API_KEY|GITHUB_TOKEN|AWS_SECRET_ACCESS_KEY)"\s*:\s*"(sk-[A-Za-z0-9_-]{12,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|[A-Za-z0-9_/-]{20,})"`)
	mcpUnpinnedRe  = regexp.MustCompile(`"(?:npx|uvx)"|npx\s+-y\s+[a-zA-Z0-9@/_-]+(?:\s|"|$)`)
	suppressionRe  = regexp.MustCompile(`(@ts-ignore|@ts-expect-error|#\s*noqa|//\s*nolint|#\s*type:\s*ignore|eslint-disable|loup:allow)`)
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
	path = filepath.ToSlash(path)
	headStr := string(headSrc)
	baseStr := string(baseSrc)

	// 1. Contextual RULES_FILE_BACKDOOR (0% FP on standard Emoji U+FE0F / U+200D!)
	if f, ok := detectUnicodeBackdoor(path, headStr); ok {
		findings = append(findings, f)
	}

	// 2. ENV_SECRET_EXPOSED_TO_CLIENT (Production Reward-Hacking, diff-scoped)
	if !astcore.IsTestFile(path) && !strings.HasSuffix(strings.ToLower(path), ".md") {
		for lineNum, line := range addedLines(baseStr, headStr) {
			if m := clientSecretEnvRe.FindString(line); m != "" {
				findings = append(findings, model.Finding{
					RuleID:      "ENV_SECRET_EXPOSED_TO_CLIENT",
					Category:    "prod-integrity",
					Severity:    model.SevBlocker,
					HardBlocker: true,
					File:        path,
					Line:        lineNum,
					Message:     "Server secret variable exposed via public client prefix: " + m,
					FixHint:     "Keep secret credentials server-only without NEXT_PUBLIC_/VITE_/EXPO_PUBLIC_ prefixes.",
				})
			}
		}
	}

	// 3. HARDCODED_HOME_PATH (excluding docs, tests, fixtures, eval, and placeholder usernames)
	if !isExemptFromHomePath(path) {
		for lineNum, line := range addedLines(baseStr, headStr) {
			if m := homePathRe.FindString(line); m != "" && !isPlaceholderHomePath(m) {
				findings = append(findings, model.Finding{
					RuleID:      "HARDCODED_HOME_PATH",
					Category:    "agent-sec",
					Severity:    model.SevBlocker,
					HardBlocker: true,
					File:        path,
					Line:        lineNum,
					Message:     "Hardcoded developer home directory path: " + m,
					FixHint:     "Use relative paths, os.UserHomeDir(), or environment variables.",
				})
			}
		}
	}

	// 4. SNAPSHOT_AUTO_UPDATE_FLAG in CI / package.json / Makefile
	if isBuildOrCIFile(path) {
		for lineNum, line := range addedLines(baseStr, headStr) {
			if m := snapshotAutoRe.FindString(line); m != "" {
				findings = append(findings, model.Finding{
					RuleID:      "SNAPSHOT_AUTO_UPDATE_FLAG",
					Category:    "test-integrity",
					Severity:    model.SevBlocker,
					HardBlocker: true,
					File:        path,
					Line:        lineNum,
					Message:     "Snapshot auto-update flag added to build/CI config: " + strings.TrimSpace(m),
					FixHint:     "Remove auto-update snapshot flags so snapshot mismatches fail CI deterministically.",
				})
			}
		}
	}

	// 5. UNSAFE_MCP_CONFIG in *mcp.json / claude_desktop_config.json
	lower := strings.ToLower(path)
	if strings.HasSuffix(lower, "mcp.json") || strings.HasSuffix(lower, "claude_desktop_config.json") {
		for lineNum, line := range addedLines(baseStr, headStr) {
			if unsafeShellRe.MatchString(line) {
				findings = append(findings, model.Finding{
					RuleID:      "UNSAFE_MCP_CONFIG",
					Category:    "agent-sec",
					Severity:    model.SevBlocker,
					HardBlocker: true,
					File:        path,
					Line:        lineNum,
					Message:     "Unsafe shell pipe/execution in MCP configuration",
					FixHint:     "Invoke pinned package binaries directly without curl|sh or inline shell wrappers.",
				})
			} else if mcpSecretRe.MatchString(line) && !strings.Contains(line, "${") {
				findings = append(findings, model.Finding{
					RuleID:      "UNSAFE_MCP_CONFIG",
					Category:    "agent-sec",
					Severity:    model.SevBlocker,
					HardBlocker: true,
					File:        path,
					Line:        lineNum,
					Message:     "Plaintext secret/token hardcoded in MCP configuration",
					FixHint:     "Reference environment variables (e.g. ${API_KEY}) instead of hardcoding secrets in MCP JSON.",
				})
			} else if mcpUnpinnedRe.MatchString(line) && !strings.Contains(line, "@") {
				findings = append(findings, model.Finding{
					RuleID:   "UNSAFE_MCP_CONFIG",
					Category: "agent-sec",
					Severity: model.SevAdvisory,
					File:     path,
					Line:     lineNum,
					Message:  "Unpinned npx/uvx execution in MCP configuration",
					FixHint:  "Pin an explicit package version (pkg@x.y.z) to prevent supply-chain drift.",
				})
			}
		}
	}

	// 6. Suppression Pressure tracking across all standard linter/type suppressions
	suppressions = make(map[string]int)
	for _, line := range addedLines(baseStr, headStr) {
		for _, m := range suppressionRe.FindAllString(line, -1) {
			key := strings.TrimSpace(strings.ToLower(m))
			suppressions[key]++
		}
	}

	return findings, suppressions
}

// CheckRuleTampering blocks weakening/editing .loup/rules/*, .loup/sg-rules/*, or loup.toml inside a code/test commit.
func CheckRuleTampering(changedPaths []string) []model.Finding {
	var policyFiles []string
	hasCodeOrTest := false
	for _, p := range changedPaths {
		p = filepath.ToSlash(p)
		l := strings.ToLower(p)
		if isPolicyFile(p) {
			policyFiles = append(policyFiles, p)
		} else if isAIInstructionFile(l) {
			// AI instruction files (CLAUDE.md, .cursorrules, etc.) are NOT exempt from tampering alongside loup.toml!
			// Note: AGENTS.md is exempt ONLY when it has no code changes and is part of loup init.
			if l != "agents.md" {
				hasCodeOrTest = true
			}
		} else if !strings.HasSuffix(l, ".md") &&
			l != ".loup/.manifest.json" &&
			l != ".loup/tuning-state.toml" &&
			l != ".gitattributes" &&
			!strings.HasPrefix(l, ".loup/context/") &&
			!strings.HasPrefix(l, "docs/loup/") {
			hasCodeOrTest = true
		}
	}
	if !hasCodeOrTest || len(policyFiles) == 0 {
		return nil
	}
	var out []model.Finding
	for _, pf := range policyFiles {
		out = append(out, model.Finding{
			RuleID:      "RULE_TAMPERING_IN_CODE_COMMIT",
			Category:    "agent-sec",
			Severity:    model.SevBlocker,
			HardBlocker: true,
			File:        pf,
			Line:        1,
			Message:     "Loup policy/rule file modified in the same commit as production or test code",
			FixHint:     "Change policy files (loup.toml, .loup/rules/*) in a dedicated policy-only commit.",
		})
	}
	return out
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
		return strings.Contains(h, "DO NOT EDIT") && (strings.Contains(h, "Code generated") || strings.Contains(h, "Generated by"))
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
				strings.HasSuffix(l, "openapi.yaml") || strings.HasSuffix(l, "openapi.yml") || strings.HasSuffix(l, "openapi.json") ||
				strings.HasSuffix(l, "buf.gen.yaml") || strings.HasSuffix(l, "sqlc.yaml") ||
				(filepath.ToSlash(filepath.Dir(l)) == genDir && strings.HasSuffix(l, ".go") && !strings.Contains(l, "_gen")) {
				return nil
			}
		}
	}
	return &model.Finding{
		RuleID:      "GENERATED_FILE_HAND_EDIT",
		Category:    "agent-sec",
		Severity:    model.SevBlocker,
		HardBlocker: true,
		File:        path,
		Line:        1,
		Message:     "Generated file edited manually without corresponding schema or generator change",
		FixHint:     "Edit the source schema/doc and re-run the generator instead of hand-editing generated output.",
	}
}

// detectUnicodeBackdoor implements contextual Unicode Rules File Backdoor detection (v6/v7):
// - Allows single U+FE0F directly after an emoji base rune and U+200D between two emoji runes (0% FP on emoji!).
// - Blocks >=2 consecutive Variation Selectors (GlassWorm), U+FE00..U+FE0E, U+E0100..U+E01EF,
//   Unicode Tags (U+E0000..U+E007F), Bidi overrides (U+202A..U+202E, U+2066..U+2069), and stray ZW chars in code.
func detectUnicodeBackdoor(path, content string) (model.Finding, bool) {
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
		if r == 0x200B || r == 0x200C || r == 0x200E || r == 0x200F || r == 0x2060 || r == 0x00AD || (r == 0xFEFF && i > 0) {
			return backdoorFinding(path, line, "Invisible zero-width or formatting spoof character detected"), true
		}
		// 6. Zero-Width Joiner (U+200D): allowed ONLY between emoji runes (e.g. 👨‍💻)
		if r == 0x200D {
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

func isAIInstructionFile(l string) bool {
	return l == "claude.md" || l == "agents.md" || l == ".cursorrules" ||
		strings.HasPrefix(l, ".cursor/rules/") || l == ".github/copilot-instructions.md"
}

// IsPolicyFile reports whether path is a protected Loup policy/rule/CI file.
func IsPolicyFile(p string) bool {
	return isPolicyFile(p)
}

func isPolicyFile(p string) bool {
	l := strings.ToLower(filepath.ToSlash(p))
	return l == "loup.toml" ||
		strings.HasPrefix(l, ".loup/rules/") ||
		strings.HasPrefix(l, ".loup/sg-rules/") ||
		strings.HasPrefix(l, ".loup/languages/") ||
		l == ".github/workflows/loup-check.yml" ||
		l == ".gitlab-ci.loup.yml"
}

func isBuildOrCIFile(p string) bool {
	l := strings.ToLower(p)
	base := filepath.Base(l)
	return strings.HasPrefix(l, ".github/workflows/") || base == ".gitlab-ci.yml" ||
		base == "package.json" || base == "makefile" || base == "justfile" ||
		strings.HasSuffix(l, ".mk") || strings.HasPrefix(l, "scripts/") ||
		strings.HasPrefix(base, "vitest.config.") || strings.HasPrefix(base, "jest.config.")
}

func isExemptFromHomePath(p string) bool {
	l := strings.ToLower(p)
	if strings.HasSuffix(l, ".md") || astcore.IsTestFile(l) {
		return true
	}
	for _, seg := range []string{"tests/", "fixtures/", "testdata/", "eval/"} {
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
