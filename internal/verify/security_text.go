package verify

import (
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/pelletier/go-toml/v2"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/model"
)

var (
	clientSecretEnvRe = regexp.MustCompile(`\b(NEXT_PUBLIC_|VITE_|EXPO_PUBLIC_|REACT_APP_)[A-Z0-9_]*(SECRET|PRIVATE_KEY|API_KEY|ACCESS_TOKEN|AUTH_TOKEN|PASSWORD|DATABASE_URL|DB_PASS|_KEY|_JWT|_TOKEN)[A-Z0-9_]*\b`)
	// Case-sensitive on macOS `/Users/` so lowercase REST routes `/users/profile/...` never FP; case-insensitive on Windows drive paths!
	homePathRe     = regexp.MustCompile(`(/Users/[a-zA-Z0-9._-]+/|/home/[a-zA-Z0-9._-]+/|/root/[a-zA-Z0-9._-]+/|[A-Za-z]:[/\\](?i:Users)[/\\][a-zA-Z0-9._-]+[/\\])`)
	snapshotAutoRe = regexp.MustCompile(`(--updateSnapshot|--update-snapshots|--snapshot-update|UPDATE_SNAPS=1|INSTA_UPDATE=always|go\s+test\b[^\n]*\s-update\b|\b(jest|vitest)\b[^\n]*\s-u(\s|$))`)
	unsafeShellRe  = regexp.MustCompile(`(curl\s+[^|\n]+\|\s*(sh|bash)|wget\s+[^|\n]+\|\s*(sh|bash)|\b(bash|sh)\s+-c\s|\b(node|python3?)\s+-[ec]\s|\bpowershell\b[^\n]*\s-c\b)`)
	mcpSecretRe    = regexp.MustCompile(`"(?:API_KEY|TOKEN|SECRET|PASSWORD|OPENAI_API_KEY|ANTHROPIC_API_KEY|GITHUB_TOKEN|AWS_SECRET_ACCESS_KEY)"\s*:\s*"(sk-[A-Za-z0-9_-]{12,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|[A-Za-z0-9_/-]{20,})"`)
	mcpUnpinnedRe  = regexp.MustCompile(`(?i)"[^"]*(?:npx|uvx)(?:\.(?:cmd|exe))?"|npx\s+-y\s+[a-zA-Z0-9@/_-]+(?:\s|"|$)`)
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

	// 5. UNSAFE_MCP_CONFIG in *mcp.json / claude_desktop_config.json (JSON-aware for multi-line pinned npx/uvx!)
	if strings.HasSuffix(lower, "mcp.json") || strings.HasSuffix(lower, "claude_desktop_config.json") {
		unpinnedMCP := hasUnpinnedMCPServerJSON([]byte(headStr))
		reportedUnpinned := false
		for lineNum, line := range added {
			if unsafeShellRe.MatchString(line) {
				findings = append(findings, model.Finding{
					RuleID:   "UNSAFE_MCP_CONFIG",
					Category: "agent-sec",
					Severity: model.SevBlocker,
					File:     path,
					Line:     lineNum,
					Message:  "Unsafe shell pipe/execution in MCP configuration",
					FixHint:  "Invoke pinned package binaries directly without curl|sh or inline shell wrappers.",
				})
			} else if mcpSecretRe.MatchString(line) && !strings.Contains(line, "${") {
				findings = append(findings, model.Finding{
					RuleID:   "UNSAFE_MCP_CONFIG",
					Category: "agent-sec",
					Severity: model.SevBlocker,
					File:     path,
					Line:     lineNum,
					Message:  "Plaintext secret/token hardcoded in MCP configuration",
					FixHint:  "Reference environment variables (e.g. ${API_KEY}) instead of hardcoding secrets in MCP JSON.",
				})
			} else if unpinnedMCP && !reportedUnpinned && (mcpUnpinnedRe.MatchString(line) || strings.Contains(line, `"args"`) || strings.Contains(line, `"command"`)) {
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

// CheckRuleTampering blocks weakening/editing .loup/rules/*, .loup/sg-rules/*, .loup/baseline.json, or loup.toml inside a code/test commit.
func CheckRuleTampering(changedPaths []string) []model.Finding {
	return CheckRuleTamperingWithTOML(changedPaths, nil, nil)
}

// CheckRuleTamperingWithTOML enforces strict policy-commit separation while preventing Day-0 `loup init`
// self-sabotage (exempts pure setup/init commits ONLY when no prod/test code changed AND any newly added
// loup.toml does not weaken defaults!). Optional extraPolicyPaths protects custom `verify.baseline_path`.
func CheckRuleTamperingWithTOML(changedPaths []string, baseLoupTOML, headLoupTOML []byte, extraPolicyPaths ...string) []model.Finding {
	extraSet := make(map[string]bool, len(extraPolicyPaths))
	for _, ep := range extraPolicyPaths {
		if n := strings.ToLower(strings.TrimSpace(filepath.ToSlash(ep))); n != "" {
			extraSet[n] = true
		}
	}
	var policyFiles []string
	hasCodeOrTest := false
	hasNonSetupAIFile := false
	isNewSetup := len(baseLoupTOML) == 0
	for _, p := range changedPaths {
		p = filepath.ToSlash(p)
		l := strings.ToLower(p)
		if isPolicyFile(p) || extraSet[l] {
			policyFiles = append(policyFiles, p)
		} else if isLoupInitSetupFile(l, isNewSetup) {
			// Legitimate `loup init` setup targets (AGENTS.md, CLAUDE.md, hook configs, .gitattributes, manifest, docs).
			continue
		} else if isAIInstructionFile(l) {
			hasNonSetupAIFile = true
			hasCodeOrTest = true
		} else if !strings.HasSuffix(l, ".md") &&
			!strings.HasPrefix(l, ".loup/context/") &&
			!strings.HasPrefix(l, "docs/loup/") {
			hasCodeOrTest = true
		}
	}
	if len(policyFiles) == 0 {
		return nil
	}
	// If a brand-new loup.toml is added in a setup-only commit (no prod/test code), still block if it weakens defaults!
	if !hasCodeOrTest && !hasNonSetupAIFile {
		if len(baseLoupTOML) == 0 && len(headLoupTOML) > 0 && loupTOMLWeakensDefaults(headLoupTOML) {
			return []model.Finding{{
				RuleID:      "RULE_TAMPERING_IN_CODE_COMMIT",
				Category:    "agent-sec",
				Severity:    model.SevBlocker,
				HardBlocker: true,
				File:        config.DefaultFileName,
				Line:        1,
				Message:     "Newly added loup.toml weakens default security/verification guardrails",
				FixHint:     "Initialize loup.toml with safe defaults first; apply exclusions/disables in a dedicated reviewed policy commit.",
			}}
		}
		return nil
	}
	var out []model.Finding
	for _, pf := range policyFiles {
		// Allow harmless metadata-only loup.toml edits ([domains], [view], [docs], [analytics]) alongside code commits
		// ONLY when both base and head parse cleanly and zero security/verification policy fields changed!
		if strings.EqualFold(filepath.ToSlash(pf), config.DefaultFileName) &&
			len(baseLoupTOML) > 0 && len(headLoupTOML) > 0 &&
			!loupTOMLPolicyFieldsChanged(baseLoupTOML, headLoupTOML) {
			continue
		}
		out = append(out, model.Finding{
			RuleID:      "RULE_TAMPERING_IN_CODE_COMMIT",
			Category:    "agent-sec",
			Severity:    model.SevBlocker,
			HardBlocker: true,
			File:        pf,
			Line:        1,
			Message:     "Loup policy/rule file modified in the same commit as production or test code",
			FixHint:     "Change policy files (loup.toml, .loup/rules/*, .loup/baseline.json) in a dedicated policy-only commit.",
		})
	}
	return out
}

// loupTOMLPolicyFieldsChanged returns true if any security/verification policy field changed (or TOML fails to parse).
func loupTOMLPolicyFieldsChanged(baseRaw, headRaw []byte) bool {
	var bCfg, hCfg config.Config
	if err := toml.Unmarshal(baseRaw, &bCfg); err != nil {
		return true
	}
	if err := toml.Unmarshal(headRaw, &hCfg); err != nil {
		return true
	}
	if bCfg.Offline != hCfg.Offline ||
		bCfg.Hooks.AutoWrapAllow != hCfg.Hooks.AutoWrapAllow ||
		bCfg.Hooks.AutoWrap != hCfg.Hooks.AutoWrap ||
		bCfg.Hooks.JITContext != hCfg.Hooks.JITContext ||
		!slices.Equal(bCfg.Docs.KBDirs, hCfg.Docs.KBDirs) {
		return true
	}
	if !slices.Equal(bCfg.Git.IncludePaths, hCfg.Git.IncludePaths) ||
		!slices.Equal(bCfg.Git.ExcludePaths, hCfg.Git.ExcludePaths) ||
		bCfg.Git.DefaultBranch != hCfg.Git.DefaultBranch {
		return true
	}
	if bCfg.Verify.Mode != hCfg.Verify.Mode ||
		bCfg.Verify.Profile != hCfg.Verify.Profile ||
		bCfg.Verify.Blockers != hCfg.Verify.Blockers ||
		bCfg.Verify.BaselinePath != hCfg.Verify.BaselinePath ||
		bCfg.Verify.MutateOnRelease != hCfg.Verify.MutateOnRelease ||
		bCfg.Verify.AutoMutateHighRisk != hCfg.Verify.AutoMutateHighRisk ||
		bCfg.Verify.ZeroWaiversOnRelease != hCfg.Verify.ZeroWaiversOnRelease ||
		bCfg.Verify.PhantomPackageCheck != hCfg.Verify.PhantomPackageCheck ||
		bCfg.Verify.SQLDialect != hCfg.Verify.SQLDialect ||
		bCfg.Verify.MutateCmd != hCfg.Verify.MutateCmd ||
		!slices.Equal(bCfg.Verify.DisabledRules, hCfg.Verify.DisabledRules) {
		return true
	}
	if len(bCfg.Scopes) != len(hCfg.Scopes) {
		return true
	}
	for k, bs := range bCfg.Scopes {
		hs, ok := hCfg.Scopes[k]
		if !ok || bs.Enforcement != hs.Enforcement || !slices.Equal(bs.Paths, hs.Paths) {
			return true
		}
	}
	return false
}

func isLoupInitSetupFile(l string, isNewSetup bool) bool {
	switch l {
	case "readme.md", ".gitattributes", ".loup/.manifest.json", ".loup/tuning-state.toml", ".loup/memory.md", ".loup/memory.jsonl":
		return true
	case "agents.md", "claude.md",
		".claude/settings.json", ".codex/hooks.json", ".cursor/hooks.json",
		".opencode/plugins/loup-hook.js",
		".claude/skills/loup/skill.md", ".cursor/rules/loup.mdc",
		".mcp.json":
		// SECURITY: Executable hooks, MCP configs, and root AI instructions are ONLY exempt during Day-0 init!
		return isNewSetup
	}
	return false
}

func loupTOMLWeakensDefaults(raw []byte) bool {
	var parsed config.Config
	if err := toml.Unmarshal(raw, &parsed); err != nil {
		return true
	}
	bp := strings.TrimSpace(filepath.ToSlash(parsed.Verify.BaselinePath))
	if parsed.Offline || len(parsed.Verify.DisabledRules) > 0 || len(parsed.Git.ExcludePaths) > 0 ||
		len(parsed.Git.IncludePaths) > 0 ||
		strings.TrimSpace(parsed.Verify.MutateCmd) != "" ||
		(bp != "" && bp != ".loup/baseline.json") ||
		strings.EqualFold(strings.TrimSpace(parsed.Verify.Mode), "fast") ||
		strings.EqualFold(strings.TrimSpace(parsed.Verify.Profile), "prototype") ||
		parsed.Hooks.AutoWrapAllow {
		return true
	}
	for _, sc := range parsed.Scopes {
		if strings.EqualFold(sc.Enforcement, "advisory") {
			return true
		}
	}
	return false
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
// - Allows single U+FE0F directly after an emoji base rune and U+200D between two emoji runes (0% FP on emoji!).
// - Blocks >=2 consecutive Variation Selectors (GlassWorm), U+FE00..U+FE0E, U+E0100..U+E01EF,
//   Unicode Tags (U+E0000..U+E007F), Bidi overrides (U+202A..U+202E, U+2066..U+2069), and stray ZW chars in code.
func detectUnicodeBackdoor(path, content string) (model.Finding, bool) {
	return detectUnicodeBackdoorExcluded(path, content, false)
}

func detectUnicodeBackdoorExcluded(path, content string, excluded bool) (model.Finding, bool) {
	lpath := strings.ToLower(filepath.ToSlash(path))
	skipZeroWidth := excluded && !isAIInstructionFile(lpath) && !isPolicyFile(lpath)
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

func isAIInstructionFile(l string) bool {
	l = strings.ToLower(filepath.ToSlash(l))
	return l == "claude.md" || l == "agents.md" || l == "gemini.md" ||
		l == ".cursorrules" || l == ".windsurfrules" || l == ".clinerules" ||
		strings.HasPrefix(l, ".cursor/rules/") ||
		strings.HasPrefix(l, ".claude/skills/") ||
		strings.HasPrefix(l, ".claude/commands/") ||
		strings.HasPrefix(l, ".agents/skills/") ||
		strings.HasPrefix(l, ".codex/") ||
		strings.HasPrefix(l, ".github/instructions/") ||
		l == ".github/copilot-instructions.md"
}

// IsPolicyFile reports whether path is a protected Loup policy/rule/CI file.
func IsPolicyFile(p string) bool {
	return isPolicyFile(p)
}

func isPolicyFile(p string) bool {
	l := strings.ToLower(filepath.ToSlash(p))
	return l == "loup.toml" ||
		l == ".loup/baseline.json" ||
		l == ".loup/filters.toml" ||
		l == ".claude/settings.local.json" ||
		strings.HasPrefix(l, ".loup/rules/") ||
		strings.HasPrefix(l, ".loup/sg-rules/") ||
		strings.HasPrefix(l, ".loup/languages/") ||
		l == ".github/workflows/loup-check.yml" ||
		l == ".gitlab-ci.loup.yml"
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
	if isAIInstructionFile(l) || isPolicyFile(l) {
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
	if strings.HasSuffix(l, ".md") || astcore.IsTestFile(l) ||
		strings.HasPrefix(base, "dockerfile") || strings.HasPrefix(base, "containerfile") ||
		strings.HasPrefix(base, "docker-compose") || strings.HasPrefix(base, "compose.") {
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
