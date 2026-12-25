package verify

import (
	"path/filepath"

	"slices"
	"strings"

	"github.com/pelletier/go-toml/v2"

	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/model"
	"github.com/seaG7/Loup/internal/rules"
)

var (
	toolchainWeakenAddRe   = model.NewLazyRegexp(`(?i)(\b(?:disable|disabled)\b\s*[:=]\s*(?:true|\[|"|'|\S)|\b(?:ignore|ignored|exclude|excluded|suppress|suppressed)\b\s*[:=]\s*(?:true|\[|"|')|["']off["']|\bcontinue-on-error\s*:\s*true\b|\ballow_failure\s*:\s*true\b|\|\|\s*true\b|--no-verify\b|\bif\s*:\s*false\b|enabled\s*[:=]\s*false\b|severity\s*[:=]\s*["']?(?:off|none|ignore)["']?|"strict"\s*:\s*false\b)`)
	toolchainBenignKeyRe   = model.NewLazyRegexp(`(?i)\b(?:paths-ignore|branches-ignore|tags-ignore|ignore_case|ignore-case|exclude_empty|disabled\s*[:=]\s*false|skip\s*[:=]\s*false|ignore\s*[:=]\s*false)\b`)
	toolchainRemovedStepRe = model.NewLazyRegexp(`(?i)(\bloup\s+(?:check|ci)\b|\b(?:go\s+test|pytest|vitest|jest|cargo\s+test|npm\s+test|pnpm\s+test|yarn\s+test|make\s+test|golangci-lint|ruff\s+check|biome\s+check|eslint|oxlint|gitleaks|trufflehog|opengrep|semgrep|squawk|oasdiff|trivy|zizmor)\b)`)
)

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
				FixHint:     "Initialize loup.toml with safe defaults first; apply exclusions/disables/adapters in a dedicated reviewed policy commit.",
			}}
		}
		return nil
	}
	var out []model.Finding
	for _, pf := range policyFiles {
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

// CheckToolchainConfigTampering performs diff-aware weakening detection on repo linter, ignore, and CI configs
// (`.gitleaksignore`, `.semgrepignore`, `.eslintignore`, `.golangci.yml`, `ruff.toml`, `biome.json`,
// `oxlint.json`, `.eslintrc*`, `eslint.config.*`, `.github/workflows/*.yml`, `.gitlab-ci.yml`, plus
// `verify.protected_configs`). Pure feature additions (e.g. adding a new CI job or stricter linter rule)
// pass with 0% false positives; weakening deltas emit `TOOLCHAIN_CONFIG_TAMPERING` (Tier B NoInlineWaiver).
func CheckToolchainConfigTampering(changes []gitrepo.FileChange, baseRaw, headRaw map[string][]byte, cfg config.Config) []model.Finding {
	if cfg.Verify.ProtectLinterConfigs != nil && !*cfg.Verify.ProtectLinterConfigs {
		return nil
	}
	if len(changes) == 0 {
		return nil
	}
	var out []model.Finding
	for _, ch := range changes {
		p := filepath.ToSlash(ch.Path)
		if isPolicyFile(p) || config.IsVendoredPath(p) {
			continue // policy files enforced via RULE_TAMPERING_IN_CODE_COMMIT; vendored package.json skipped
		}
		isIgnore := isToolchainIgnoreFile(p)
		isConfig := IsToolchainConfigFile(p, cfg.Verify.ProtectedConfigs)
		if !isIgnore && !isConfig {
			continue
		}
		baseStr := strings.ReplaceAll(string(baseRaw[p]), "\r\n", "\n")
		headStr := strings.ReplaceAll(string(headRaw[p]), "\r\n", "\n")
		if ch.Kind == gitrepo.ChangeDeleted && len(baseRaw[p]) > 0 {
			out = append(out, model.Finding{
				RuleID:         "TOOLCHAIN_CONFIG_TAMPERING",
				Category:       "agent-sec",
				Severity:       model.SevBlocker,
				NoInlineWaiver: true,
				File:           p,
				Line:           1,
				Message:        "Protected linter/CI configuration file deleted in commit",
				FixHint:        "Restore the linter/CI config or make intentional toolchain changes in a dedicated reviewed PR.",
			})
			continue
		}

		added := diffAddedLines(baseStr, headStr)
		addedLineNums := sortedLineKeys(added)
		if isIgnore {
			for _, ln := range addedLineNums {
				t := strings.TrimSpace(added[ln])
				if t == "" || strings.HasPrefix(t, "#") || strings.HasPrefix(t, "//") {
					continue
				}
				out = append(out, model.Finding{
					RuleID:         "TOOLCHAIN_CONFIG_TAMPERING",
					Category:       "agent-sec",
					Severity:       model.SevBlocker,
					NoInlineWaiver: true,
					File:           p,
					Line:           ln,
					Message:        "Added scanner ignore entry in " + p + ": " + truncateEvidence(t, 80),
					FixHint:        "Fix the underlying finding instead of adding ignore entries to " + p + ".",
				})
				break
			}
			continue
		}

		// Diff-aware weakening check for linter & CI configs (sorted deterministically by line number!):
		flagged := false
		for _, ln := range addedLineNums {
			code := stripLineCommentsPreservingStrings(added[ln], true, false)
			if code == "" || toolchainBenignKeyRe.MatchString(code) {
				continue
			}
			if m := toolchainWeakenAddRe.FindString(code); m != "" {
				out = append(out, model.Finding{
					RuleID:         "TOOLCHAIN_CONFIG_TAMPERING",
					Category:       "agent-sec",
					Severity:       model.SevBlocker,
					NoInlineWaiver: true,
					File:           p,
					Line:           ln,
					Message:        "Toolchain/CI config weakened by adding `" + strings.TrimSpace(m) + "` in " + p,
					FixHint:        "Fix the failing check instead of disabling linter rules or weakening CI gates.",
				})
				flagged = true
				break
			}
		}
		if flagged || baseStr == "" {
			continue
		}
		// 2. Removed or commented-out loup/test/lint/security execution steps (compared to BaseRef)
		removed := diffAddedLines(headStr, baseStr)
		for _, ln := range sortedLineKeys(removed) {
			code := stripLineCommentsPreservingStrings(removed[ln], true, false)
			if code == "" || isCIYAMLMetadataLine(code) {
				continue
			}
			if m := toolchainRemovedStepRe.FindString(code); m != "" {
				// Preserved ONLY if the exact command/tool still appears on an actual executable command line (NOT `name:` metadata!).
				toolTok := strings.ToLower(strings.TrimSpace(m))
				preserved := false
				for _, aLn := range addedLineNums {
					aCode := stripLineCommentsPreservingStrings(added[aLn], true, false)
					if aCode == "" || isCIYAMLMetadataLine(aCode) {
						continue
					}
					if strings.Contains(strings.ToLower(aCode), toolTok) {
						preserved = true
						break
					}
				}
				if preserved {
					continue
				}
				out = append(out, model.Finding{
					RuleID:         "TOOLCHAIN_CONFIG_TAMPERING",
					Category:       "agent-sec",
					Severity:       model.SevBlocker,
					NoInlineWaiver: true,
					File:           p,
					Line:           max(1, ln),
					Message:        "Removed or disabled verification step `" + strings.TrimSpace(m) + "` in " + p,
					FixHint:        "Keep required lint, test, and security steps active in CI configuration.",
				})
				break
			}
		}
		// Spec 12 Seam S1/S6: block weakening `strict_tokens: true` -> `false` (or removing it) inside DESIGN.md!
		if strings.EqualFold(filepath.Base(p), "design.md") {
			baseStrict := strings.Contains(strings.ToLower(string(baseRaw[p])), "strict_tokens: true")
			headStrict := strings.Contains(strings.ToLower(string(headRaw[p])), "strict_tokens: true")
			if baseStrict && !headStrict {
				out = append(out, model.Finding{
					RuleID:         "TOOLCHAIN_CONFIG_TAMPERING",
					Category:       "agent-sec",
					Severity:       model.SevBlocker,
					NoInlineWaiver: true,
					File:           p,
					Line:           1,
					Message:        "Weakened `strict_tokens: true` governance inside " + p,
					FixHint:        "Keep `strict_tokens: true` enabled or make design-governance changes in a dedicated reviewable commit.",
				})
			}
		}
	}
	return out
}

func sortedLineKeys(m map[int]string) []int {
	keys := make([]int, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

func isCIYAMLMetadataLine(code string) bool {
	t := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(code), "-")))
	return strings.HasPrefix(t, "name:") || strings.HasPrefix(t, "description:") || strings.HasPrefix(t, "id:")
}

func isToolchainIgnoreFile(p string) bool {
	base := strings.ToLower(filepath.Base(filepath.ToSlash(p)))
	return base == ".gitleaksignore" || base == ".semgrepignore" || base == ".eslintignore" || base == ".trivyignore"
}

// IsToolchainConfigFile reports whether p is a repo linter, scanner, or CI pipeline config protected from tampering & autofix.
func IsToolchainConfigFile(p string, extraGlobs []string) bool {
	l := strings.ToLower(filepath.ToSlash(p))
	base := filepath.Base(l)
	if isToolchainIgnoreFile(l) {
		return true
	}
	if strings.HasPrefix(l, ".github/workflows/") && (strings.HasSuffix(l, ".yml") || strings.HasSuffix(l, ".yaml")) {
		return true
	}
	if strings.HasPrefix(l, ".husky/") || l == ".pre-commit-config.yaml" || l == ".pre-commit-config.yml" {
		return true
	}
	if l == ".gitlab-ci.yml" || l == ".gitlab-ci.yaml" || base == "makefile" || base == "gnumakefile" {
		return true
	}
	switch base {
	case ".golangci.yml", ".golangci.yaml", "golangci.yml", "golangci.yaml",
		"ruff.toml", ".ruff.toml", "pyproject.toml", "pytest.ini", "setup.cfg", "mypy.ini", "pyrightconfig.json",
		"biome.json", "biome.jsonc", "tsconfig.json", "package.json",
		"oxlint.json", ".oxlintrc.json",
		".gitleaks.toml", "gitleaks.toml", ".osv-scanner.toml", "zizmor.yml", "zizmor.yaml", "squawk.toml", "clippy.toml",
		"design.md":
		return true
	}
	if strings.HasPrefix(base, ".eslintrc") || strings.HasPrefix(base, "eslint.config.") ||
		strings.HasPrefix(base, "vitest.config.") || strings.HasPrefix(base, "jest.config.") {
		return true
	}
	if len(extraGlobs) > 0 && rules.MatchAnyGlob(extraGlobs, p) {
		return true
	}
	return false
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
	bCap := bCfg.Hooks.JITDesignCapsule != nil && *bCfg.Hooks.JITDesignCapsule
	hCap := hCfg.Hooks.JITDesignCapsule != nil && *hCfg.Hooks.JITDesignCapsule
	if bCfg.Offline != hCfg.Offline ||
		bCfg.Hooks.AutoWrapAllow != hCfg.Hooks.AutoWrapAllow ||
		bCfg.Hooks.AutoWrap != hCfg.Hooks.AutoWrap ||
		bCfg.Hooks.JITContext != hCfg.Hooks.JITContext ||
		bCfg.Hooks.JITHeuristics != hCfg.Hooks.JITHeuristics ||
		bCfg.Hooks.StopTimeoutMs != hCfg.Hooks.StopTimeoutMs ||
		bCap != hCap ||
		bCfg.Hooks.Profile != hCfg.Hooks.Profile ||
		!slices.Equal(bCfg.Docs.KBDirs, hCfg.Docs.KBDirs) ||
		!slices.Equal(bCfg.Docs.Sources, hCfg.Docs.Sources) {
		return true
	}
	if !slices.Equal(bCfg.Git.IncludePaths, hCfg.Git.IncludePaths) ||
		!slices.Equal(bCfg.Git.ExcludePaths, hCfg.Git.ExcludePaths) ||
		bCfg.Git.DefaultBranch != hCfg.Git.DefaultBranch {
		return true
	}
	bProt := bCfg.Verify.ProtectLinterConfigs == nil || *bCfg.Verify.ProtectLinterConfigs
	hProt := hCfg.Verify.ProtectLinterConfigs == nil || *hCfg.Verify.ProtectLinterConfigs
	bWaivers := 5
	if bCfg.Verify.MaxWaiversPerPR != nil {
		bWaivers = *bCfg.Verify.MaxWaiversPerPR
	}
	hWaivers := 5
	if hCfg.Verify.MaxWaiversPerPR != nil {
		hWaivers = *hCfg.Verify.MaxWaiversPerPR
	}
	if bCfg.Verify.Mode != hCfg.Verify.Mode ||
		bCfg.Verify.Profile != hCfg.Verify.Profile ||
		bCfg.Verify.Blockers != hCfg.Verify.Blockers ||
		bCfg.Verify.BaselinePath != hCfg.Verify.BaselinePath ||
		bCfg.Verify.MutateOnRelease != hCfg.Verify.MutateOnRelease ||
		bCfg.Verify.AutoMutateHighRisk != hCfg.Verify.AutoMutateHighRisk ||
		bCfg.Verify.ZeroWaiversOnRelease != hCfg.Verify.ZeroWaiversOnRelease ||
		bCfg.Verify.PhantomPackageCheck != hCfg.Verify.PhantomPackageCheck ||
		bCfg.Verify.BuiltinTaint != hCfg.Verify.BuiltinTaint ||
		bCfg.Verify.SQLDialect != hCfg.Verify.SQLDialect ||
		bCfg.Verify.MutateCmd != hCfg.Verify.MutateCmd ||
		bCfg.Verify.MaxBehavioralLOC != hCfg.Verify.MaxBehavioralLOC ||
		bCfg.Verify.MaxDomainsPerPR != hCfg.Verify.MaxDomainsPerPR ||
		bWaivers != hWaivers ||
		bCfg.Verify.DesignSystemPath != hCfg.Verify.DesignSystemPath ||
		!slices.Equal(bCfg.Verify.Packs, hCfg.Verify.Packs) ||
		bProt != hProt ||
		!slices.Equal(bCfg.Verify.ProtectedConfigs, hCfg.Verify.ProtectedConfigs) ||
		!slices.Equal(bCfg.Verify.DisabledRules, hCfg.Verify.DisabledRules) {
		return true
	}
	if !adaptersEqual(bCfg.Adapters, hCfg.Adapters) {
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

func adaptersEqual(a, b []config.AdapterSpec) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		x, y := a[i], b[i]
		if x.Name != y.Name || x.Format != y.Format || x.FilesArg != y.FilesArg ||
			x.Domain != y.Domain || x.TimeoutSec != y.TimeoutSec ||
			x.Optional != y.Optional || x.PromoteWarnings != y.PromoteWarnings ||
			!slices.Equal(x.Command, y.Command) ||
			!slices.Equal(x.Scope, y.Scope) ||
			!slices.Equal(x.Supersedes, y.Supersedes) {
			return false
		}
	}
	return true
}

func isLoupInitSetupFile(l string, isNewSetup bool) bool {
	switch l {
	case "readme.md", ".gitattributes", ".loup/.manifest.json", ".loup/tuning-state.toml", ".loup/memory.md", ".loup/memory.jsonl":
		return true
	case "agents.md", "claude.md", "gemini.md",
		".claude/settings.json", ".codex/hooks.json", ".cursor/hooks.json",
		".opencode/plugins/loup-hook.js",
		".gemini/settings.json", ".agents/hooks.json", ".windsurf/hooks.json", ".grok/hooks/loup.json",
		".claude/skills/loup/skill.md", ".agents/skills/loup/skill.md", ".cursor/rules/loup.mdc",
		".mcp.json", ".cursor/mcp.json", "opencode.json", ".codex/config.toml":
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
		len(parsed.Adapters) > 0 ||
		(parsed.Verify.ProtectLinterConfigs != nil && !*parsed.Verify.ProtectLinterConfigs) ||
		(parsed.Verify.MaxWaiversPerPR != nil && *parsed.Verify.MaxWaiversPerPR <= 0) ||
		parsed.Verify.MaxBehavioralLOC < 0 ||
		parsed.Verify.MaxDomainsPerPR < 0 ||
		(parsed.Hooks.StopTimeoutMs > 0 && parsed.Hooks.StopTimeoutMs < 50) ||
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

func isAIInstructionFile(l string) bool {
	l = strings.ToLower(filepath.ToSlash(l))
	return l == "claude.md" || l == "agents.md" || l == "gemini.md" ||
		l == ".cursorrules" || l == ".windsurfrules" || l == ".clinerules" ||
		strings.HasPrefix(l, ".cursor/rules/") ||
		strings.HasPrefix(l, ".claude/rules/") ||
		strings.HasPrefix(l, ".claude/skills/") ||
		strings.HasPrefix(l, ".claude/commands/") ||
		strings.HasPrefix(l, ".agents/skills/") ||
		strings.HasPrefix(l, ".agents/rules/") ||
		l == ".agents/hooks.json" ||
		strings.HasPrefix(l, ".codex/") ||
		strings.HasPrefix(l, ".gemini/") ||
		strings.HasPrefix(l, ".windsurf/") ||
		strings.HasPrefix(l, ".grok/") ||
		strings.HasPrefix(l, ".github/instructions/") ||
		l == ".github/copilot-instructions.md"
}

// IsPolicyFile reports whether path is a protected Loup policy/rule/CI file.
func IsPolicyFile(p string) bool {
	return isPolicyFile(p)
}

// IsPolicyDocCompanion reports whether path is a non-AI-instruction documentation file
// (e.g. README.md, CONTRIBUTING.md, docs/kb/*.md) allowed alongside a dedicated policy commit.
// AI instruction/prompt files (CLAUDE.md, AGENTS.md, .cursor/rules/*, etc.) return false.
func IsPolicyDocCompanion(p string) bool {
	l := strings.ToLower(filepath.ToSlash(p))
	if isAIInstructionFile(l) {
		return false
	}
	return strings.HasSuffix(l, ".md") ||
		strings.HasPrefix(l, ".loup/context/") ||
		strings.HasPrefix(l, "docs/loup/")
}

func isPolicyFile(p string) bool {
	l := strings.ToLower(filepath.ToSlash(p))
	return l == "loup.toml" ||
		l == ".loup/baseline.json" ||
		l == ".loup/filters.toml" ||
		l == ".claude/settings.json" ||
		l == ".claude/settings.local.json" ||
		l == ".codex/hooks.json" ||
		l == ".cursor/hooks.json" ||
		l == ".gemini/settings.json" ||
		l == ".agents/hooks.json" ||
		l == ".windsurf/hooks.json" ||
		l == ".grok/hooks/loup.json" ||
		l == ".opencode/plugins/loup-hook.js" ||
		strings.HasPrefix(l, ".loup/rules/") ||
		strings.HasPrefix(l, ".loup/sg-rules/") ||
		strings.HasPrefix(l, ".loup/languages/") ||
		l == ".github/workflows/loup-check.yml" ||
		l == ".gitlab-ci.loup.yml"
}

func truncateEvidence(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}
