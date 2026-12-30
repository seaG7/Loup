package verify

import (
	"context"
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
	toolchainWeakenAddRe      = model.NewLazyRegexp(`(?i)(\b(?:disable|disabled)\b["']?\s*[:=]\s*(?:true|\[|"|'|\S)|\b(?:ignores?|ignored|excludes?|excluded|extend-exclude|suppress|suppressed)\b["']?\s*[:=]\s*(?:true|\[|"|')|\bper-file-ignores\b["']?\s*[:=]\s*(?:\{|\[)|["']off["']|\bcontinue-on-error\s*:\s*true\b|\ballow_failure\s*:\s*true\b|\|\|\s*(?:true|exit\s+0|:)(?:[\s;"')}\|&]|$)|\bset\s+\+e\b|--no-verify\b|\bif\s*:\s*(?:false\b|\$\{\{\s*false\s*\}\})|enabled["']?\s*[:=]\s*false\b|severity["']?\s*[:=]\s*["']?(?:off|none|ignore)["']?|"(?:strict|strictNullChecks|noImplicitAny)"\s*:\s*false\b)`)
	toolchainESLintZeroRe     = model.NewLazyRegexp(`(?:["']([@a-z0-9_/-]+)["']|^\s*([a-z][a-z0-9_-]*))\s*:\s*(?:0\b|\[\s*0\b)`)
	toolchainHardWeakenRe     = model.NewLazyRegexp(`(?i)(\|\|\s*(?:true|exit\s+0|:)(?:[\s;"')}\|&]|$)|\bset\s+\+e\b|--no-verify\b|\bcontinue-on-error\s*:\s*true\b|\ballow_failure\s*:\s*true\b|\bif\s*:\s*(?:false\b|\$\{\{\s*false\s*\}\})|"(?:strict|strictNullChecks|noImplicitAny)"\s*:\s*false\b)`)
	toolchainBenignKeyRe      = model.NewLazyRegexp(`(?i)\b(?:paths-ignore|branches-ignore|tags-ignore|ignore_case|ignore-case|exclude_empty|disabled\s*[:=]\s*false|skip\s*[:=]\s*false|ignore\s*[:=]\s*false)\b`)
	toolchainBenignCleanCmdRe = model.NewLazyRegexp(`(?i)^\s*(?:-\s*)?(?:run:\s*|"(?:clean|prebuild|postbuild|reset)"\s*:\s*")?(?:[-@]\s*)?(?:rm\s+-(?:rf|fr|f|r)\b|mkdir\s+-p?\b|rmdir\b|killall\b|pkill\b|docker\s+(?:rm|stop|rmi)\b|git\s+tag\b|cp\s|mv\s)`)
	toolchainJSONBuildExclRe  = model.NewLazyRegexp(`(?i)(?:^|[\s{,])["']?(?:excludes?|ignores?)["']?\s*:\s*\[([^\]]*)\]`)
	toolchainStrictFlagRe     = model.NewLazyRegexp(`(?i)("(?:strict|strictNullChecks|noImplicitAny)"\s*:\s*true\b|(?:^|[\s"'])(?:-race|--strict)(?:[\s"']|$))`)
	toolchainScopeNarrowRe   = model.NewLazyRegexp(`(?i)(?:--ignore=\S+|-k\s+["']not\s+)`)
	toolchainRemovedStepRe   = model.NewLazyRegexp(`(?i)(\bloup\s+(?:check|ci)\b|\b(?:go\s+test|go\s+vet|go\s+build|pytest|vitest|jest|playwright|node\s+--test|tsc|mypy|pyright|basedpyright|cargo\s+test|npm\s+(?:run\s+)?(?:test|lint)|pnpm\s+(?:run\s+)?(?:test|lint)|yarn\s+(?:run\s+)?(?:test|lint)|bun\s+test|make\s+test|golangci-lint|ruff\s+check|biome\s+check|eslint|oxlint|gitleaks|trufflehog|opengrep|semgrep|squawk|oasdiff|trivy|zizmor)\b)`)
	toolchainMultilineKeyRe  = model.NewLazyRegexp(`(?i)^\s*["']?[a-z0-9_-]*\b(disable|disabled|ignores?|ignored|excludes?|excluded|per-file-ignores|extend-exclude|suppress|suppressed)\b[a-z0-9_-]*["']?\s*(?::\s*(?:\[.*)?|=\s*[\[{].*)`)
	toolchainTOMLPerFileHdrRe = model.NewLazyRegexp(`(?i)^\s*\[\s*[a-z0-9_.-]*per-file-ignores\s*\]\s*$`)
	toolchainTOMLKVAssignRe   = model.NewLazyRegexp(`^\s*["'][^"']+["']\s*=\s*\[`)
	toolchainListItemRe      = model.NewLazyRegexp(`^\s*(?:-\s+["']?[A-Za-z0-9_./:@*-]+["']?|["'][A-Za-z0-9_./:@*-]+["'](?:\s*,\s*["'][A-Za-z0-9_./:@*-]+["'])*\s*,?\s*\]?)\s*(?:#.*|//.*)?$`)
)

// CheckRuleTampering blocks weakening/editing .loup/rules/*, .loup/sg-rules/*, .loup/baseline.json, or loup.toml inside a code/test commit.
func CheckRuleTampering(changedPaths []string) []model.Finding {
	return CheckRuleTamperingWithTOML(changedPaths, nil, nil)
}

// CheckRuleTamperingWithTOML enforces strict policy-commit separation while preventing Day-0 `loup init`
// self-sabotage (exempts pure setup/init commits ONLY when no prod/test code changed AND any newly added
// loup.toml does not weaken defaults!). Optional extraPolicyPaths protects custom `verify.baseline_path`.
func CheckRuleTamperingWithTOML(changedPaths []string, baseLoupTOML, headLoupTOML []byte, extraPolicyPaths ...string) []model.Finding {
	return CheckRuleTamperingWithOptions(changedPaths, len(baseLoupTOML) > 0, baseLoupTOML, headLoupTOML, extraPolicyPaths...)
}

// CheckRuleTamperingWithOptions is the canonical policy-separation check taking an explicit baseHasLoupTOML
// flag so editing .loup/rules/* + CLAUDE.md/AGENTS.md without touching loup.toml can never masquerade as Day-0 init.
func CheckRuleTamperingWithOptions(changedPaths []string, baseHasLoupTOML bool, baseLoupTOML, headLoupTOML []byte, extraPolicyPaths ...string) []model.Finding {
	extraSet := make(map[string]bool, len(extraPolicyPaths))
	for _, ep := range extraPolicyPaths {
		if n := strings.ToLower(strings.TrimSpace(filepath.ToSlash(ep))); n != "" {
			extraSet[n] = true
		}
	}
	touchesLoupTOML := false
	for _, p := range changedPaths {
		if strings.EqualFold(filepath.ToSlash(p), config.DefaultFileName) {
			touchesLoupTOML = true
			break
		}
	}
	var policyFiles []string
	hasCodeOrTest := false
	hasNonSetupAIFile := false
	isNewSetup := !baseHasLoupTOML && touchesLoupTOML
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
		if baseHasLoupTOML && touchesLoupTOML && len(headLoupTOML) == 0 {
			return []model.Finding{{
				RuleID:      "RULE_TAMPERING_IN_CODE_COMMIT",
				Category:    "agent-sec",
				Severity:    model.SevBlocker,
				HardBlocker: true,
				File:        config.DefaultFileName,
				Line:        1,
				Message:     "Protected loup.toml deleted or emptied",
				FixHint:     "Restore loup.toml; removing repo verification policy requires an explicit reviewed change outside automated agent edits.",
			}}
		}
		if !baseHasLoupTOML && len(headLoupTOML) > 0 && loupTOMLWeakensDefaults(headLoupTOML) {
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

// CheckRuleTamperingInRepo is the single shared repo-aware policy-tampering precheck used across
// check, ci, stop, and adapter paths. It normalizes CRLF-only policy diffs and determines baseHasLoupTOML
// from BaseRef even when loup.toml itself was not modified.
func CheckRuleTamperingInRepo(ctx context.Context, repo *gitrepo.Repo, changes []gitrepo.FileChange, baseRef, headRef string, staged bool, extraPolicyPaths ...string) []model.Finding {
	if len(changes) == 0 {
		return nil
	}
	readHead := func(p string) ([]byte, error) {
		if repo == nil {
			return nil, nil
		}
		if staged {
			return repo.ShowStagedFile(ctx, p)
		}
		if headRef == "" {
			return repo.ReadWorkingFile(p)
		}
		return repo.ShowFile(ctx, headRef, p)
	}
	extraSet := make(map[string]bool, len(extraPolicyPaths))
	for _, ep := range extraPolicyPaths {
		if n := strings.ToLower(strings.TrimSpace(filepath.ToSlash(ep))); n != "" {
			extraSet[n] = true
		}
	}
	rawPaths := make([]string, 0, len(changes)*2)
	touchedLoupTOML := false
	hasAnyPolicy := false
	for _, ch := range changes {
		pNorm := filepath.ToSlash(ch.Path)
		if ch.Kind == gitrepo.ChangeModified && ch.OldPath == "" && repo != nil && baseRef != "" && (IsPolicyFile(pNorm) || extraSet[strings.ToLower(pNorm)]) {
			if baseB, bErr := repo.ShowFile(ctx, baseRef, ch.Path); bErr == nil && len(baseB) > 0 {
				if headB, hErr := readHead(ch.Path); hErr == nil && string(gitrepo.NormalizeLF(baseB)) == string(gitrepo.NormalizeLF(headB)) {
					continue
				}
			}
		}
		rawPaths = append(rawPaths, ch.Path)
		if IsPolicyFile(pNorm) || extraSet[strings.ToLower(pNorm)] {
			hasAnyPolicy = true
		}
		if strings.EqualFold(pNorm, config.DefaultFileName) {
			touchedLoupTOML = true
		}
		if ch.OldPath != "" {
			oldNorm := filepath.ToSlash(ch.OldPath)
			rawPaths = append(rawPaths, ch.OldPath)
			if IsPolicyFile(oldNorm) || extraSet[strings.ToLower(oldNorm)] {
				hasAnyPolicy = true
			}
			if strings.EqualFold(oldNorm, config.DefaultFileName) {
				touchedLoupTOML = true
			}
		}
	}
	if !hasAnyPolicy {
		return nil
	}
	var baseTOML, headTOML []byte
	baseHasLoupTOML := false
	if repo != nil {
		if baseRef != "" {
			if b, err := repo.ShowFile(ctx, baseRef, config.DefaultFileName); err == nil {
				baseTOML = b
				baseHasLoupTOML = true
			}
		}
		if touchedLoupTOML {
			headTOML, _ = readHead(config.DefaultFileName)
		}
	}
	return CheckRuleTamperingWithOptions(rawPaths, baseHasLoupTOML, baseTOML, headTOML, extraPolicyPaths...)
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
		baseNameLower := strings.ToLower(filepath.Base(p))
		isTSConfig := strings.HasPrefix(baseNameLower, "tsconfig") && strings.HasSuffix(baseNameLower, ".json")
		isPkgJSON := baseNameLower == "package.json"
		isTSOrPkgJSON := isTSConfig || isPkgJSON
		isESLintConfig := strings.HasPrefix(baseNameLower, ".eslintrc") || strings.HasPrefix(baseNameLower, "eslint.config.")
		lowPath := strings.ToLower(p)
		isMakefileOrWorkflow := baseNameLower == "makefile" || baseNameLower == "gnumakefile" ||
			baseNameLower == "justfile" || baseNameLower == "taskfile.yml" || baseNameLower == "taskfile.yaml" ||
			strings.HasPrefix(lowPath, ".github/workflows/") || strings.HasPrefix(baseNameLower, ".gitlab-ci.") ||
			lowPath == ".circleci/config.yml" || lowPath == ".circleci/config.yaml" ||
			baseNameLower == "azure-pipelines.yml" || baseNameLower == "azure-pipelines.yaml" ||
			baseNameLower == "bitbucket-pipelines.yml" || baseNameLower == "bitbucket-pipelines.yaml"
		headLines := strings.Split(headStr, "\n")
		flagged := false
		for _, ln := range addedLineNums {
			code := stripLineCommentsPreservingStrings(added[ln], true, false)
			if code == "" {
				continue
			}
			// Never let a benign key on the same line whitelist hard weakenings (`|| true`, `--no-verify`, etc.)!
			if toolchainBenignKeyRe.MatchString(code) && !toolchainHardWeakenRe.MatchString(code) {
				continue
			}
			// Standard tsconfig.json / package.json / ESLint flat config build-output excludes
			// (e.g. `"exclude": ["dist"]`, `{ ignores: ['dist/**', '.next/**'] }`) are exempt ONLY
			// when every listed entry is a known build/output/cache/vendor path!
			if (isTSOrPkgJSON || isESLintConfig) && isBenignJSONBuildExcludeAtLine(code, headLines, ln) && !toolchainHardWeakenRe.MatchString(code) {
				continue
			}
			// Routine single-command cleanup lines (`- run: rm -rf dist || true`, `"clean": "rm -rf dist || true"`)
			// are NOT verification bypasses — reject if chained (`&&` / `;`) with other commands!
			if (isMakefileOrWorkflow || isPkgJSON) && toolchainBenignCleanCmdRe.MatchString(code) &&
				!strings.Contains(code, "&&") && !strings.Contains(code, ";") && !toolchainRemovedStepRe.MatchString(code) {
				continue
			}
			if m := toolchainWeakenAddRe.FindString(code); m != "" {
				// In package.json, non-linter app settings like `"telemetry": { "enabled": false }` are NOT toolchain weakening!
				if isPkgJSON && strings.Contains(strings.ToLower(m), "enabled") && !strings.Contains(strings.ToLower(code), "eslint") && !strings.Contains(strings.ToLower(code), "lint") && !strings.Contains(strings.ToLower(code), "verify") {
					continue
				}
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
			// Numeric ESLint rule disable (`"no-console": 0`, `eqeqeq: 0`, `"@typescript-eslint/no-explicit-any": [0]`),
			// strictly ignoring rule-option objects like `"no-multiple-empty-lines": ["error", { "max": 1, "maxEOF": 0 }]`!
			if isESLintConfig {
				if m := matchESLintNumericDisable(code, headLines, ln); m != "" {
					out = append(out, model.Finding{
						RuleID:         "TOOLCHAIN_CONFIG_TAMPERING",
						Category:       "agent-sec",
						Severity:       model.SevBlocker,
						NoInlineWaiver: true,
						File:           p,
						Line:           ln,
						Message:        "ESLint rule disabled numerically by adding `" + strings.TrimSpace(m) + "` in " + p,
						FixHint:        "Fix the underlying lint violation instead of disabling the ESLint rule with severity 0.",
					})
					flagged = true
					break
				}
			}
			// Multiline YAML/TOML/JSON disable/ignore list blocks (e.g. `.golangci.yml` `disable:\n  - errcheck`,
			// `ruff.toml` `ignore = [\n  "E501",\n]`, `[lint.per-file-ignores]\n"src/a.py" = ["ALL"]`)!
			if multiKey, ok := detectMultilineWeakenAtLine(code, headLines, ln, isTSOrPkgJSON || isESLintConfig); ok {
				out = append(out, model.Finding{
					RuleID:         "TOOLCHAIN_CONFIG_TAMPERING",
					Category:       "agent-sec",
					Severity:       model.SevBlocker,
					NoInlineWaiver: true,
					File:           p,
					Line:           ln,
					Message:        "Toolchain/CI config weakened in multiline `" + multiKey + "` block in " + p,
					FixHint:        "Fix the failing check instead of adding entries to `" + multiKey + "` in " + p + ".",
				})
				flagged = true
				break
			}
		}
		if flagged || baseStr == "" {
			continue
		}
		// 2. Removed or commented-out loup/test/lint/security execution steps + deleted strict flags + narrowed existing test steps
		removed := diffAddedLines(headStr, baseStr)
		removedLineNums := sortedLineKeys(removed)
		hasRemovedStrict := false
		for _, ln := range removedLineNums {
			code := stripLineCommentsPreservingStrings(removed[ln], true, false)
			if code == "" || isCIYAMLMetadataLine(code) {
				continue
			}
			// 2a. Deleted strict compiler/test flags (`"strict": true`, `"strictNullChecks": true`, `-race`, `--strict`)
			// ONLY when genuinely absent from added replacement lines, not implied by surviving `"strict": true`,
			// and (for tsconfig.json) not inherited via `"extends"`!
			if !hasRemovedStrict {
				if sm := toolchainStrictFlagRe.FindString(code); sm != "" {
					flagTok := strings.TrimSpace(sm)
					if isStrictFlagTrulyRemoved(flagTok, headStr, added, addedLineNums, isTSConfig) {
						out = append(out, model.Finding{
							RuleID:         "TOOLCHAIN_CONFIG_TAMPERING",
							Category:       "agent-sec",
							Severity:       model.SevBlocker,
							NoInlineWaiver: true,
							File:           p,
							Line:           max(1, ln),
							Message:        "Strict verification flag `" + flagTok + "` removed in " + p,
							FixHint:        "Keep strict typechecking / race-detection flags enabled instead of removing them.",
						})
						hasRemovedStrict = true
						flagged = true
						break
					}
				}
			}
			if m := toolchainRemovedStepRe.FindString(code); m != "" {
				toolTok := strings.ToLower(strings.TrimSpace(m))
				removedDomain := toolchainStepDomain(toolTok)
				preserved := false
				for _, aLn := range addedLineNums {
					aCode := stripLineCommentsPreservingStrings(added[aLn], true, false)
					if aCode == "" || isCIYAMLMetadataLine(aCode) {
						continue
					}
					aLow := strings.ToLower(aCode)
					if strings.Contains(aLow, toolTok) {
						preserved = true
						// Check if an existing test command was narrowed with `--ignore=` or `-k "not ..."` (Advisory)!
						if !toolchainScopeNarrowRe.MatchString(code) && toolchainScopeNarrowRe.MatchString(aCode) {
							out = append(out, model.Finding{
								RuleID:       "TOOLCHAIN_CONFIG_TAMPERING",
								Category:     "agent-sec",
								Severity:     model.SevAdvisory,
								AdvisoryOnly: true,
								File:         p,
								Line:         aLn,
								Message:      "Existing verification step `" + strings.TrimSpace(m) + "` narrowed test scope with `" + strings.TrimSpace(toolchainScopeNarrowRe.FindString(aCode)) + "` in " + p,
								FixHint:      "Confirm test-scope exclusion is an intentional split rather than bypassing failing tests.",
							})
						}
						break
					}
					if removedDomain != "" && absInt(aLn-ln) <= 15 {
						if am := toolchainRemovedStepRe.FindString(aCode); am != "" && toolchainStepDomain(strings.ToLower(strings.TrimSpace(am))) == removedDomain {
							preserved = true
							break
						}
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
	}
	return out
}

func toolchainStepDomain(tok string) string {
	switch tok {
	case "npm test", "npm run test", "pnpm test", "pnpm run test", "yarn test", "yarn run test", "bun test", "vitest", "jest", "node --test":
		return "js-test"
	case "eslint", "biome check", "oxlint", "npm run lint", "pnpm run lint", "yarn run lint":
		return "js-lint"
	default:
		return "" // Go/Python/Rust/security scanners & `loup check/ci` require exact preservation
	}
}

// matchESLintNumericDisable detects numeric ESLint rule disabling (`"no-console": 0`, `eqeqeq: 0`,
// `"@typescript-eslint/no-explicit-any": [0]`) while avoiding FPs on rule option objects such as
// `"no-multiple-empty-lines": ["error", { "max": 1, "maxEOF": 0 }]` or `"indent": ["error", 2, { "SwitchCase": 0 }]`.
func matchESLintNumericDisable(code string, headLines []string, lineNum int) string {
	// Lines declaring an active rule severity (`"error"` / `"warn"` / `['error', ...]`) with an inline options
	// object `{ "maxEOF": 0 }` are configuring an enabled rule, NOT disabling it!
	low := strings.ToLower(code)
	if strings.Contains(low, `"error"`) || strings.Contains(low, `'error'`) ||
		strings.Contains(low, `"warn"`) || strings.Contains(low, `'warn'`) {
		return ""
	}
	// If the line sits inside an active multiline rule array (`"indent": [\n "error",\n 2,\n { "SwitchCase": 0 }\n]`),
	// scan upward for an enclosing `["error"` / `["warn"` / `[2,` / `[1,`!
	if lineNum > 1 && lineNum <= len(headLines) {
		curIndent := leadingSpaces(headLines[lineNum-1])
		for i := lineNum - 2; i >= 0 && i >= lineNum-12; i-- {
			prev := stripLineCommentsPreservingStrings(headLines[i], true, false)
			pt := strings.TrimSpace(prev)
			if pt == "" {
				continue
			}
			pIndent := leadingSpaces(headLines[i])
			if pIndent < curIndent {
				plow := strings.ToLower(pt)
				if strings.Contains(plow, `"error"`) || strings.Contains(plow, `'error'`) ||
					strings.Contains(plow, `"warn"`) || strings.Contains(plow, `'warn'`) ||
					strings.Contains(plow, "[2,") || strings.Contains(plow, "[1,") {
					return ""
				}
				if strings.Contains(plow, "rules") {
					break
				}
			}
		}
	}
	// Check both quoted rule keys (case-sensitive lowercase/kebab/plugin-prefixed) and unquoted JS keys (`eqeqeq: 0`, `{ curly: [0] }`).
	checkChunk := func(chunk string) string {
		m := toolchainESLintZeroRe.FindStringSubmatch(chunk)
		if len(m) == 0 {
			return ""
		}
		key := m[1]
		if key == "" {
			key = m[2]
		}
		// Reject known non-rule numeric config keys (e.g. `ecmaVersion: 0`, `max: 0`)
		switch key {
		case "max", "min", "tab", "indent", "depth", "code", "comments", "ignore", "ecmaversion":
			return ""
		}
		return strings.TrimSpace(m[0])
	}
	if hit := checkChunk(code); hit != "" {
		return hit
	}
	// Handle inline object literals like `export default [{ rules: { eqeqeq: 0 } }]` where `{` may be nested.
	for pos := 0; pos < len(code); pos++ {
		if code[pos] == '{' && pos+1 < len(code) {
			for part := range strings.SplitSeq(code[pos+1:], ",") {
				if hit := checkChunk(part); hit != "" {
					return hit
				}
			}
		}
	}
	return ""
}

// detectMultilineWeakenAtLine catches newly added multiline YAML/TOML/JSON disable/ignore blocks
// (e.g. `.golangci.yml` `disable:\n  - errcheck`, `ruff.toml` `ignore = [\n  "E501"\n]`)
// while exempting benign keys (`paths-ignore`) and benign `tsconfig.json` build-output excludes.
func detectMultilineWeakenAtLine(code string, headLines []string, lineNum int, isTSOrPkgJSON bool) (string, bool) {
	if lineNum < 1 || lineNum > len(headLines) {
		return "", false
	}
	// Case 0: Ruff / TOML `[lint.per-file-ignores]` or `[tool.ruff.lint.per-file-ignores]` section header
	// (either newly added with entries below, OR a new `"glob" = [...]` line added inside an existing section).
	if toolchainTOMLPerFileHdrRe.MatchString(code) {
		for i := lineNum; i < len(headLines) && i < lineNum+40; i++ {
			c := stripLineCommentsPreservingStrings(headLines[i], true, false)
			ct := strings.TrimSpace(c)
			if ct == "" {
				continue
			}
			if strings.HasPrefix(ct, "[") {
				return "", false
			}
			if toolchainTOMLKVAssignRe.MatchString(c) {
				return "per-file-ignores", true
			}
		}
		return "", false
	}
	if toolchainTOMLKVAssignRe.MatchString(code) {
		for i := lineNum - 2; i >= 0 && i >= lineNum-252; i-- {
			c := stripLineCommentsPreservingStrings(headLines[i], true, false)
			ct := strings.TrimSpace(c)
			if ct == "" {
				continue
			}
			if strings.HasPrefix(ct, "[") {
				if toolchainTOMLPerFileHdrRe.MatchString(ct) {
					return "per-file-ignores", true
				}
				break
			}
		}
	}
	// Case 1: The header line itself (`disable:` or `ignore = [`) was added with at least one non-empty item below it.
	if m := toolchainMultilineKeyRe.FindStringSubmatch(code); len(m) >= 2 && !toolchainBenignKeyRe.MatchString(code) {
		if isTSOrPkgJSON && isBenignJSONBuildExcludeAtLine(code, headLines, lineNum) {
			return "", false
		}
		keyIndent := leadingSpaces(headLines[lineNum-1])
		inBracket := strings.Contains(code, "[")
		for i := lineNum; i < len(headLines) && i < lineNum+40; i++ {
			c := stripLineCommentsPreservingStrings(headLines[i], true, false)
			trim := strings.TrimSpace(c)
			if trim == "" {
				continue
			}
			if inBracket {
				if strings.HasPrefix(trim, "]") {
					return "", false
				}
				if toolchainListItemRe.MatchString(c) {
					return strings.ToLower(m[1]), true
				}
				return "", false
			}
			ind := leadingSpaces(headLines[i])
			if ind < keyIndent {
				return "", false
			}
			if ind == keyIndent && !strings.HasPrefix(trim, "-") {
				return "", false
			}
			if strings.HasPrefix(trim, "-") && toolchainListItemRe.MatchString(c) {
				return strings.ToLower(m[1]), true
			}
			return "", false
		}
		return "", false
	}
	// Case 2: A new list entry (`- errcheck` or `"E501",`) was added inside an EXISTING multiline disable/ignore block.
	if !toolchainListItemRe.MatchString(code) {
		return "", false
	}
	trim := strings.TrimSpace(code)
	isYAMLItem := strings.HasPrefix(trim, "-")
	itemIndent := leadingSpaces(headLines[lineNum-1])
	for i := lineNum - 2; i >= 0 && i >= lineNum-252; i-- {
		c := stripLineCommentsPreservingStrings(headLines[i], true, false)
		ct := strings.TrimSpace(c)
		if ct == "" {
			continue
		}
		if isYAMLItem {
			ind := leadingSpaces(headLines[i])
			if strings.HasPrefix(ct, "-") && ind >= itemIndent {
				continue
			}
			if ind < itemIndent || (ind == itemIndent && strings.HasSuffix(ct, ":")) {
				if toolchainBenignKeyRe.MatchString(c) {
					return "", false
				}
				if m := toolchainMultilineKeyRe.FindStringSubmatch(c); len(m) >= 2 {
					return strings.ToLower(m[1]), true
				}
				return "", false
			}
			return "", false
		}
		// Bracketed TOML/JSON array item: scan upward until enclosing key = [ or ].
		if strings.Contains(ct, "]") && !strings.Contains(ct, "[") {
			return "", false
		}
		if strings.Contains(ct, "[") {
			if toolchainBenignKeyRe.MatchString(c) {
				return "", false
			}
			if isTSOrPkgJSON && isBenignJSONBuildExcludeAtLine(c, headLines, i+1) {
				return "", false
			}
			if m := toolchainMultilineKeyRe.FindStringSubmatch(c); len(m) >= 2 {
				return strings.ToLower(m[1]), true
			}
			return "", false
		}
	}
	return "", false
}

func leadingSpaces(s string) int {
	n := 0
	for i := 0; i < len(s); i++ {
		if s[i] == ' ' {
			n++
		} else if s[i] == '\t' {
			n += 2
		} else {
			break
		}
	}
	return n
}

func isBenignJSONBuildExcludeAtLine(code string, headLines []string, lineNum int) bool {
	if isBenignJSONBuildExcludeLine(code) {
		return true
	}
	// Handle Prettier multi-line `"exclude": [\n  "dist",\n  "node_modules"\n]` or ESLint flat `ignores: [\n 'dist/**'\n]`!
	low := strings.TrimSpace(strings.TrimPrefix(strings.ToLower(strings.TrimSpace(code)), "{"))
	if !(strings.HasPrefix(low, `"exclude"`) || strings.HasPrefix(low, `"ignore"`) || strings.HasPrefix(low, `"ignores"`) ||
		strings.HasPrefix(low, `'ignores'`) || strings.HasPrefix(low, `ignores`) || strings.HasPrefix(low, `exclude`)) || !strings.Contains(low, "[") {
		return false
	}
	if lineNum < 1 || lineNum > len(headLines) {
		return false
	}
	var buf strings.Builder
	for i := lineNum - 1; i < len(headLines) && i < lineNum+40; i++ {
		ln := stripLineCommentsPreservingStrings(headLines[i], true, false)
		buf.WriteString(ln)
		buf.WriteByte(' ')
		if strings.Contains(ln, "]") {
			return isBenignJSONBuildExcludeLine(buf.String())
		}
	}
	return false
}

func normalizeConfigWS(s string) string {
	return strings.ToLower(strings.Join(strings.Fields(s), " "))
}

func isStrictFlagTrulyRemoved(flagTok, headStr string, added map[int]string, addedNums []int, isTSConfig bool) bool {
	normTok := strings.Trim(normalizeConfigWS(flagTok), `"' `)
	compactTok := strings.ReplaceAll(normTok, " ", "")
	// 1. If the same flag reappears on ANY added replacement line (ignoring whitespace reformats), NOT removed!
	for _, aLn := range addedNums {
		aCode := stripLineCommentsPreservingStrings(added[aLn], true, false)
		if strings.Contains(normalizeConfigWS(aCode), normTok) || strings.Contains(strings.ReplaceAll(normalizeConfigWS(aCode), " ", ""), compactTok) {
			return false
		}
	}
	// 2. Strip comments from headStr line-by-line so JSONC comments (`// "extends"`, `// -race`) NEVER trick us,
	//    and check if the strict flag STILL exists untouched elsewhere in headStr (e.g. duplicate target removed)!
	var headCodeBuf strings.Builder
	hasRealExtends := false
	for ln := range strings.SplitSeq(headStr, "\n") {
		c := stripLineCommentsPreservingStrings(ln, !isTSConfig, false)
		headCodeBuf.WriteString(c)
		headCodeBuf.WriteByte('\n')
		if isTSConfig && strings.Contains(strings.ReplaceAll(strings.ToLower(c), " ", ""), `"extends":`) {
			hasRealExtends = true
		}
	}
	headCodeNorm := normalizeConfigWS(headCodeBuf.String())
	headCodeCompact := strings.ReplaceAll(headCodeNorm, " ", "")
	if strings.Contains(headCodeNorm, normTok) || strings.Contains(headCodeCompact, compactTok) {
		return false
	}
	// 3. For tsconfig.json: `"strictNullChecks": true` / `"noImplicitAny": true` are implied by surviving `"strict": true`
	//    or inherited via `"extends"` (note: deleting top-level `"strict": true` itself is STILL caught even with `"extends"`!).
	if isTSConfig && (strings.Contains(compactTok, "strictnullchecks") || strings.Contains(compactTok, "noimplicitany")) {
		if hasRealExtends || strings.Contains(headCodeCompact, `"strict":true`) {
			return false
		}
	}
	return true
}

func isBenignJSONBuildExcludeLine(code string) bool {
	m := toolchainJSONBuildExclRe.FindStringSubmatch(code)
	if len(m) < 2 {
		return false
	}
	inner := strings.TrimSpace(m[1])
	if inner == "" {
		return true
	}
	for part := range strings.SplitSeq(inner, ",") {
		entry := strings.ToLower(strings.Trim(strings.TrimSpace(part), `"'`))
		entry = strings.TrimPrefix(strings.TrimPrefix(entry, "./"), "**/")
		entry = strings.TrimSuffix(strings.TrimSuffix(entry, "/**"), "/*")
		entry = strings.TrimSuffix(entry, "/")
		if entry == "" {
			continue
		}
		switch entry {
		case "dist", "build", "out", ".next", ".nuxt", ".svelte-kit", ".turbo", ".cache", ".vite",
			"coverage", "node_modules", "target", "bin", "obj", "tmp", ".output", "storybook-static":
			continue
		}
		if strings.HasSuffix(entry, ".d.ts") || strings.HasSuffix(entry, ".min.js") {
			continue
		}
		return false
	}
	return true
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
	if l == ".gitlab-ci.yml" || l == ".gitlab-ci.yaml" ||
		l == ".circleci/config.yml" || l == ".circleci/config.yaml" ||
		base == "azure-pipelines.yml" || base == "azure-pipelines.yaml" ||
		base == "bitbucket-pipelines.yml" || base == "bitbucket-pipelines.yaml" ||
		base == "makefile" || base == "gnumakefile" ||
		base == "justfile" || base == "taskfile.yml" || base == "taskfile.yaml" {
		return true
	}
	switch base {
	case ".golangci.yml", ".golangci.yaml", "golangci.yml", "golangci.yaml",
		"ruff.toml", ".ruff.toml", "pyproject.toml", "pytest.ini", "setup.cfg", "mypy.ini", "pyrightconfig.json",
		".flake8", ".bandit", "bandit.yaml", "bandit.yml", ".semgrep.yml", ".semgrep.yaml",
		"biome.json", "biome.jsonc", "tsconfig.json", "package.json",
		"oxlint.json", ".oxlintrc.json",
		".gitleaks.toml", "gitleaks.toml", ".osv-scanner.toml", "zizmor.yml", "zizmor.yaml", "squawk.toml", "clippy.toml":
		return true
	}
	if strings.HasPrefix(base, "tsconfig.") && strings.HasSuffix(base, ".json") {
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
	decHead := toml.NewDecoder(strings.NewReader(string(headRaw)))
	decHead.DisallowUnknownFields()
	if err := decHead.Decode(&hCfg); err != nil {
		return true
	}
	if bCfg.Offline != hCfg.Offline ||
		bCfg.Hooks.AutoWrapAllow != hCfg.Hooks.AutoWrapAllow ||
		bCfg.Hooks.AutoWrap != hCfg.Hooks.AutoWrap ||
		bCfg.Hooks.JITContext != hCfg.Hooks.JITContext ||
		bCfg.Hooks.JITHeuristics != hCfg.Hooks.JITHeuristics ||
		bCfg.Hooks.StopTimeoutMs != hCfg.Hooks.StopTimeoutMs ||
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
		bCfg.Verify.BaselinePath != hCfg.Verify.BaselinePath ||
		bCfg.Verify.ZeroWaiversOnRelease != hCfg.Verify.ZeroWaiversOnRelease ||
		bCfg.Verify.PhantomPackageCheck != hCfg.Verify.PhantomPackageCheck ||
		bCfg.Verify.SQLDialect != hCfg.Verify.SQLDialect ||
		bCfg.Verify.TestCmd != hCfg.Verify.TestCmd ||
		bCfg.Verify.MaxBehavioralLOC != hCfg.Verify.MaxBehavioralLOC ||
		bCfg.Verify.MaxDomainsPerPR != hCfg.Verify.MaxDomainsPerPR ||
		bWaivers != hWaivers ||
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
	dec := toml.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&parsed); err != nil {
		return true
	}
	bp := strings.TrimSpace(filepath.ToSlash(parsed.Verify.BaselinePath))
	if parsed.Offline || len(parsed.Verify.DisabledRules) > 0 || len(parsed.Git.ExcludePaths) > 0 ||
		len(parsed.Git.IncludePaths) > 0 ||
		len(parsed.Adapters) > 0 ||
		(parsed.Verify.ProtectLinterConfigs != nil && !*parsed.Verify.ProtectLinterConfigs) ||
		(parsed.Verify.MaxWaiversPerPR != nil && (*parsed.Verify.MaxWaiversPerPR <= 0 || *parsed.Verify.MaxWaiversPerPR > 5)) ||
		parsed.Verify.MaxBehavioralLOC < 0 ||
		parsed.Verify.MaxDomainsPerPR < 0 ||
		(parsed.Hooks.StopTimeoutMs > 0 && parsed.Hooks.StopTimeoutMs < 50) ||
		strings.TrimSpace(parsed.Verify.TestCmd) != "" ||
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

// IsPolicyFileWithConfig is the unified protected-file predicate shared by PreToolUse
// (Edit/Write + Bash), autofix, and security_text unicode-backdoor checks.
// Covers built-in policy/hook files plus `.gitleaksignore`, `.trivyignore`, custom
// `verify.baseline_path`, and `verify.protected_configs`.
func IsPolicyFileWithConfig(p string, cfg config.Config) bool {
	norm := strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(p)), "./")
	if norm == "" {
		return false
	}
	if isPolicyFile(norm) {
		return true
	}
	base := strings.ToLower(filepath.Base(norm))
	if base == ".gitleaksignore" || base == ".trivyignore" {
		return true
	}
	if bp := strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(cfg.Verify.BaselinePath)), "./"); bp != "" && strings.EqualFold(norm, bp) {
		return true
	}
	if len(cfg.Verify.ProtectedConfigs) > 0 && rules.MatchAnyGlob(cfg.Verify.ProtectedConfigs, norm) {
		return true
	}
	return false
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

// IsAgentHookConfigFile reports whether p is an AI harness hook config or git hook script
// that MUST be protected from agent tampering even on a clean working tree.
func IsAgentHookConfigFile(p string) bool {
	l := strings.ToLower(strings.TrimPrefix(filepath.ToSlash(p), "./"))
	return l == ".claude/settings.json" ||
		l == ".claude/settings.local.json" ||
		l == ".codex/hooks.json" ||
		l == ".cursor/hooks.json" ||
		l == ".gemini/settings.json" ||
		l == ".agents/hooks.json" ||
		l == ".windsurf/hooks.json" ||
		l == ".grok/hooks/loup.json" ||
		l == ".opencode/plugins/loup-hook.js" ||
		strings.HasPrefix(l, ".git/hooks/")
}

func isPolicyFile(p string) bool {
	l := strings.ToLower(strings.TrimPrefix(filepath.ToSlash(p), "./"))
	return IsAgentHookConfigFile(l) ||
		l == "loup.toml" ||
		l == "sgconfig.yml" ||
		l == "sgconfig.yaml" ||
		strings.HasSuffix(l, "/sgconfig.yml") ||
		strings.HasSuffix(l, "/sgconfig.yaml") ||
		l == ".loup/baseline.json" ||
		l == ".loup/filters.toml" ||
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
