package verify

import (
	"context"
	"path/filepath"

	"strings"

	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/model"
)

var (
	toolchainWeakenAddRe      = model.NewLazyRegexp(`(?i)(\b(?:disable|disabled)\b["']?\s*[:=]\s*(?:true|\[|"|'|\S)|\b(?:ignores?|ignored|excludes?|excluded|extend-exclude|suppress|suppressed)\b["']?\s*[:=]\s*(?:true|\[|"|')|\bper-file-ignores\b["']?\s*[:=]\s*(?:\{|\[)|\bcontinue-on-error\s*:\s*true\b|\ballow_failure\s*:\s*true\b|\|\|\s*(?:true|exit\s+0|:)(?:[\s;"')}\|&]|$)|\bset\s+\+e\b|--no-verify\b|\bif\s*:\s*(?:false\b|\$\{\{\s*false\s*\}\})|enabled["']?\s*[:=]\s*false\b|severity["']?\s*[:=]\s*["']?(?:off|none|ignore)["']?|"(?:strict|strictNullChecks|noImplicitAny)"\s*:\s*false\b)`)
	toolchainLinterOffRuleRe  = model.NewLazyRegexp(`(?i)(?:[:=]\s*["']off["']|\[\s*["']off["']|:\s*off\s*$)`)
	toolchainESLintZeroRe     = model.NewLazyRegexp(`(?:["']([@a-z0-9_/-]+)["']|^\s*([a-z][a-z0-9_-]*))\s*:\s*(?:0\b|\[\s*0\b)`)
	toolchainHardWeakenRe     = model.NewLazyRegexp(`(?i)(\|\|\s*(?:true|exit\s+0|:)(?:[\s;"')}\|&]|$)|\bset\s+\+e\b|--no-verify\b|\bcontinue-on-error\s*:\s*true\b|\ballow_failure\s*:\s*true\b|\bif\s*:\s*(?:false\b|\$\{\{\s*false\s*\}\})|"(?:strict|strictNullChecks|noImplicitAny)"\s*:\s*false\b)`)
	toolchainBenignKeyRe      = model.NewLazyRegexp(`(?i)\b(?:paths-ignore|branches-ignore|tags-ignore|ignore_case|ignore-case|exclude_empty|disabled\s*[:=]\s*false|skip\s*[:=]\s*false|ignore\s*[:=]\s*false)\b`)
	toolchainBenignCleanCmdRe = model.NewLazyRegexp(`(?i)^\s*(?:-\s*)?(?:run:\s*|"(?:clean|prebuild|postbuild|reset)"\s*:\s*")?(?:[-@]\s*)?(?:rm\s+-(?:rf|fr|f|r)\b|mkdir\s+-p?\b|rmdir\b|killall\b|pkill\b|docker\s+(?:rm|stop|rmi)\b|git\s+tag\b|cp\s|mv\s)`)
	toolchainJSONBuildExclRe  = model.NewLazyRegexp(`(?i)(?:^|[\s{,])["']?(?:excludes?|ignores?)["']?\s*:\s*\[([^\]]*)\]`)
	toolchainStrictFlagRe     = model.NewLazyRegexp(`(?i)("(?:strict|strictNullChecks|noImplicitAny)"\s*:\s*true\b|(?:^|[\s"'])(?:-race|--strict)(?:[\s"']|$))`)
	toolchainScopeNarrowRe    = model.NewLazyRegexp(`(?i)(?:--ignore=\S+|-k\s+["']not\s+)`)
	toolchainRemovedStepRe    = model.NewLazyRegexp(`(?i)(\bloup\s+(?:check|ci)\b|\b(?:go\s+test|go\s+vet|go\s+build|pytest|vitest|jest|playwright|node\s+--test|tsc|mypy|pyright|basedpyright|cargo\s+test|npm\s+(?:run\s+)?(?:test|lint)|pnpm\s+(?:run\s+)?(?:test|lint)|yarn\s+(?:run\s+)?(?:test|lint)|bun\s+test|make\s+test|golangci-lint|ruff\s+check|biome\s+check|eslint|oxlint|gitleaks|trufflehog|opengrep|semgrep|squawk|oasdiff|trivy|zizmor)\b)`)
	toolchainMultilineKeyRe   = model.NewLazyRegexp(`(?i)^\s*["']?[a-z0-9_-]*\b(disable|disabled|ignores?|ignored|excludes?|excluded|per-file-ignores|extend-exclude|suppress|suppressed)\b[a-z0-9_-]*["']?\s*(?::\s*(?:\[.*)?|=\s*[\[{].*)`)
	toolchainTOMLPerFileHdrRe = model.NewLazyRegexp(`(?i)^\s*\[\s*[a-z0-9_.-]*per-file-ignores\s*\]\s*$`)
	toolchainTOMLKVAssignRe   = model.NewLazyRegexp(`^\s*["'][^"']+["']\s*=\s*\[`)
	toolchainListItemRe       = model.NewLazyRegexp(`^\s*(?:-\s+["']?[A-Za-z0-9_./:@*-]+["']?|["'][A-Za-z0-9_./:@*-]+["'](?:\s*,\s*["'][A-Za-z0-9_./:@*-]+["'])*\s*,?\s*\]?)\s*(?:#.*|//.*)?$`)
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
	return CheckToolchainConfigTamperingWithAdded(changes, baseRaw, headRaw, nil, cfg)
}

// CheckToolchainConfigTamperingWithAdded reuses precomputed LCS added-line maps when available,
// avoiding duplicate diffAddedLines work on modified toolchain configs during verify.Run.
func CheckToolchainConfigTamperingWithAdded(changes []gitrepo.FileChange, baseRaw, headRaw map[string][]byte, preAdded map[string]map[int]string, cfg config.Config) []model.Finding {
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

		added, hasPre := preAdded[p]
		if !hasPre {
			added = diffAddedLines(baseStr, headStr)
		}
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
		isPyproject := baseNameLower == "pyproject.toml"
		isTSOrPkgJSON := isTSConfig || isPkgJSON
		isESLintConfig := strings.HasPrefix(baseNameLower, ".eslintrc") || strings.HasPrefix(baseNameLower, "eslint.config.")
		isTestRunnerOrBiome := strings.HasPrefix(baseNameLower, "vitest.config.") || strings.HasPrefix(baseNameLower, "jest.config.") ||
			baseNameLower == "biome.json" || baseNameLower == "biome.jsonc"
		isLinterRuleConfig := isESLintConfig || baseNameLower == "biome.json" || baseNameLower == "biome.jsonc" ||
			strings.HasPrefix(baseNameLower, ".oxlintrc") || strings.HasPrefix(baseNameLower, "oxlint") ||
			strings.HasPrefix(baseNameLower, ".stylelintrc") || strings.HasPrefix(baseNameLower, "stylelint.config.") ||
			strings.HasPrefix(baseNameLower, ".golangci") || strings.HasPrefix(baseNameLower, "golangci.") ||
			strings.HasPrefix(baseNameLower, "ruff.") || baseNameLower == ".ruff.toml" ||
			baseNameLower == "pyrightconfig.json" || isPyproject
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
			// Python packaging sections (`[tool.setuptools...]`, `[tool.hatch.build...]`, `[tool.poetry]`, `[build-system]`)
			// routinely declare `exclude = ["tests*"]` / `exclude = ["dist"]` — never treat them as linter weakening!
			if isPyproject && isInPyprojectPackagingSection(headLines, ln) && !toolchainHardWeakenRe.MatchString(code) {
				continue
			}
			// Standard tsconfig.json / package.json / ESLint / Vitest / Jest / Biome build-output excludes
			// (e.g. `"exclude": ["dist"]`, `coverage: { exclude: ['dist/**', 'node_modules/**'] }`) are exempt ONLY
			// when every listed entry is a known build/output/cache/vendor path!
			if (isTSOrPkgJSON || isESLintConfig || isTestRunnerOrBiome) && isBenignJSONBuildExcludeAtLine(code, headLines, ln) && !toolchainHardWeakenRe.MatchString(code) {
				continue
			}
			// Routine single-command cleanup lines (`- run: rm -rf dist || true`, `"clean": "rm -rf dist || true"`)
			// are NOT verification bypasses — reject if chained (`&&` / `;`) with other commands!
			if (isMakefileOrWorkflow || isPkgJSON) && toolchainBenignCleanCmdRe.MatchString(code) &&
				!strings.Contains(code, "&&") && !strings.Contains(code, ";") && !toolchainRemovedStepRe.MatchString(code) {
				continue
			}
			m := toolchainWeakenAddRe.FindString(code)
			if m == "" {
				m = matchLinterOffAtLine(code, headLines, ln, isLinterRuleConfig, isPkgJSON)
			}
			if m != "" {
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
			if multiKey, ok := detectMultilineWeakenAtLine(code, headLines, ln, isTSOrPkgJSON || isESLintConfig || isTestRunnerOrBiome); ok {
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
