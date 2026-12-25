package verify

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
)

// ExecutionStage identifies where in the development lifecycle verification runs.
// loup:invariant: Tier-A HardBlocker, Tier-B NoInlineWaiver, and Core Integrity rules must never be weakened by stage, profile, or mode.
type ExecutionStage string

const (
	StageLocal      ExecutionStage = "local"       // Hook inner-loop (fast, <500ms, low friction)
	StageDraftPR    ExecutionStage = "draft_pr"    // Draft/WIP PRs (Core Integrity enforces; workflow/hygiene stays Advisory)
	StagePR         ExecutionStage = "pr"          // Manual `loup check` & CI PRs (risk-tiered balanced)
	StageMergeQueue ExecutionStage = "merge_queue" // merge_group / GitLab merge_train / push to default_branch (strict)
	StageRelease    ExecutionStage = "release"     // refs/tags/* or --stage release (strict + waiver audit)
)

// RepoProfile represents inferred or explicit repository maturity.
type RepoProfile string

const (
	ProfilePrototype RepoProfile = "prototype" // <30 non-test source files & no CI/CODEOWNERS/rules
	ProfileProduct   RepoProfile = "product"   // 30..499 files or has CI/rules
	ProfilePlatform  RepoProfile = "platform"  // >=500 files or CODEOWNERS + >=8 domains
)

// DetectProfile infers repo maturity automatically unless overridden in loup.toml (`verify.profile`).
func DetectProfile(repoRoot string, files []*astcore.FileFacts, cfg config.Config) RepoProfile {
	switch strings.ToLower(strings.TrimSpace(cfg.Verify.Profile)) {
	case "prototype":
		return ProfilePrototype
	case "product":
		return ProfileProduct
	case "platform":
		return ProfilePlatform
	}
	srcCount := 0
	domains := make(map[string]bool)
	for _, f := range files {
		if f == nil || astcore.IsTestFile(f.Path) || astcore.IsTestHelperFile(f.Path) {
			continue
		}
		if role := config.ClassifyFileRole(f.Path); role == config.RoleVendored || role == config.RoleGenerated || role == config.RoleAsset {
			continue
		}
		srcCount++
		domains[graph.InferDomain(f.Path)] = true
	}
	hasCodeowners := false
	hasCI := false
	hasRules := false
	if repoRoot != "" {
		for _, cand := range []string{"CODEOWNERS", ".github/CODEOWNERS", "docs/CODEOWNERS"} {
			if _, err := os.Stat(filepath.Join(repoRoot, filepath.FromSlash(cand))); err == nil {
				hasCodeowners = true
				break
			}
		}
		hasCI = hasNonLoupCI(repoRoot)
		if entries, err := os.ReadDir(filepath.Join(repoRoot, ".loup", "rules")); err == nil {
			for _, e := range entries {
				if !e.IsDir() && strings.HasSuffix(strings.ToLower(e.Name()), ".toml") {
					hasRules = true
					break
				}
			}
		}
	}
	if srcCount >= 500 || (hasCodeowners && len(domains) >= 8) {
		return ProfilePlatform
	}
	if srcCount < 30 && !hasCI && !hasCodeowners && !hasRules {
		return ProfilePrototype
	}
	return ProfileProduct
}

func hasNonLoupCI(repoRoot string) bool {
	if entries, err := os.ReadDir(filepath.Join(repoRoot, ".github", "workflows")); err == nil {
		for _, e := range entries {
			if !e.IsDir() && !strings.EqualFold(e.Name(), "loup-check.yml") {
				return true
			}
		}
	}
	if _, err := os.Stat(filepath.Join(repoRoot, ".gitlab-ci.yml")); err == nil {
		return true
	}
	if entries, err := os.ReadDir(filepath.Join(repoRoot, ".circleci")); err == nil && len(entries) > 0 {
		return true
	}
	return false
}

// DetectProfileAtRef infers repo maturity strictly from BaseRef tree metadata in CI mode so an
// untrusted PR cannot flip ProfileProduct -> ProfilePrototype by deleting CI/CODEOWNERS files!
func DetectProfileAtRef(ctx context.Context, repo *gitrepo.Repo, baseRef, repoRoot string, files []*astcore.FileFacts, cfg config.Config) RepoProfile {
	if repo == nil || baseRef == "" {
		return DetectProfile(repoRoot, files, cfg)
	}
	switch strings.ToLower(strings.TrimSpace(cfg.Verify.Profile)) {
	case "prototype":
		return ProfilePrototype
	case "product":
		return ProfileProduct
	case "platform":
		return ProfilePlatform
	}
	srcCount := 0
	domains := make(map[string]bool)
	for _, f := range files {
		if f == nil || astcore.IsTestFile(f.Path) || astcore.IsTestHelperFile(f.Path) {
			continue
		}
		if role := config.ClassifyFileRole(f.Path); role == config.RoleVendored || role == config.RoleGenerated || role == config.RoleAsset {
			continue
		}
		srcCount++
		domains[graph.InferDomain(f.Path)] = true
	}
	var hasCodeowners, hasCI, hasRules bool
	if tree, err := repo.ListTreeFiles(ctx, baseRef, ""); err == nil {
		for _, p := range tree {
			low := strings.ToLower(p)
			if low == "codeowners" || low == ".github/codeowners" || low == "docs/codeowners" {
				hasCodeowners = true
			}
			if (strings.HasPrefix(low, ".github/workflows/") && low != ".github/workflows/loup-check.yml") ||
				(low == ".gitlab-ci.yml") ||
				strings.HasPrefix(low, ".circleci/") {
				hasCI = true
			}
			if strings.HasPrefix(low, ".loup/rules/") && strings.HasSuffix(low, ".toml") {
				hasRules = true
			}
		}
	} else {
		return DetectProfile(repoRoot, files, cfg)
	}
	if srcCount >= 500 || (hasCodeowners && len(domains) >= 8) {
		return ProfilePlatform
	}
	if srcCount < 30 && !hasCI && !hasCodeowners && !hasRules {
		return ProfilePrototype
	}
	return ProfileProduct
}

// DetectStage determines the execution stage from explicit options or CI environment variables.
// Manual `loup check` defaults to StagePR so local runs match CI PR gates exactly;
// `loup hook stop` explicitly passes StageLocal for fast non-blocking inner-loop ergonomics.
func DetectStage(opts Options) ExecutionStage {
	switch strings.ToLower(strings.TrimSpace(opts.Stage)) {
	case string(StageLocal):
		return StageLocal
	case string(StageDraftPR):
		return StageDraftPR
	case string(StagePR):
		return StagePR
	case string(StageMergeQueue):
		return StageMergeQueue
	case string(StageRelease):
		return StageRelease
	}
	if opts.CI {
		// Strict precedence: Release -> MergeQueue -> DraftPR -> PR (never let draft env vars downgrade Release/MergeQueue!)
		ghRef := strings.TrimSpace(os.Getenv("GITHUB_REF"))
		azRef := strings.TrimSpace(os.Getenv("BUILD_SOURCEBRANCH"))
		if strings.HasPrefix(ghRef, "refs/tags/") ||
			os.Getenv("CI_COMMIT_TAG") != "" ||
			os.Getenv("BITBUCKET_TAG") != "" ||
			strings.HasPrefix(azRef, "refs/tags/") {
			return StageRelease
		}

		defBranch := strings.TrimSpace(opts.Config.Git.DefaultBranch)
		isDefaultBranch := func(branch string) bool {
			if branch == "" {
				return false
			}
			return branch == "main" || branch == "master" || strings.HasPrefix(branch, "release/") ||
				(defBranch != "" && defBranch != "auto" && branch == defBranch)
		}

		ghEv := strings.ToLower(strings.TrimSpace(os.Getenv("GITHUB_EVENT_NAME")))
		if ghEv == "merge_group" || strings.EqualFold(strings.TrimSpace(os.Getenv("CI_MERGE_REQUEST_EVENT_TYPE")), "merge_train") {
			return StageMergeQueue
		}
		if ghEv == "push" && isDefaultBranch(strings.TrimPrefix(ghRef, "refs/heads/")) {
			return StageMergeQueue
		}
		if os.Getenv("CI_MERGE_REQUEST_IID") == "" && os.Getenv("CI_COMMIT_BRANCH") != "" {
			glDef := strings.TrimSpace(os.Getenv("CI_DEFAULT_BRANCH"))
			glBr := strings.TrimSpace(os.Getenv("CI_COMMIT_BRANCH"))
			if isDefaultBranch(glBr) || (glDef != "" && glBr == glDef) {
				return StageMergeQueue
			}
		}
		if os.Getenv("BITBUCKET_PR_ID") == "" && isDefaultBranch(strings.TrimSpace(os.Getenv("BITBUCKET_BRANCH"))) {
			return StageMergeQueue
		}
		if os.Getenv("BUILD_REASON") != "PullRequest" && strings.HasPrefix(azRef, "refs/heads/") &&
			isDefaultBranch(strings.TrimPrefix(azRef, "refs/heads/")) {
			return StageMergeQueue
		}

		if isDraftPREnv() {
			return StageDraftPR
		}
		return StagePR
	}
	return StagePR
}

func isDraftPREnv() bool {
	if v := strings.TrimSpace(os.Getenv("LOUP_PR_DRAFT")); v == "1" || strings.EqualFold(v, "true") {
		return true
	}
	if title := strings.TrimSpace(os.Getenv("CI_MERGE_REQUEST_TITLE")); title != "" {
		low := strings.ToLower(title)
		if strings.HasPrefix(low, "draft:") || strings.HasPrefix(low, "wip:") || strings.HasPrefix(low, "[wip]") {
			return true
		}
	}
	if evPath := strings.TrimSpace(os.Getenv("GITHUB_EVENT_PATH")); evPath != "" {
		if info, err := os.Stat(evPath); err == nil && !info.IsDir() && info.Size() > 0 && info.Size() <= 256*1024 {
			if raw, rErr := os.ReadFile(evPath); rErr == nil {
				var payload struct {
					PullRequest struct {
						Draft bool `json:"draft"`
					} `json:"pull_request"`
				}
				if json.Unmarshal(raw, &payload) == nil && payload.PullRequest.Draft {
					return true
				}
			}
		}
	}
	return false
}

// effectiveVerifyMode resolves `verify.mode` while honoring legacy `verify.blockers = "strict"`.
func effectiveVerifyMode(cfg config.Config, override string) string {
	m := strings.ToLower(strings.TrimSpace(cmp.Or(override, cfg.Verify.Mode)))
	if m == "" || m == "auto" {
		if strings.EqualFold(cfg.Verify.Blockers, "strict") {
			return "strict"
		}
		return "auto"
	}
	return m
}

// isCoreIntegrityBlocker identifies findings that MUST NEVER be downgraded on Stage 1 `low` risk PRs:
// Tier A HardBlockers, Tier B NoInlineWaiver (test anti-cheat & security), SQL migration drops,
// broken callers, and user-declared custom/ast-grep blockers.
func isCoreIntegrityBlocker(f model.Finding) bool {
	if f.HardBlocker || f.NoInlineWaiver {
		return true
	}
	if strings.HasPrefix(f.RuleID, "CUSTOM:") || strings.HasPrefix(f.RuleID, "ASTGREP:") {
		return f.Severity == model.SevBlocker
	}
	switch f.RuleID {
	case "SQL_DESTRUCTIVE_DROP", "SQL_UNSAFE_NOT_NULL", "SQL_BREAKING_RENAME", "SQL_CONCURRENT_IN_TX", "PARTIAL_REFACTOR_BROKEN_CALLER":
		return f.Severity == model.SevBlocker
	case "CIRCULAR_DEP_INTRODUCED":
		// Go package cycles are compile-breaking -> always Core Integrity; non-Go cycles may downgrade on low-risk PRs!
		return f.Severity == model.SevBlocker && strings.HasSuffix(strings.ToLower(f.File), ".go")
	case "TEST_LITERAL_LEAKED_TO_PROD":
		// Synthetic sentinel leaks remain core blockers; non-sentinels are already SevAdvisory.
		return f.Severity == model.SevBlocker
	}
	return false
}

// isWorkflowHygieneBlocker identifies non-core workflow/doc/hygiene blockers that stay Advisory
// on Stage 0 local inner-loop and Stage 1 `low`-risk PRs, and enforce on Medium+ PRs & trunk/release.
func isWorkflowHygieneBlocker(ruleID string) bool {
	switch ruleID {
	case "DOC_SYMBOL_OR_PATH_DRIFT",
		"KB_BROKEN_PATH_LINK", "KB_BROKEN_SYMBOL_LINK", "KB_BROKEN_WIKILINK", "KB_YAML_PARSE_ERROR",
		"CIRCULAR_DEP_INTRODUCED", "GENERATED_FILE_HAND_EDIT",
		"HARDCODED_HOME_PATH", "SNAPSHOT_AUTO_UPDATE_FLAG",
		"ENV_TEST_BRANCH_IN_PROD", "PHANTOM_PACKAGE_404",
		"PR_BLOAT_EXCEEDED",
		"PROD_STUB_PLACEHOLDER", "PROD_DEBUG_LEFTOVER",
		"FOCUS_OUTLINE_REMOVED", "PLACEHOLDER_PERSONA_IN_PROD", "UNDEFINED_CSS_VAR", "RAW_COLOR_BYPASS":
		return true
	}
	return false
}

// applyStageAndRiskPolicy applies the 4-stage & risk-tiered enforcement matrix cleanly.
func applyStageAndRiskPolicy(findings []model.Finding, stage ExecutionStage, mode string, profile RepoProfile, risk model.RiskSummary) []model.Finding {
	out := slices.Clone(findings)

	// StageLocal and StageDraftPR NEVER promote non-core advisories even under verify.mode = "strict"!
	// StagePR in `mode = "auto"` also NEVER surprise-promotes advisories solely due to risk tier;
	// reserve auto-promotion strictly for StageMergeQueue / StageRelease or explicit verify.mode = "strict".
	promoteStrict := mode == "strict" && stage != StageLocal && stage != StageDraftPR
	if mode == "auto" {
		switch stage {
		case StageMergeQueue, StageRelease:
			promoteStrict = true
		}
	}

	downgradeWorkflow := mode == "fast" || stage == StageLocal || stage == StageDraftPR
	if mode == "auto" {
		switch stage {
		case StageLocal, StageDraftPR:
			// StageLocal & StageDraftPR: Core Integrity ALWAYS enforces; workflow/doc/UI hygiene stays Advisory!
			downgradeWorkflow = true
		case StagePR:
			if risk.Tier == "low" || (profile == ProfilePrototype && risk.Score < 65) {
				downgradeWorkflow = true
			}
		}
	}

	for i := range out {
		f := &out[i]
		if promoteStrict && f.Severity == model.SevAdvisory && !f.AdvisoryOnly {
			f.Severity = model.SevBlocker
		}
		if downgradeWorkflow && f.Severity == model.SevBlocker && !isCoreIntegrityBlocker(*f) && isWorkflowHygieneBlocker(f.RuleID) {
			f.Severity = model.SevAdvisory
		}
	}
	return out
}

type inlineAllowKey struct {
	file   string
	line   int
	ruleID string
}

// detectUnusedInlineAllows emits Ruff-RUF100-style `UNUSED_LOUP_ALLOW` findings for stale
// `// loup:allow <RULE>` directives in diff-added lines (+/-1 line) that did not match any finding,
// attaching a safe deterministic line-removal TextEdit when the directive occupies its own line.
// Strictly SevAdvisory / AdvisoryOnly (never escalates to Blocker on merge_queue or release).
func detectUnusedInlineAllows(
	pairs []FilePair,
	headRawByPath map[string][]byte,
	addedLinesByPath map[string]map[int]string,
	matched map[inlineAllowKey]bool,
	demotedRules []string,
) []model.Finding {
	demoted := make(map[string]bool, len(demotedRules))
	for _, id := range demotedRules {
		if id != "" {
			demoted[strings.ToUpper(id)] = true
		}
	}
	var out []model.Finding
	for _, p := range pairs {
		if p.Head == nil {
			continue
		}
		normPath := filepath.ToSlash(p.Path)
		var added map[int]string
		if addedLinesByPath != nil {
			added = addedLinesByPath[normPath]
			if added == nil {
				added = addedLinesByPath[p.Path]
			}
		}
		normSrc := ""
		if raw := headRawByPath[normPath]; len(raw) > 0 {
			normSrc = strings.ReplaceAll(string(raw), "\r\n", "\n")
		} else if raw := headRawByPath[p.Path]; len(raw) > 0 {
			normSrc = strings.ReplaceAll(string(raw), "\r\n", "\n")
		}
		for _, d := range p.Head.Directives {
			if d.Kind != "allow" || d.Reason == "" {
				continue
			}
			// A waiver at line L applies ONLY to line L or L+1 (never L-1!).
			if addedLinesByPath != nil {
				_, okSame := added[d.Line]
				_, okNext := added[d.Line+1]
				if !okSame && !okNext {
					continue
				}
			}
			upperRule := strings.ToUpper(d.RuleID)
			if demoted[upperRule] {
				continue
			}
			k := inlineAllowKey{file: p.Path, line: d.Line, ruleID: upperRule}
			if !matched[k] {
				out = append(out, model.Finding{
					RuleID:       "UNUSED_LOUP_ALLOW",
					Category:     "code-health",
					Severity:     model.SevAdvisory,
					AdvisoryOnly: true,
					File:         p.Path,
					Line:         d.Line,
					Message:      fmt.Sprintf("Unused inline directive `// loup:allow %s` (no matching finding on line %d or %d)", d.RuleID, d.Line, d.Line+1),
					FixHint:      "Remove the stale `// loup:allow` directive so suppressions stay clean.",
					Fix:          buildRemoveCommentLineEdit(p.Path, normSrc, d.Line),
				})
			}
		}
	}
	return out
}

func buildRemoveCommentLineEdit(relPath, normSrc string, lineNum int) *model.TextEdit {
	if relPath == "" || normSrc == "" || lineNum <= 0 {
		return nil
	}
	start := 0
	cur := 1
	for cur < lineNum && start < len(normSrc) {
		nl := strings.IndexByte(normSrc[start:], '\n')
		if nl < 0 {
			return nil
		}
		start += nl + 1
		cur++
	}
	end := len(normSrc)
	hasNL := false
	if nl := strings.IndexByte(normSrc[start:], '\n'); nl >= 0 {
		end = start + nl
		hasNL = true
	}
	trimmed := strings.TrimSpace(normSrc[start:end])
	// Only auto-remove whole-line comment directives so inline trailing code on the same line is NEVER deleted!
	if !(strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "--")) {
		return nil
	}
	if hasNL {
		end++
	}
	return &model.TextEdit{File: relPath, StartByte: start, EndByte: end, Replacement: "", RuleID: "UNUSED_LOUP_ALLOW"}
}
