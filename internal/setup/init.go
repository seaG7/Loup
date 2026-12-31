package setup

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"strings"

	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/model"
)

const (
	manifestRelPath      = ".loup/.manifest.json"
	teamCacheManifest    = "team-manifest.json"
	agentsMarkStart      = "<!-- loup:context-pointer -->"
	agentsMarkEnd        = "<!-- /loup:context-pointer -->"
	gitAttrLoupLine      = "docs/loup/** linguist-generated=true"
	gitAttrContextLine   = ".loup/context/REPO_MAP.md linguist-generated=true"
)

var tsStrictTrueRe = model.NewLazyRegexp(`"strict"\s*:\s*true\b`)

// InitOptions configures non-destructive `loup init`.
type InitOptions struct {
	CI                 string // auto | github | gitlab | none
	DefaultBranch      string // optional resolved integration branch for generated CI triggers
	CacheDir           string // optional `<git-dir>/loup` dir to store team-manifest.json (zero untracked `.loup/.manifest.json`!)
	ActionVersion      string // optional GitHub Action version/tag pin (defaults to LOUP_CI_VERSION env or "source")
	DryRun             bool
	StartupTokenBudget int    // optional startup token budget (default 150)
	SkipGitattributes  bool   // true in prototype/ephemeral mode to avoid unnecessary .gitattributes churn
	HookProfile        string // minimal | standard | full (default minimal)
	WriteAgents        bool   // opt-in: create AGENTS.md if absent (default false: only patch existing AGENTS.md/CLAUDE.md)
}

// InitPlan describes the exact files `loup init` will create or update.
type InitPlan struct {
	DetectedStack []string `json:"detected_stack"`
	Files         []string `json:"files"`
}

type installManifest struct {
	CreatedFiles []string `json:"created_files"`
	PatchedFiles []string `json:"patched_files"`
}

type plannedWrite struct {
	rel     string
	content string
}

// PlanAndApplyInit performs workspace-aware discovery and deterministic non-destructive setup.
func PlanAndApplyInit(repoRoot string, opts InitOptions) (*InitPlan, error) {
	ciMode := strings.ToLower(strings.TrimSpace(cmp.Or(opts.CI, "auto")))
	switch ciMode {
	case "auto":
		ciMode = detectCIMode(repoRoot)
	case "github", "gitlab", "none":
	default:
		return nil, fmt.Errorf("invalid --ci mode %q (expected auto | github | gitlab | none)", opts.CI)
	}

	stack := detectWorkspaceStack(repoRoot)
	plan := &InitPlan{DetectedStack: stack}
	mPath := resolveTeamManifestPath(repoRoot, opts.CacheDir)
	legacyMPath := filepath.Join(repoRoot, filepath.FromSlash(manifestRelPath))
	manifest := installManifest{}
	if prevRaw, err := os.ReadFile(mPath); err == nil {
		_ = json.Unmarshal(prevRaw, &manifest)
	} else if mPath != legacyMPath {
		if prevRaw, lErr := os.ReadFile(legacyMPath); lErr == nil {
			_ = json.Unmarshal(prevRaw, &manifest)
		}
	}
	appendUnique := func(dst *[]string, v string) {
		for _, cur := range *dst {
			if cur == v {
				return
			}
		}
		*dst = append(*dst, v)
	}

	writes := []plannedWrite{{rel: config.DefaultFileName, content: defaultLoupTOML(opts.StartupTokenBudget, opts.HookProfile)}}
	switch ciMode {
	case "github":
		writes = append(writes, plannedWrite{rel: ".github/workflows/loup-check.yml", content: githubWorkflowYAMLWithVersion(opts.DefaultBranch, opts.ActionVersion)})
	case "gitlab":
		writes = append(writes, plannedWrite{rel: ".gitlab-ci.loup.yml", content: gitlabCIYAML()})
	}

	for _, w := range writes {
		plan.Files = append(plan.Files, w.rel)
	}
	shouldPatchAgentsMD := opts.WriteAgents || fileExists(filepath.Join(repoRoot, "AGENTS.md"))
	if shouldPatchAgentsMD {
		plan.Files = append(plan.Files, "AGENTS.md (2-line context pointer)")
	}
	shouldPatchClaudeMD := fileExists(filepath.Join(repoRoot, "CLAUDE.md"))
	if shouldPatchClaudeMD {
		plan.Files = append(plan.Files, "CLAUDE.md (2-line context pointer)")
	}

	if opts.DryRun {
		return plan, nil
	}

	for _, w := range writes {
		full := filepath.Join(repoRoot, filepath.FromSlash(w.rel))
		if _, err := os.Stat(full); err == nil {
			continue
		}
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			return nil, err
		}
		if err := os.WriteFile(full, []byte(w.content), 0o644); err != nil {
			return nil, err
		}
		appendUnique(&manifest.CreatedFiles, w.rel)
	}

	if shouldPatchAgentsMD {
		if patched, err := ensurePointerInFile(repoRoot, "AGENTS.md"); err != nil {
			return nil, err
		} else if patched {
			appendUnique(&manifest.PatchedFiles, "AGENTS.md")
		}
	}
	if shouldPatchClaudeMD {
		if patched, err := ensurePointerInFile(repoRoot, "CLAUDE.md"); err != nil {
			return nil, err
		} else if patched {
			appendUnique(&manifest.PatchedFiles, "CLAUDE.md")
		}
	}

	if err := os.MkdirAll(filepath.Dir(mPath), 0o755); err != nil {
		return nil, err
	}
	raw, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(mPath, raw, 0o644); err != nil {
		return nil, err
	}
	return plan, nil
}

// UninstallLocal removes ONLY local caches and the local pre-commit Loup block without reading
// `.loup/.manifest.json` or touching any git-tracked team files (`AGENTS.md`, `.github/workflows`, `loup.toml`).
func UninstallLocal(repoRoot, cacheDir string) ([]string, error) {
	return uninstallLocalCachesAndPreCommit(repoRoot, cacheDir), nil
}

func uninstallLocalCachesAndPreCommit(repoRoot, cacheDir string) []string {
	var removed []string
	if cacheDir != "" {
		for _, f := range []string{
			"facts.cbor.zst", "facts-delta.cbor", "facts.lock", "graph.cbor.zst", "docs.cbor.zst",
			"search.cbor.zst", "read-symmap.json", "hook-trace.tsv", "advisory-demoted.json", "stats-window.json",
			"dashboard.html", "map.html",
			"kb-cache.json", "worktree-cache.json", "analytics-cache.json",
			"design-profile.json", "stop-clean.json", "head-baseline.json", "filters-head.cache",
			"head-config.json", "head-langs.json", "cache-prune.stamp",
			"local.toml", "manifest.json", "jit-index.json", "session-state.jsonl",
		} {
			if err := os.Remove(filepath.Join(cacheDir, f)); err == nil {
				removed = append(removed, filepath.ToSlash(filepath.Join(cacheDir, f)))
			}
		}
		if entries, rErr := os.ReadDir(cacheDir); rErr == nil {
			for _, e := range entries {
				if e.IsDir() {
					continue
				}
				n := e.Name()
				if strings.HasPrefix(n, "hook-") || strings.HasPrefix(n, "compact-") ||
					strings.HasPrefix(n, "head-config-") || strings.HasPrefix(n, "design-profile-") ||
					strings.HasPrefix(n, "wrap-thrash-") || strings.HasPrefix(n, "stop-clean") ||
					strings.HasPrefix(n, "session-edits-") || strings.HasPrefix(n, "filters-head-") {
					if os.Remove(filepath.Join(cacheDir, n)) == nil {
						removed = append(removed, filepath.ToSlash(filepath.Join(cacheDir, n)))
					}
				}
			}
		}
		for _, sub := range []string{"docs", "head-blobs", "wrap-logs"} {
			subDir := filepath.Join(cacheDir, sub)
			if info, sErr := os.Stat(subDir); sErr == nil && info.IsDir() {
				if os.RemoveAll(subDir) == nil {
					removed = append(removed, filepath.ToSlash(subDir))
				}
			}
		}
	}
	if !isLinkedOrMultiWorktree(repoRoot) {
		if ok, _ := stripMarkedBlock(filepath.Join(filepath.Dir(resolveGitConfigPath(repoRoot)), "hooks", "pre-commit"), "# --- LOUP-PRE-COMMIT-START ---", "# --- LOUP-PRE-COMMIT-END ---"); ok {
			removed = append(removed, ".git/hooks/pre-commit (loup block)")
		}
	}
	return removed
}

func resolveTeamManifestPath(repoRoot, cacheDir string) string {
	if cacheDir != "" {
		return filepath.Join(cacheDir, teamCacheManifest)
	}
	gitLoupDir := filepath.Join(filepath.Dir(resolveGitConfigPath(repoRoot)), "loup")
	if info, err := os.Stat(gitLoupDir); err == nil && info.IsDir() {
		return filepath.Join(gitLoupDir, teamCacheManifest)
	}
	return filepath.Join(repoRoot, filepath.FromSlash(manifestRelPath))
}

// isLinkedOrMultiWorktree reports whether repoRoot is a linked worktree (`.git` is a file)
// OR its common git dir currently hosts >= 1 linked worktree under `<commonDir>/worktrees`.
func isLinkedOrMultiWorktree(repoRoot string) bool {
	dotGit := filepath.Join(repoRoot, ".git")
	info, err := os.Stat(dotGit)
	if err != nil {
		return false
	}
	if !info.IsDir() {
		return true
	}
	commonDir := filepath.Dir(resolveGitConfigPath(repoRoot))
	entries, rErr := os.ReadDir(filepath.Join(commonDir, "worktrees"))
	if rErr != nil {
		return false
	}
	for _, e := range entries {
		if e.IsDir() {
			return true
		}
	}
	return false
}

// Uninstall cleanly removes Loup artifacts recorded in <cacheDir>/team-manifest.json (or legacy .loup/.manifest.json).
// Without purge: preserves user rules, loup.toml, team-committed tracked files during local uninstall, and local metrics (<git-dir>/loup/runs.jsonl).
func Uninstall(repoRoot, cacheDir string, purge bool) ([]string, error) {
	var removed []string
	legacyMPath := filepath.Join(repoRoot, filepath.FromSlash(manifestRelPath))
	cacheMPath := ""
	if cacheDir != "" {
		cacheMPath = filepath.Join(cacheDir, teamCacheManifest)
	}
	hasTeamManifest := false
	var teamManifest installManifest
	for _, cand := range []string{cacheMPath, legacyMPath} {
		if cand == "" {
			continue
		}
		if raw, err := os.ReadFile(cand); err == nil {
			if json.Unmarshal(raw, &teamManifest) == nil {
				hasTeamManifest = true
				for _, rel := range teamManifest.CreatedFiles {
					if !purge && rel == config.DefaultFileName {
						continue
					}
					cleanRel := filepath.Clean(filepath.FromSlash(rel))
					if !filepath.IsLocal(cleanRel) || cleanRel == "." {
						continue
					}
					full := filepath.Join(repoRoot, cleanRel)
					if err := os.Remove(full); err == nil {
						removed = append(removed, rel)
					}
				}
				break
			}
		}
	}
	// Strip tracked team files (AGENTS.md, CLAUDE.md, .gitattributes) ONLY on team uninstall or explicit --purge
	// so `--local` uninstall (even if run twice!) never mutates committed repository files.
	stripTracked := purge || hasTeamManifest

	if stripTracked {
		for _, doc := range []string{"AGENTS.md", "CLAUDE.md"} {
			if ok, err := stripMarkedBlock(filepath.Join(repoRoot, doc), agentsMarkStart, agentsMarkEnd); err != nil {
				return removed, err
			} else if ok {
				removed = append(removed, doc+" (loup block)")
			}
		}
		for _, line := range []string{gitAttrLoupLine, gitAttrContextLine} {
			if ok, err := stripLineFromFile(filepath.Join(repoRoot, ".gitattributes"), line); err != nil {
				return removed, err
			} else if ok {
				removed = append(removed, ".gitattributes (loup line)")
			}
		}
	}

	removed = append(removed, uninstallLocalCachesAndPreCommit(repoRoot, cacheDir)...)
	if purge {
		for _, rel := range []string{config.DefaultFileName, ".loup", "docs/loup"} {
			full := filepath.Join(repoRoot, filepath.FromSlash(rel))
			if _, err := os.Stat(full); err == nil {
				if err := os.RemoveAll(full); err == nil {
					removed = append(removed, rel)
				}
			}
		}
		if cacheDir != "" {
			_ = os.RemoveAll(cacheDir)
		}
	} else {
		_ = os.Remove(legacyMPath)
		if cacheMPath != "" {
			_ = os.Remove(cacheMPath)
		}
		if cacheDir != "" {
			_ = os.Remove(cacheDir) // removes cacheDir ONLY if completely empty (preserves runs.jsonl)
		}
	}
	return removed, nil
}

// detectWorkspaceStack scans root + depth-1/2 workspace subdirectories (monorepo-aware!).
func detectWorkspaceStack(repoRoot string) []string {
	dirs := []string{repoRoot}
	for _, sub := range []string{"apps", "services", "packages", "cmd", "backend", "frontend", "crates", "libs", "modules"} {
		p := filepath.Join(repoRoot, sub)
		if entries, err := os.ReadDir(p); err == nil {
			dirs = append(dirs, p)
			for _, e := range entries {
				if e.IsDir() && !strings.HasPrefix(e.Name(), ".") {
					dirs = append(dirs, filepath.Join(p, e.Name()))
				}
			}
		}
	}

	checks := []struct {
		label string
		files []string
	}{
		{"go", []string{"go.mod", "go.work"}},
		{"golangci-lint", []string{".golangci.yml", ".golangci.yaml", ".golangci.toml"}},
		{"node/ts", []string{"package.json", "pnpm-workspace.yaml", "tsconfig.json"}},
		{"biome", []string{"biome.json", "biome.jsonc"}},
		{"eslint", []string{"eslint.config.js", "eslint.config.mjs", "eslint.config.ts", ".eslintrc.json"}},
		{"python", []string{"pyproject.toml", "uv.lock", "requirements.txt"}},
		{"ruff", []string{"ruff.toml", ".ruff.toml"}},
		{"rust", []string{"Cargo.toml"}},
		{"java/kotlin", []string{"pom.xml", "build.gradle", "build.gradle.kts"}},
		{"dotnet/csharp", []string{"global.json", "Directory.Build.props", "*.csproj", "*.sln"}},
		{"c/cpp", []string{"CMakeLists.txt", "meson.build", "compile_commands.json"}},
		{"php", []string{"composer.json"}},
		{"ruby", []string{"Gemfile"}},
		{"swift", []string{"Package.swift"}},
		{"dart/flutter", []string{"pubspec.yaml"}},
		{"elixir", []string{"mix.exs"}},
		{"zig", []string{"build.zig"}},
	}

	topo := config.DiscoverWorkspace(repoRoot)
	var stack []string
	seenStack := make(map[string]bool)
	addStack := func(s string) {
		if s != "" && !seenStack[s] {
			seenStack[s] = true
			stack = append(stack, s)
		}
	}
	for _, u := range topo.Units {
		for _, s := range u.Stacks {
			addStack(s)
		}
	}
	for _, c := range checks {
		if topo.Kind == config.ArchetypeUnity && c.label == "dotnet/csharp" {
			continue
		}
		for _, d := range dirs {
			if anyFileExists(d, c.files...) {
				addStack(c.label)
				break
			}
		}
	}
	return stack
}

func detectCIMode(repoRoot string) string {
	if dirHasFiles(filepath.Join(repoRoot, ".github", "workflows")) {
		return "github"
	}
	if fileExists(filepath.Join(repoRoot, ".gitlab-ci.yml")) {
		return "gitlab"
	}
	// Zero-waste CI: do not auto-generate a Linux CI pipeline on Unity/Godot/Unreal/Embedded/Prototype repos
	// that do not already have CI configured (explicit `--ci github|gitlab` still works!).
	if !config.DiscoverWorkspace(repoRoot).NeedsCI {
		return "none"
	}
	gitCfgPath := resolveGitConfigPath(repoRoot)
	if raw, err := os.ReadFile(gitCfgPath); err == nil {
		lower := strings.ToLower(string(raw))
		if strings.Contains(lower, "github.com") {
			return "github"
		}
		if strings.Contains(lower, "gitlab") {
			return "gitlab"
		}
	}
	return "none"
}

// resolveGitConfigPath resolves `.git/config` cleanly for both normal repos and linked git worktrees.
func resolveGitConfigPath(repoRoot string) string {
	dotGit := filepath.Join(repoRoot, ".git")
	info, err := os.Stat(dotGit)
	if err != nil {
		return filepath.Join(dotGit, "config")
	}
	if info.IsDir() {
		return filepath.Join(dotGit, "config")
	}
	// Linked git worktree: `.git` is a file containing `gitdir: <path>`
	raw, err := os.ReadFile(dotGit)
	if err != nil {
		return filepath.Join(dotGit, "config")
	}
	if line, ok := strings.CutPrefix(strings.TrimSpace(string(raw)), "gitdir:"); ok {
		gd := strings.TrimSpace(line)
		if !filepath.IsAbs(gd) {
			gd = filepath.Join(repoRoot, gd)
		}
		if commonRaw, cErr := os.ReadFile(filepath.Join(gd, "commondir")); cErr == nil {
			cd := strings.TrimSpace(string(commonRaw))
			if !filepath.IsAbs(cd) {
				cd = filepath.Join(gd, cd)
			}
			return filepath.Join(cd, "config")
		}
		return filepath.Join(gd, "config")
	}
	return filepath.Join(dotGit, "config")
}

func dirExists(p string) bool {
	info, err := os.Stat(p)
	return err == nil && info.IsDir()
}

func ensurePointerInFile(repoRoot, fileName string) (bool, error) {
	p := filepath.Join(repoRoot, fileName)
	block := agentsMarkStart + "\n" +
		"Keep native read/grep for routine lookups. Use `loup ctx --impact <file#Symbol>` before breaking APIs and `loup ctx --diff` when resuming a branch.\n" +
		agentsMarkEnd + "\n"

	raw, err := os.ReadFile(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return true, os.WriteFile(p, []byte(block), 0o644)
		}
		return false, err
	}
	s := string(raw)
	if strings.Contains(s, agentsMarkStart) {
		return false, nil
	}
	if !strings.HasSuffix(s, "\n") {
		s += "\n"
	}
	return true, os.WriteFile(p, []byte(s+"\n"+block), 0o644)
}

func stripMarkedBlock(path, startMark, endMark string) (bool, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	s := string(raw)
	i := strings.Index(s, startMark)
	if i < 0 {
		return false, nil
	}
	afterStart := i + len(startMark)
	relEnd := strings.Index(s[afterStart:], endMark)
	if relEnd < 0 {
		return false, nil
	}
	updated := strings.TrimSpace(s[:i] + s[afterStart+relEnd+len(endMark):])
	if updated == "" {
		if err := os.Remove(path); err != nil {
			return false, err
		}
		return true, nil
	}
	if err := os.WriteFile(path, []byte(updated+"\n"), 0o644); err != nil {
		return false, err
	}
	return true, nil
}

func stripLineFromFile(path, target string) (bool, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	var kept []string
	found := false
	for line := range strings.SplitSeq(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
		if strings.TrimSpace(line) == target {
			found = true
			continue
		}
		kept = append(kept, line)
	}
	if !found {
		return false, nil
	}
	joined := strings.TrimSpace(strings.Join(kept, "\n"))
	if joined == "" {
		if err := os.Remove(path); err != nil {
			return false, err
		}
		return true, nil
	}
	if err := os.WriteFile(path, []byte(joined+"\n"), 0o644); err != nil {
		return false, err
	}
	return true, nil
}

func anyFileExists(root string, names ...string) bool {
	for _, n := range names {
		if strings.ContainsAny(n, "*?") {
			if matches, err := filepath.Glob(filepath.Join(root, n)); err == nil && len(matches) > 0 {
				return true
			}
			continue
		}
		if fileExists(filepath.Join(root, n)) {
			return true
		}
	}
	return false
}

func fileExists(p string) bool {
	info, err := os.Stat(p)
	return err == nil && !info.IsDir()
}

func dirHasFiles(dir string) bool {
	entries, err := os.ReadDir(dir)
	return err == nil && len(entries) > 0
}

// stripJSONCComments strips // and /* */ comments while preserving string literals like `"@/*"` and `"src/**/*"`.
func stripJSONCComments(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	inStr := false
	for i := 0; i < len(s); i++ {
		if inStr {
			b.WriteByte(s[i])
			if s[i] == '\\' && i+1 < len(s) {
				i++
				b.WriteByte(s[i])
			} else if s[i] == '"' {
				inStr = false
			}
			continue
		}
		if s[i] == '"' {
			inStr = true
			b.WriteByte(s[i])
			continue
		}
		if s[i] == '/' && i+1 < len(s) && s[i+1] == '/' {
			for i < len(s) && s[i] != '\n' {
				i++
			}
			if i < len(s) {
				b.WriteByte('\n')
			}
			continue
		}
		if s[i] == '/' && i+1 < len(s) && s[i+1] == '*' {
			i += 2
			for i+1 < len(s) && !(s[i] == '*' && s[i+1] == '/') {
				i++
			}
			i++
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func defaultLoupTOML(budget int, hookProfile string) string {
	budget = cmp.Or(budget, 150)
	hookProf := cmp.Or(strings.ToLower(strings.TrimSpace(hookProfile)), "minimal")
	return fmt.Sprintf(`version = 1
offline = false

[git]
default_branch = "auto"

[docs]
sources = ["AGENTS.md", "CLAUDE.md", "README.md", "docs/**/*.md"]
kb_dirs = ["docs/kb", "docs/adr"]
startup_token_budget = %d

[verify]
mode = "auto"    # auto | fast | balanced | strict
profile = "auto" # auto | prototype | product | platform
phantom_package_check = false
# sql_dialect = "postgres" # optional: postgres | mysql | sqlite
# test_cmd = "" # optional: custom test command for loup test (e.g. "pnpm turbo test")

[hooks]
profile = %q # minimal | standard | full
auto_wrap = false
# auto_wrap_allow = true # optional: auto-approve allowlisted test/lint runners in Claude Code
jit_context = true

[view]
max_nodes = 15
max_edges = 28

[analytics]
enabled = true
storage = "local"

# Optional opt-in external scanner adapters (BaseRef-trusted; run with --adapters or LOUP_ALLOW_ADAPTERS=1):
# [[adapters]]
# name = "gitleaks"
# format = "gitleaks"
# command = ["gitleaks", "detect", "--no-git", "--report-format", "json", "--report-path", "-"]
# domain = "secret"
# supersedes = ["RAW_SECRET_IN_CODE", "GENERIC_HARDCODED_SECRET", "SECRET_ENV_FALLBACK_DEFAULT"]
# optional = true
`, budget, hookProf)
}

func githubWorkflowYAML(defaultBranch string) string {
	return githubWorkflowYAMLWithVersion(defaultBranch, "")
}

func githubWorkflowYAMLWithVersion(defaultBranch, actionVersion string) string {
	branches := "main, master"
	db := strings.TrimPrefix(strings.TrimSpace(defaultBranch), "origin/")
	if db != "" && db != "auto" && db != "HEAD" && db != "main" && db != "master" && !strings.ContainsAny(db, "[]\n\r,:\"") {
		branches = db
	}
	return githubWorkflowYAMLWithBranches(branches, actionVersion)
}

func githubWorkflowYAMLWithBranches(branchesExpr, actionVersion string) string {
	branches := strings.TrimSpace(branchesExpr)
	if branches == "" || strings.ContainsAny(branches, "[]\n\r") {
		branches = "main, master"
	}
	ver := strings.TrimSpace(actionVersion)
	if ver == "" {
		ver = strings.TrimSpace(os.Getenv("LOUP_CI_VERSION"))
	}
	if ver == "" || strings.ContainsAny(ver, "\"\n\r\\") {
		ver = "source"
	}
	actionRef := "seaG7/Loup/action@main"
	if strings.HasPrefix(ver, "v") && !strings.ContainsAny(ver, " \t\n\r@") {
		actionRef = "seaG7/Loup/action@" + ver
	}
	return fmt.Sprintf(`name: Loup Commit Integrity
on:
  push:
    branches: [%s]`, branches) + `
  pull_request:
    types: [opened, synchronize, reopened, ready_for_review, converted_to_draft]
  merge_group:

concurrency:
  group: loup-${{ github.event.pull_request.number || github.ref }}
  cancel-in-progress: ${{ github.event_name == 'pull_request' }}

permissions:
  contents: read

jobs:
  loup-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
          # For >50k-commit repos with network access, you may add "filter: blob:none"
          # (note: incompatible with LOUP_OFFLINE=1 / air-gapped runners).
      - name: Restore Loup AST/Graph cache (PR)
        if: github.event_name != 'push'
        uses: actions/cache/restore@v4
        with:
          path: |
            .git/loup/facts.cbor.zst
            .git/loup/graph.cbor.zst
            .git/loup/docs.cbor.zst
          key: loup-cache-${{ runner.os }}-${{ github.base_ref || github.ref_name }}-${{ github.sha }}
          restore-keys: |
            loup-cache-${{ runner.os }}-${{ github.base_ref || github.ref_name }}-
            loup-cache-${{ runner.os }}-
      - name: Cache Loup AST/Graph artifacts (default branch push)
        if: github.event_name == 'push'
        uses: actions/cache@v4
        with:
          path: |
            .git/loup/facts.cbor.zst
            .git/loup/graph.cbor.zst
            .git/loup/docs.cbor.zst
          key: loup-cache-${{ runner.os }}-${{ github.ref_name }}-${{ github.sha }}
          restore-keys: |
            loup-cache-${{ runner.os }}-${{ github.ref_name }}-
            loup-cache-${{ runner.os }}-
      - uses: ` + actionRef + `
        with:
          # Pin to a published release tag (e.g. "v0.3.0") via LOUP_CI_VERSION for ~2s pre-built binary install; "source" builds from Go source.
          version: "` + ver + `"
          args: "ci"
          sarif-out: "loup.sarif"
          fix-packet-out: "loup-fix-packet.json"
          receipt-out: "loup-receipt.json"
      - name: Upload Loup CI artifacts (SARIF, Agent Fix Packet, Receipt)
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: loup-ci-artifacts
          if-no-files-found: ignore
          path: |
            loup.sarif
            loup-fix-packet.json
            loup-receipt.json
      # Optional: upload SARIF to GitHub Code Scanning (requires permissions: security-events: write)
      # - if: always()
      #   uses: github/codeql-action/upload-sarif@v3
      #   with:
      #     sarif_file: loup.sarif
`
}

func gitlabCIYAML() string {
	return `loup-check:
  stage: test
  interruptible: true
  variables:
    GIT_DEPTH: "0"
    LOUP_VERSION: "v0.3.0"
  before_script:
    - |
      if ! command -v loup >/dev/null 2>&1; then
        curl -fsSL "https://raw.githubusercontent.com/seaG7/Loup/main/scripts/install.sh" | LOUP_VERSION="${LOUP_VERSION}" sh
        export PATH="$HOME/.local/bin:$PATH"
      fi
  script:
    - loup ci --format gitlab-codequality > gl-code-quality-report.json
  artifacts:
    when: always
    reports:
      codequality: gl-code-quality-report.json
`
}
