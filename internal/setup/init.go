package setup

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
)

const (
	manifestRelPath    = ".loup/.manifest.json"
	agentsMarkStart    = "<!-- loup:context-pointer -->"
	agentsMarkEnd      = "<!-- /loup:context-pointer -->"
	gitAttrLoupLine    = "docs/loup/** linguist-generated=true"
	gitAttrContextLine = ".loup/context/REPO_MAP.md linguist-generated=true"
)

var tsStrictTrueRe = regexp.MustCompile(`"strict"\s*:\s*true\b`)

// DoctorItem is one factual Day-0 harness readiness observation (PASS | GAP | RISK).
type DoctorItem struct {
	Status  string `json:"status"` // PASS | GAP | RISK
	Check   string `json:"check"`
	Message string `json:"message"`
}

// RunDoctor executes a strictly read-only Day-0 Harness & Context Readiness audit (zero disk writes).
func RunDoctor(repoRoot string, cfg config.Config, files []*astcore.FileFacts) []DoctorItem {
	var items []DoctorItem

	// 1. Lockfile presence (universal across Go, JS/TS, Python, Rust, Java, .NET, PHP, Ruby, Swift, Dart, Elixir)
	hasLockfile := anyFileExists(repoRoot,
		"go.sum", "pnpm-lock.yaml", "package-lock.json", "yarn.lock", "bun.lock", "bun.lockb",
		"uv.lock", "poetry.lock", "Pipfile.lock", "Cargo.lock",
		"gradle.lockfile", "packages.lock.json", "composer.lock", "Gemfile.lock",
		"Package.resolved", "pubspec.lock", "mix.lock", "flake.lock",
	)
	if hasLockfile {
		items = append(items, DoctorItem{Status: "PASS", Check: "lockfile", Message: "Deterministic dependency lockfile detected"})
	} else {
		items = append(items, DoctorItem{Status: "GAP", Check: "lockfile", Message: "No dependency lockfile found (go.sum/pnpm-lock.yaml/uv.lock/Cargo.lock/composer.lock/Gemfile.lock/etc.)"})
	}

	// 2. CI workflow presence
	hasCI := dirHasFiles(filepath.Join(repoRoot, ".github", "workflows")) || fileExists(filepath.Join(repoRoot, ".gitlab-ci.yml"))
	if hasCI {
		items = append(items, DoctorItem{Status: "PASS", Check: "ci_config", Message: "CI pipeline configuration detected"})
	} else {
		items = append(items, DoctorItem{Status: "GAP", Check: "ci_config", Message: "No GitHub Actions or GitLab CI pipeline found"})
	}

	// 3. TypeScript strict mode check (string-aware JSONC comment stripping so "@/*" never eats "strict": true!)
	if raw, err := os.ReadFile(filepath.Join(repoRoot, "tsconfig.json")); err == nil {
		stripped := stripJSONCComments(string(raw))
		if tsStrictTrueRe.MatchString(stripped) {
			items = append(items, DoctorItem{Status: "PASS", Check: "ts_strict", Message: "TypeScript strict mode enabled"})
		} else {
			items = append(items, DoctorItem{Status: "GAP", Check: "ts_strict", Message: "tsconfig.json does not enable strict mode (weak static backpressure for AI)"})
		}
	}

	// 4. Context Hygiene: check root AI instruction size against startup_token_budget
	budget := cmp.Or(cfg.Docs.StartupTokenBudget, 600)
	for _, doc := range []string{"AGENTS.md", "CLAUDE.md"} {
		if raw, err := os.ReadFile(filepath.Join(repoRoot, doc)); err == nil {
			toks := max(1, len(raw)/4)
			if toks > budget {
				items = append(items, DoctorItem{
					Status:  "RISK",
					Check:   "context_budget",
					Message: fmt.Sprintf("%s is ~%d tokens (exceeds %d token startup budget — risk of Context Rot)", doc, toks, budget),
				})
			} else {
				items = append(items, DoctorItem{
					Status:  "PASS",
					Check:   "context_budget",
					Message: fmt.Sprintf("%s is ~%d tokens (within %d token budget)", doc, toks, budget),
				})
			}
		}
	}

	// 5. Monster Context-Toxic source files (>800 LOC), sorted descending by LOC!
	type bigFile struct {
		path string
		loc  int
	}
	var oversized []bigFile
	for _, f := range files {
		if f != nil && f.LineCount > 800 && !astcore.IsTestFile(f.Path) {
			oversized = append(oversized, bigFile{path: f.Path, loc: f.LineCount})
		}
	}
	slices.SortFunc(oversized, func(a, b bigFile) int {
		if c := cmp.Compare(b.loc, a.loc); c != 0 {
			return c
		}
		return cmp.Compare(a.path, b.path)
	})
	if len(oversized) > 0 {
		limit := min(len(oversized), 5)
		labels := make([]string, limit)
		for i := range limit {
			labels[i] = fmt.Sprintf("%s (%d LOC)", oversized[i].path, oversized[i].loc)
		}
		items = append(items, DoctorItem{
			Status:  "RISK",
			Check:   "oversized_files",
			Message: fmt.Sprintf("%d source file(s) exceed 800 LOC (high context cost for AI): %s", len(oversized), strings.Join(labels, ", ")),
		})
	} else {
		items = append(items, DoctorItem{Status: "PASS", Check: "oversized_files", Message: "No oversized (>800 LOC) source files detected"})
	}

	// 6. Native AI agent hooks & PATH readiness (especially important on Windows GUI launchers!)
	installedHooks, missingHooks := inspectAgentHooks(repoRoot)
	_, onPathErr := exec.LookPath("loup")
	if len(installedHooks) > 0 {
		if onPathErr != nil {
			items = append(items, DoctorItem{
				Status:  "RISK",
				Check:   "agent_hooks",
				Message: fmt.Sprintf("Loup hooks configured for [%s], but `loup` binary was not found on PATH (hooks will fail-open)", strings.Join(installedHooks, ", ")),
			})
		} else {
			items = append(items, DoctorItem{
				Status:  "PASS",
				Check:   "agent_hooks",
				Message: fmt.Sprintf("Native Loup hooks installed for [%s] and `loup` is resolvable on PATH", strings.Join(installedHooks, ", ")),
			})
		}
	}
	if len(missingHooks) > 0 {
		items = append(items, DoctorItem{
			Status:  "GAP",
			Check:   "agent_hooks",
			Message: fmt.Sprintf("Agent config dir(s) detected [%s] without Loup hooks — run `loup hook install --agent all`", strings.Join(missingHooks, ", ")),
		})
	}

	return items
}

// DetectAgentDirs returns AI agent dialects whose project config directories exist in repoRoot.
func DetectAgentDirs(repoRoot string) []string {
	candidates := []struct {
		agent string
		dir   string
	}{
		{"claude", ".claude"},
		{"codex", ".codex"},
		{"cursor", ".cursor"},
		{"opencode", ".opencode"},
	}
	var found []string
	for _, c := range candidates {
		if info, err := os.Stat(filepath.Join(repoRoot, c.dir)); err == nil && info.IsDir() {
			found = append(found, c.agent)
		}
	}
	return found
}

func inspectAgentHooks(repoRoot string) (installed, missing []string) {
	checks := []struct {
		agent string
		dir   string
		file  string
	}{
		{"claude", ".claude", ".claude/settings.json"},
		{"codex", ".codex", ".codex/hooks.json"},
		{"cursor", ".cursor", ".cursor/hooks.json"},
		{"opencode", ".opencode", ".opencode/plugins/loup-hook.js"},
	}
	for _, c := range checks {
		raw, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(c.file)))
		if err == nil && strings.Contains(string(raw), "loup hook") || (err == nil && c.agent == "opencode" && strings.Contains(string(raw), "LoupPlugin")) {
			installed = append(installed, c.agent)
			continue
		}
		if info, sErr := os.Stat(filepath.Join(repoRoot, c.dir)); sErr == nil && info.IsDir() {
			missing = append(missing, c.agent)
		}
	}
	return installed, missing
}

// InitOptions configures non-destructive `loup init`.
type InitOptions struct {
	CI                 string // github | gitlab | none
	DryRun             bool
	StartupTokenBudget int  // optional adaptive startup budget (e.g. 400 for prototype, default 600)
	SkipGitattributes  bool // true in prototype/ephemeral mode to avoid unnecessary .gitattributes churn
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
	mPath := filepath.Join(repoRoot, filepath.FromSlash(manifestRelPath))
	manifest := installManifest{}
	if prevRaw, err := os.ReadFile(mPath); err == nil {
		_ = json.Unmarshal(prevRaw, &manifest)
	}
	appendUnique := func(dst *[]string, v string) {
		for _, cur := range *dst {
			if cur == v {
				return
			}
		}
		*dst = append(*dst, v)
	}

	writes := []plannedWrite{{rel: config.DefaultFileName, content: defaultLoupTOML(opts.StartupTokenBudget)}}
	switch ciMode {
	case "github":
		writes = append(writes, plannedWrite{rel: ".github/workflows/loup-check.yml", content: githubWorkflowYAML()})
	case "gitlab":
		writes = append(writes, plannedWrite{rel: ".gitlab-ci.loup.yml", content: gitlabCIYAML()})
	}

	for _, w := range writes {
		plan.Files = append(plan.Files, w.rel)
	}
	plan.Files = append(plan.Files, "AGENTS.md (2-line context pointer)")
	shouldPatchClaudeMD := fileExists(filepath.Join(repoRoot, "CLAUDE.md")) || dirExists(filepath.Join(repoRoot, ".claude"))
	if shouldPatchClaudeMD {
		plan.Files = append(plan.Files, "CLAUDE.md (2-line context pointer)")
	}
	if !opts.SkipGitattributes {
		plan.Files = append(plan.Files, ".gitattributes (linguist-generated)")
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

	if patched, err := ensurePointerInFile(repoRoot, "AGENTS.md"); err != nil {
		return nil, err
	} else if patched {
		appendUnique(&manifest.PatchedFiles, "AGENTS.md")
	}
	if shouldPatchClaudeMD {
		if patched, err := ensurePointerInFile(repoRoot, "CLAUDE.md"); err != nil {
			return nil, err
		} else if patched {
			appendUnique(&manifest.PatchedFiles, "CLAUDE.md")
		}
	}

	if !opts.SkipGitattributes {
		if patched, err := ensureGitattributes(repoRoot); err != nil {
			return nil, err
		} else if patched {
			appendUnique(&manifest.PatchedFiles, ".gitattributes")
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

// Uninstall cleanly removes Loup artifacts recorded in .loup/.manifest.json, including .gitattributes lines!
// Without purge: preserves user rules, loup.toml, and local metrics (<git-dir>/loup/runs.jsonl).
func Uninstall(repoRoot, cacheDir string, purge bool) ([]string, error) {
	var removed []string
	mPath := filepath.Join(repoRoot, filepath.FromSlash(manifestRelPath))
	if raw, err := os.ReadFile(mPath); err == nil {
		var m installManifest
		if json.Unmarshal(raw, &m) == nil {
			for _, rel := range m.CreatedFiles {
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
		}
	}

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

	for _, f := range []string{
		"facts.cbor.zst", "graph.cbor.zst", "docs.cbor.zst",
		"dashboard.html", "map.html",
		"kb-cache.json", "worktree-cache.json", "analytics-cache.json",
	} {
		if err := os.Remove(filepath.Join(cacheDir, f)); err == nil {
			removed = append(removed, filepath.ToSlash(filepath.Join(cacheDir, f)))
		}
	}
	if entries, rErr := os.ReadDir(cacheDir); rErr == nil {
		for _, e := range entries {
			if !e.IsDir() && strings.HasPrefix(e.Name(), "hook-") {
				if os.Remove(filepath.Join(cacheDir, e.Name())) == nil {
					removed = append(removed, filepath.ToSlash(filepath.Join(cacheDir, e.Name())))
				}
			}
		}
	}
	ephemDocs := filepath.Join(cacheDir, "docs")
	if info, sErr := os.Stat(ephemDocs); sErr == nil && info.IsDir() {
		if os.RemoveAll(ephemDocs) == nil {
			removed = append(removed, filepath.ToSlash(ephemDocs))
		}
	}
	if purge {
		for _, rel := range []string{config.DefaultFileName, ".loup", "docs/loup"} {
			full := filepath.Join(repoRoot, filepath.FromSlash(rel))
			if _, err := os.Stat(full); err == nil {
				if err := os.RemoveAll(full); err == nil {
					removed = append(removed, rel)
				}
			}
		}
		_ = os.RemoveAll(cacheDir)
	} else {
		_ = os.Remove(mPath)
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

	var stack []string
	for _, c := range checks {
		for _, d := range dirs {
			if anyFileExists(d, c.files...) {
				stack = append(stack, c.label)
				break
			}
		}
	}
	return stack
}

func detectCIMode(repoRoot string) string {
	if dirExists(filepath.Join(repoRoot, ".github")) {
		return "github"
	}
	if fileExists(filepath.Join(repoRoot, ".gitlab-ci.yml")) {
		return "gitlab"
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
		"Before editing: `loup ctx --task \"<goal>\"` or `loup ctx <path>`. Before finishing: `loup check`. Visual map: `loup map --open`.\n" +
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

func ensureGitattributes(repoRoot string) (bool, error) {
	p := filepath.Join(repoRoot, ".gitattributes")
	raw, err := os.ReadFile(p)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	s := string(raw)
	changed := false
	for _, line := range []string{gitAttrLoupLine, gitAttrContextLine} {
		if strings.Contains(s, line) {
			continue
		}
		if len(s) > 0 && !strings.HasSuffix(s, "\n") {
			s += "\n"
		}
		s += line + "\n"
		changed = true
	}
	if !changed {
		return false, nil
	}
	return true, os.WriteFile(p, []byte(s), 0o644)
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

func defaultLoupTOML(budget int) string {
	budget = cmp.Or(budget, 600)
	return fmt.Sprintf(`version = 1
offline = false

[git]
default_branch = "auto"

[docs]
sources = ["AGENTS.md", "CLAUDE.md", "README.md", "docs/**/*.md"]
kb_dirs = ["docs/kb", "docs/adr"]
output_mode = "ephemeral" # ephemeral (zero git churn) | committed | ci-artifact
startup_token_budget = %d

[verify]
mode = "auto"    # auto | fast | balanced | strict
profile = "auto" # auto | prototype | product | platform
blockers = "default"
phantom_package_check = false
# sql_dialect = "postgres" # optional: postgres | mysql | sqlite

[hooks]
auto_wrap = false
# auto_wrap_allow = true # optional: auto-approve allowlisted test/lint runners in Claude Code
jit_context = true

[view]
output_dir = "docs/loup"
max_nodes = 15
max_edges = 28

[analytics]
enabled = true
storage = "local"
`, budget)
}

func githubWorkflowYAML() string {
	return `name: Loup Commit Integrity
on:
  push:
  pull_request:
    types: [opened, synchronize, reopened, ready_for_review]
  merge_group:

concurrency:
  group: loup-${{ github.event.pull_request.number || github.ref }}
  cancel-in-progress: true

permissions:
  contents: read

jobs:
  loup-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
          filter: blob:none
      - uses: seaG7/Loup/action@main
        with:
          args: "ci"
`
}

func gitlabCIYAML() string {
	return `loup-check:
  stage: test
  interruptible: true
  script:
    - loup ci --format gitlab-codequality > gl-code-quality-report.json
  artifacts:
    when: always
    reports:
      codequality: gl-code-quality-report.json
`
}
