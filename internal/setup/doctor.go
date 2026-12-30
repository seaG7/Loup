package setup

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/model"
)

var tsExtendsRe = model.NewLazyRegexp(`"extends"\s*:\s*"([^"]+)"`)

// checkTSStrictMode inspects tsconfig.json (root AND monorepo sub-packages under apps/*/packages/*,
// following relative `"extends"` chains up to 3 hops, stripping JSONC comments) and returns (strictEnabled, foundTSConfig).
func checkTSStrictMode(repoRoot string) (bool, bool) {
	const (
		tsMissing = iota
		tsStrictOn
		tsStrictOffExplicit
		tsStrictUnset
	)
	checkOne := func(startPath string) int {
		if !fileExists(startPath) {
			return tsMissing
		}
		cur := startPath
		seen := make(map[string]bool)
		for range 4 {
			abs, _ := filepath.Abs(cur)
			if seen[abs] {
				break
			}
			seen[abs] = true
			raw, err := os.ReadFile(cur)
			if err != nil {
				break
			}
			stripped := stripJSONCComments(string(raw))
			if tsStrictTrueRe.MatchString(stripped) {
				return tsStrictOn
			}
			// Explicitly `"strict": false` in child overrides parent and MUST NOT be masked by sub-packages!
			if strings.Contains(stripped, `"strict"`) && strings.Contains(stripped, "false") && !tsStrictTrueRe.MatchString(stripped) {
				return tsStrictOffExplicit
			}
			m := tsExtendsRe.FindStringSubmatch(stripped)
			if len(m) < 2 {
				// Solution-style monorepo root tsconfig.json (`"files": []`) with sibling `tsconfig.base.json`
				if cur == filepath.Join(repoRoot, "tsconfig.json") {
					baseCfg := filepath.Join(repoRoot, "tsconfig.base.json")
					if fileExists(baseCfg) {
						cur = baseCfg
						continue
					}
				}
				break
			}
			ext := strings.TrimSpace(m[1])
			if !strings.HasPrefix(ext, ".") {
				break
			}
			if !strings.HasSuffix(strings.ToLower(ext), ".json") {
				ext += ".json"
			}
			next := filepath.Clean(filepath.Join(filepath.Dir(cur), filepath.FromSlash(ext)))
			if rel, rErr := filepath.Rel(repoRoot, next); rErr != nil || !filepath.IsLocal(rel) {
				break
			}
			cur = next
		}
		return tsStrictUnset
	}

	rootState := checkOne(filepath.Join(repoRoot, "tsconfig.json"))
	switch rootState {
	case tsStrictOn:
		return true, true
	case tsStrictOffExplicit:
		return false, true
	case tsStrictUnset:
		// Solution-style root tsconfig without strict/extends: inspect monorepo sub-packages!
		anySubStrict := false
		allSubStrict := true
		subCount := 0
		for _, parent := range []string{"apps", "packages", "services", "libs"} {
			entries, err := os.ReadDir(filepath.Join(repoRoot, parent))
			if err != nil {
				continue
			}
			for _, e := range entries {
				if !e.IsDir() {
					continue
				}
				st := checkOne(filepath.Join(repoRoot, parent, e.Name(), "tsconfig.json"))
				if st != tsMissing {
					subCount++
					if st == tsStrictOn {
						anySubStrict = true
					} else {
						allSubStrict = false
					}
				}
			}
		}
		if subCount > 0 && anySubStrict && allSubStrict {
			return true, true
		}
		return false, true
	}
	// No root tsconfig.json: check monorepo sub-packages (`apps/*/tsconfig.json`, `packages/*/tsconfig.json`)
	foundAny := false
	allStrict := true
	for _, parent := range []string{"apps", "packages", "services", "libs"} {
		entries, err := os.ReadDir(filepath.Join(repoRoot, parent))
		if err != nil {
			continue
		}
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			st := checkOne(filepath.Join(repoRoot, parent, e.Name(), "tsconfig.json"))
			if st != tsMissing {
				foundAny = true
				if st != tsStrictOn {
					allStrict = false
				}
			}
		}
	}
	return foundAny && allStrict, foundAny
}

// DoctorItem is one factual Day-0 harness readiness observation (PASS | GAP | RISK).
type DoctorItem struct {
	Status  string `json:"status"` // PASS | GAP | RISK
	Check   string `json:"check"`
	Message string `json:"message"`
}

// RunDoctor executes a strictly read-only Day-0 Harness & Context Readiness audit (zero disk writes).
func RunDoctor(repoRoot string, cfg config.Config, files []*astcore.FileFacts) []DoctorItem {
	return RunDoctorWithTrackedCount(repoRoot, cfg, files, -1)
}

// RunDoctorWithTrackedCount executes RunDoctor reusing an already-counted tracked file count
// when trackedCount >= 0 (eliminating a duplicate `git ls-files -z` on 100k-file repos).
func RunDoctorWithTrackedCount(repoRoot string, cfg config.Config, files []*astcore.FileFacts, trackedCount int) []DoctorItem {
	var items []DoctorItem

	topo := config.DiscoverWorkspace(repoRoot)

	// 1. Lockfile presence (root, nested workspace units, OR monorepo sub-packages across all ecosystems!)
	lockNames := []string{
		"go.sum", "pnpm-lock.yaml", "package-lock.json", "yarn.lock", "bun.lock", "bun.lockb",
		"uv.lock", "poetry.lock", "Pipfile.lock", "Cargo.lock",
		"gradle.lockfile", "packages.lock.json", "Packages/packages-lock.json", "composer.lock", "Gemfile.lock",
		"Package.resolved", "pubspec.lock", "mix.lock", "flake.lock",
	}
	hasLockfile := anyFileExists(repoRoot, lockNames...) || anyWorkspaceFileExists(repoRoot, lockNames...)
	if !hasLockfile {
		for _, u := range topo.Units {
			unitDir := repoRoot
			if u.Root != "" {
				unitDir = filepath.Join(repoRoot, filepath.FromSlash(u.Root))
			}
			if anyFileExists(unitDir, lockNames...) {
				hasLockfile = true
				break
			}
		}
	}
	if hasLockfile {
		items = append(items, DoctorItem{Status: "PASS", Check: "lockfile", Message: "Deterministic dependency lockfile detected"})
	} else if topo.NeedsLockfile {
		items = append(items, DoctorItem{Status: "GAP", Check: "lockfile", Message: "No dependency lockfile found (go.sum/pnpm-lock.yaml/uv.lock/Cargo.lock/Packages/packages-lock.json/etc.)"})
	}

	// 2. CI workflow presence
	hasCI := dirHasFiles(filepath.Join(repoRoot, ".github", "workflows")) || fileExists(filepath.Join(repoRoot, ".gitlab-ci.yml"))
	if hasCI {
		items = append(items, DoctorItem{Status: "PASS", Check: "ci_config", Message: "CI pipeline configuration detected"})
	} else if topo.NeedsCI {
		items = append(items, DoctorItem{Status: "GAP", Check: "ci_config", Message: "No GitHub Actions or GitLab CI pipeline found"})
	}

	// 3. TypeScript strict mode check (string-aware JSONC comment stripping + follows `"extends"` e.g. tsconfig.base.json!)
	if tsStrictOK, hasTSConfig := checkTSStrictMode(repoRoot); hasTSConfig {
		if tsStrictOK {
			items = append(items, DoctorItem{Status: "PASS", Check: "ts_strict", Message: "TypeScript strict mode enabled"})
		} else {
			items = append(items, DoctorItem{Status: "GAP", Check: "ts_strict", Message: "tsconfig.json does not enable strict mode (weak static backpressure for AI)"})
		}
	}

	// 4. Context Hygiene: check root AI instruction size using unified thresholds
	//    (PASS <= startup_token_budget [default 150], GAP 151..800, RISK > 800 matching `loup doctor --context`).
	budget := cmp.Or(cfg.Docs.StartupTokenBudget, 150)
	riskCeiling := max(budget, 800)
	for _, doc := range []string{"AGENTS.md", "CLAUDE.md"} {
		if raw, err := os.ReadFile(filepath.Join(repoRoot, doc)); err == nil {
			toks := max(1, len(raw)/4)
			switch {
			case toks > riskCeiling:
				items = append(items, DoctorItem{
					Status:  "RISK",
					Check:   "context_budget",
					Message: fmt.Sprintf("%s is ~%d tokens (exceeds %d-token ceiling — risk of Context Rot)", doc, toks, riskCeiling),
				})
			case toks > budget:
				items = append(items, DoctorItem{
					Status:  "GAP",
					Check:   "context_budget",
					Message: fmt.Sprintf("%s is ~%d tokens (above %d-token ideal startup budget, below %d-token ceiling)", doc, toks, budget, riskCeiling),
				})
			default:
				items = append(items, DoctorItem{
					Status:  "PASS",
					Check:   "context_budget",
					Message: fmt.Sprintf("%s is ~%d tokens (within %d token budget)", doc, toks, budget),
				})
			}
		}
	}

	// 5. Monster Context-Toxic source files (>1000 LOC), sorted descending by LOC!
	type bigFile struct {
		path string
		loc  int
	}
	var oversized []bigFile
	for _, f := range files {
		if f != nil && f.LineCount > 1000 && !astcore.IsTestFile(f.Path) && config.ClassifyFileRole(f.Path) == config.RoleFirstParty {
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
			Message: fmt.Sprintf("%d source file(s) exceed 1000 LOC (high context cost for AI): %s", len(oversized), strings.Join(labels, ", ")),
		})
	} else {
		items = append(items, DoctorItem{Status: "PASS", Check: "oversized_files", Message: "No oversized (>1000 LOC) source files detected"})
	}

	// 6. Native AI agent hooks (repo + local + global) & PATH readiness (per-agent binary check!)
	installedHooks, missingHooks, dupHooks, agentsWithoutAbsBin := inspectAgentHooks(repoRoot)
	_, onPathErr := exec.LookPath("loup")
	if len(installedHooks) > 0 {
		if onPathErr != nil && len(agentsWithoutAbsBin) > 0 {
			items = append(items, DoctorItem{
				Status:  "RISK",
				Check:   "agent_hooks",
				Message: fmt.Sprintf("Loup hooks configured for [%s], but `loup` binary was not found on PATH for [%s] (hooks will fail-open)", strings.Join(installedHooks, ", "), strings.Join(agentsWithoutAbsBin, ", ")),
			})
		} else {
			items = append(items, DoctorItem{
				Status:  "PASS",
				Check:   "agent_hooks",
				Message: fmt.Sprintf("Native Loup hooks installed for [%s] and `loup` binary is resolvable", strings.Join(installedHooks, ", ")),
			})
		}
	}
	if len(dupHooks) > 0 {
		items = append(items, DoctorItem{
			Status:  "RISK",
			Check:   "agent_hooks_dup",
			Message: fmt.Sprintf("Duplicate global + repo hooks detected for [%s] (fires twice per tool call) — remove one scope with `loup hook uninstall --agent %s --scope local`", strings.Join(dupHooks, ", "), dupHooks[0]),
		})
	}
	if len(missingHooks) > 0 {
		items = append(items, DoctorItem{
			Status:  "GAP",
			Check:   "agent_hooks",
			Message: fmt.Sprintf("Agent config dir(s) detected [%s] without Loup hooks — run `loup hook install --agent all`", strings.Join(missingHooks, ", ")),
		})
	} else if len(installedHooks) == 0 {
		if globalAgents := DetectGlobalAgents(); len(globalAgents) > 0 {
			items = append(items, DoctorItem{
				Status:  "GAP",
				Check:   "agent_hooks",
				Message: fmt.Sprintf("Global AI agent(s) detected [%s] without Loup hooks — run `loup init --local` or `loup hook install --agent %s`", strings.Join(globalAgents, ", "), globalAgents[0]),
			})
		}
	}

	// 7. Custom git core.hooksPath conflict check (e.g. Husky/Lefthook ignoring .git/hooks/pre-commit)
	if conflict := inspectGitHooksPathConflict(repoRoot); conflict != nil {
		items = append(items, *conflict)
	}

	// 8. Large-repo scale readiness: read-only Git fsmonitor & Windows Stop-hook timeout hints (>= 5000 tracked files)
	if tc, fsmonitorOn, ok := inspectGitScaleStateWithCount(repoRoot, trackedCount); ok {
		items = append(items, evaluateLargeRepoScaleHints(cfg, tc, fsmonitorOn, runtime.GOOS)...)
	}

	return items
}

func inspectGitHooksPathConflict(repoRoot string) *DoctorItem {
	gitCfgPath := resolveGitConfigPath(repoRoot)
	commonDir := filepath.Dir(gitCfgPath)
	preCommitPath := filepath.Join(commonDir, "hooks", "pre-commit")
	preRaw, err := os.ReadFile(preCommitPath)
	if err != nil || !strings.Contains(string(preRaw), "# --- LOUP-PRE-COMMIT-START ---") {
		return nil
	}
	hooksPath := readGitHooksPath(repoRoot, gitCfgPath)
	if hooksPath == "" {
		return nil
	}
	cleanHP := filepath.ToSlash(filepath.Clean(hooksPath))
	if cleanHP == ".git/hooks" {
		return nil
	}
	return &DoctorItem{
		Status:  "RISK",
		Check:   "git_hooks_conflict",
		Message: fmt.Sprintf("core.hooksPath is set to %q — Git ignores .git/hooks/pre-commit; wire `loup check --mode fast --staged` into %s/pre-commit instead", hooksPath, strings.TrimRight(cleanHP, "/")),
	}
}

func readGitHooksPath(repoRoot, gitCfgPath string) string {
	if raw, err := os.ReadFile(gitCfgPath); err == nil {
		inCore := false
		val := ""
		hasInclude := false
		for line := range strings.SplitSeq(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
			tr := strings.TrimSpace(line)
			if tr == "" || strings.HasPrefix(tr, "#") || strings.HasPrefix(tr, ";") {
				continue
			}
			if strings.HasPrefix(tr, "[") && strings.HasSuffix(tr, "]") {
				sec := strings.ToLower(strings.TrimSpace(tr[1 : len(tr)-1]))
				if sec == "include" || strings.HasPrefix(sec, "includeif ") || strings.HasPrefix(sec, "includeif\t") {
					hasInclude = true
					break
				}
				inCore = sec == "core"
				continue
			}
			if !inCore {
				continue
			}
			k, v, ok := strings.Cut(tr, "=")
			if ok && strings.EqualFold(strings.TrimSpace(k), "hookspath") {
				val = strings.TrimSpace(stripUnquotedGitConfigComment(strings.TrimSpace(v)))
			}
		}
		if !hasInclude && val != "" {
			return val
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
	defer cancel()
	out, err := gitrepo.NewCommand(ctx, repoRoot, "--no-optional-locks", "config", "--get", "core.hooksPath").Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

const largeRepoTrackedThreshold = 5000

func inspectGitScaleState(repoRoot string) (trackedCount int, fsmonitorEnabled bool, ok bool) {
	return inspectGitScaleStateWithCount(repoRoot, -1)
}

func inspectGitScaleStateWithCount(repoRoot string, precomputedTracked int) (trackedCount int, fsmonitorEnabled bool, ok bool) {
	if _, err := os.Stat(filepath.Join(repoRoot, ".git")); err != nil {
		return 0, false, false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	if precomputedTracked >= 0 {
		trackedCount = precomputedTracked
	} else {
		lsCmd := gitrepo.NewCommand(ctx, repoRoot, "--no-optional-locks", "ls-files", "-z")
		out, err := lsCmd.Output()
		if err != nil {
			return 0, false, false
		}
		trackedCount = bytes.Count(out, []byte{0})
	}
	if trackedCount < largeRepoTrackedThreshold {
		return trackedCount, false, true
	}

	// Fast pure-Go `.git/config` read first (0 git forks on repos where core.fsmonitor is set locally!).
	if enabled, found := readLocalGitFSMonitor(repoRoot); found {
		return trackedCount, enabled, true
	}

	cfgCmd := gitrepo.NewCommand(ctx, repoRoot, "--no-optional-locks", "config", "--get", "core.fsmonitor")
	val, cErr := cfgCmd.Output()
	if cErr != nil {
		if ctx.Err() != nil {
			return 0, false, false
		}
		var exitErr *exec.ExitError
		if !errors.As(cErr, &exitErr) || exitErr.ExitCode() != 1 {
			return 0, false, false
		}
	} else {
		v := strings.ToLower(strings.TrimSpace(string(val)))
		fsmonitorEnabled = v != "" && v != "false" && v != "0" && v != "no" && v != "off"
	}
	return trackedCount, fsmonitorEnabled, true
}

func readLocalGitFSMonitor(repoRoot string) (enabled bool, found bool) {
	gitPath := filepath.Join(repoRoot, ".git")
	cfgPath := filepath.Join(gitPath, "config")
	if info, err := os.Stat(gitPath); err == nil && !info.IsDir() {
		if raw, rErr := os.ReadFile(gitPath); rErr == nil {
			if line, ok := strings.CutPrefix(strings.TrimSpace(string(raw)), "gitdir:"); ok {
				dir := strings.TrimSpace(line)
				if !filepath.IsAbs(dir) {
					dir = filepath.Join(repoRoot, filepath.FromSlash(dir))
				}
				// Linked git worktrees store shared repo config in `commondir/config`!
				if commRaw, cErr := os.ReadFile(filepath.Join(dir, "commondir")); cErr == nil {
					if relC := strings.TrimSpace(string(commRaw)); relC != "" {
						commonDir := relC
						if !filepath.IsAbs(commonDir) {
							commonDir = filepath.Join(dir, filepath.FromSlash(relC))
						}
						cfgPath = filepath.Join(filepath.Clean(commonDir), "config")
					}
				} else {
					cfgPath = filepath.Join(dir, "config")
				}
			}
		}
	}
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		return false, false
	}
	// Honor Git's last-wins semantics AND fall back to `git config` whenever `[include]`/`[includeIf ...]` appears!
	inCore := false
	for line := range strings.SplitSeq(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
		tr := strings.TrimSpace(line)
		if tr == "" || strings.HasPrefix(tr, "#") || strings.HasPrefix(tr, ";") {
			continue
		}
		if strings.HasPrefix(tr, "[") && strings.HasSuffix(tr, "]") {
			sec := strings.ToLower(strings.TrimSpace(tr[1 : len(tr)-1]))
			if sec == "include" || strings.HasPrefix(sec, "includeif ") || strings.HasPrefix(sec, "includeif\t") {
				return false, false
			}
			inCore = sec == "core"
			continue
		}
		if !inCore {
			continue
		}
		k, v, ok := strings.Cut(tr, "=")
		if !ok {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(k), "fsmonitor") {
			val := stripUnquotedGitConfigComment(strings.TrimSpace(v))
			low := strings.ToLower(strings.TrimSpace(val))
			enabled = low != "" && low != "false" && low != "0" && low != "no" && low != "off"
			found = true
		}
	}
	return enabled, found
}

func stripUnquotedGitConfigComment(v string) string {
	var b strings.Builder
	inQuote := false
	escaped := false
	for i := 0; i < len(v); i++ {
		c := v[i]
		if escaped {
			b.WriteByte(c)
			escaped = false
			continue
		}
		if c == '\\' && inQuote {
			escaped = true
			continue
		}
		if c == '"' {
			inQuote = !inQuote
			continue
		}
		if !inQuote && (c == '#' || c == ';') {
			break
		}
		b.WriteByte(c)
	}
	return b.String()
}

func evaluateLargeRepoScaleHints(cfg config.Config, trackedCount int, fsmonitorEnabled bool, goos string) []DoctorItem {
	if trackedCount < largeRepoTrackedThreshold {
		return nil
	}
	var items []DoctorItem
	if fsmonitorEnabled {
		items = append(items, DoctorItem{
			Status:  "PASS",
			Check:   "git_fsmonitor",
			Message: fmt.Sprintf("Git fsmonitor enabled (%d tracked files)", trackedCount),
		})
	} else if goos == "windows" || goos == "darwin" {
		// Built-in `git fsmonitor--daemon` (`core.fsmonitor = true`) is supported on Windows and macOS only.
		items = append(items, DoctorItem{
			Status:  "GAP",
			Check:   "git_fsmonitor",
			Message: fmt.Sprintf("Large repository (%d tracked files) without Git fsmonitor — run `git config core.fsmonitor true` for faster status and hook latency", trackedCount),
		})
	}
	// On Windows, `stop_timeout_ms = 0` already defaults adaptively to 1200ms (1800ms for >15 files).
	// Flag ONLY when loup.toml explicitly pins a lower timeout (< 1200ms), e.g. copied from Linux/macOS.
	if goos == "windows" && cfg.Hooks.StopTimeoutMs > 0 && cfg.Hooks.StopTimeoutMs < 1200 {
		items = append(items, DoctorItem{
			Status:  "GAP",
			Check:   "stop_timeout",
			Message: fmt.Sprintf("Windows repository with %d tracked files pins `hooks.stop_timeout_ms = %d` (< 1200ms) — remove the low pin or raise it to >= 1200ms in loup.toml to avoid fail-open Stop timeouts", trackedCount, cfg.Hooks.StopTimeoutMs),
		})
	}
	return items
}

// DetectAgentDirs returns AI agent dialects whose project config directories exist in repoRoot.
// Note: detects local `antigravity` ONLY via `.agents/hooks.json` (never bare `.agents/` which is shared by open Agent Skills!).
func DetectAgentDirs(repoRoot string) []string {
	candidates := []struct {
		agent string
		dir   string
	}{
		{"claude", ".claude"},
		{"codex", ".codex"},
		{"cursor", ".cursor"},
	}
	var found []string
	for _, c := range candidates {
		if info, err := os.Stat(filepath.Join(repoRoot, c.dir)); err == nil && info.IsDir() {
			found = append(found, c.agent)
		}
	}
	if fileExists(filepath.Join(repoRoot, ".agents", "hooks.json")) {
		found = append(found, "antigravity")
	}
	return found
}

func inspectAgentHooks(repoRoot string) (installed, missing, duplicates, noAbsBin []string) {
	home, _ := os.UserHomeDir()
	checks := []struct {
		agent  string
		dir    string
		local  []string
		global string
	}{
		{"claude", ".claude", []string{
			filepath.Join(repoRoot, ".claude", "settings.json"),
			filepath.Join(repoRoot, ".claude", "settings.local.json"),
		}, filepath.Join(home, ".claude", "settings.json")},
		{"codex", ".codex", []string{
			filepath.Join(repoRoot, ".codex", "hooks.json"),
		}, filepath.Join(home, ".codex", "hooks.json")},
		{"cursor", ".cursor", []string{
			filepath.Join(repoRoot, ".cursor", "hooks.json"),
		}, filepath.Join(home, ".cursor", "hooks.json")},
		{"antigravity", "", []string{
			filepath.Join(repoRoot, ".agents", "hooks.json"),
		}, filepath.Join(home, ".gemini", "config", "hooks.json")},
	}
	checkFile := func(_, f string) (matched, absOK bool) {
		if f == "" || (home == "" && strings.HasPrefix(f, string(filepath.Separator)+".")) {
			return false, false
		}
		raw, err := os.ReadFile(f)
		if err != nil {
			return false, false
		}
		cmds := extractHookCommandsFromJSON(raw)
		if len(cmds) > 0 {
			for _, cmd := range cmds {
				if hasLoupHookText(cmd) {
					matched = true
					if hasValidAbsLoupBinCmd(cmd) {
						absOK = true
					}
				}
			}
			return matched, absOK
		}
		s := string(raw)
		if !hasLoupHookText(s) {
			return false, false
		}
		return true, hasValidAbsLoupBin(s)
	}
	for _, c := range checks {
		localMatches := 0
		agentAbsOK := false
		for _, f := range c.local {
			if m, absOK := checkFile(c.agent, f); m {
				localMatches++
				if absOK {
					agentAbsOK = true
				}
			}
		}
		foundLocal := localMatches > 0
		foundGlobal := false
		if home != "" {
			if m, absOK := checkFile(c.agent, c.global); m {
				foundGlobal = true
				if absOK {
					agentAbsOK = true
				}
			}
		}
		if foundLocal || foundGlobal {
			installed = append(installed, c.agent)
			if !agentAbsOK {
				noAbsBin = append(noAbsBin, c.agent)
			}
			if (foundLocal && foundGlobal) || localMatches > 1 {
				duplicates = append(duplicates, c.agent)
			}
			continue
		}
		if c.dir != "" {
			if info, sErr := os.Stat(filepath.Join(repoRoot, c.dir)); sErr == nil && info.IsDir() {
				missing = append(missing, c.agent)
			}
		}
	}
	return installed, missing, duplicates, noAbsBin
}

// extractHookCommandsFromJSON parses a hook config (including JSONC comments & trailing commas)
// and collects every `"command"` string field so Windows paths with spaces (`\"C:/Program Files/...\"`)
// are unescaped properly before binary-path validation!
func extractHookCommandsFromJSON(raw []byte) []string {
	cleaned := stripTrailingJSONCommas(stripJSONCComments(string(raw)))
	var doc any
	if err := json.Unmarshal([]byte(cleaned), &doc); err != nil {
		return nil
	}
	var cmds []string
	var walk func(v any)
	walk = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			if c, ok := x["command"].(string); ok && strings.TrimSpace(c) != "" {
				cmds = append(cmds, c)
			}
			for _, child := range x {
				walk(child)
			}
		case []any:
			for _, child := range x {
				walk(child)
			}
		}
	}
	walk(doc)
	return cmds
}

func stripTrailingJSONCommas(src string) string {
	var out strings.Builder
	out.Grow(len(src))
	inStr := false
	for i := 0; i < len(src); i++ {
		c := src[i]
		if inStr {
			out.WriteByte(c)
			if c == '\\' && i+1 < len(src) {
				i++
				out.WriteByte(src[i])
			} else if c == '"' {
				inStr = false
			}
			continue
		}
		if c == '"' {
			inStr = true
			out.WriteByte(c)
			continue
		}
		if c == ',' {
			j := i + 1
			for j < len(src) && (src[j] == ' ' || src[j] == '\t' || src[j] == '\r' || src[j] == '\n') {
				j++
			}
			if j < len(src) && (src[j] == '}' || src[j] == ']') {
				continue
			}
		}
		out.WriteByte(c)
	}
	return out.String()
}

func hasValidAbsLoupBinCmd(cmd string) bool {
	s := strings.TrimSpace(cmd)
	if s == "" {
		return false
	}
	var bin string
	if s[0] == '"' || s[0] == '\'' {
		q := s[0]
		var b strings.Builder
		for i := 1; i < len(s); i++ {
			if s[i] == '\\' && q == '"' && i+1 < len(s) && (s[i+1] == '"' || s[i+1] == '\\') {
				i++
				b.WriteByte(s[i])
				continue
			}
			if s[i] == q {
				break
			}
			b.WriteByte(s[i])
		}
		bin = strings.TrimSpace(b.String())
	} else if fields := strings.Fields(s); len(fields) > 0 {
		bin = fields[0]
	}
	if bin == "" || !filepath.IsAbs(filepath.FromSlash(bin)) {
		return false
	}
	fi, err := os.Stat(filepath.FromSlash(bin))
	return err == nil && !fi.IsDir()
}

func hasValidAbsLoupBin(s string) bool {
	for _, line := range strings.Split(s, "\n") {
		low := strings.ToLower(line)
		idx := strings.Index(low, " hook ")
		if idx <= 0 {
			continue
		}
		prefix := strings.TrimSpace(line[:idx])
		if q := strings.LastIndexAny(prefix, `"'`); q >= 0 {
			start := strings.LastIndexAny(prefix[:q], `"'`)
			if start >= 0 && start+1 < q {
				cand := strings.TrimSpace(prefix[start+1 : q])
				if filepath.IsAbs(cand) {
					if fi, err := os.Stat(cand); err == nil && !fi.IsDir() {
						return true
					}
				}
			}
		}
		fields := strings.Fields(strings.Trim(prefix, `"'`))
		if len(fields) > 0 {
			cand := strings.Trim(fields[len(fields)-1], `"'`)
			if filepath.IsAbs(cand) {
				if fi, err := os.Stat(cand); err == nil && !fi.IsDir() {
					return true
				}
			}
		}
	}
	return false
}

func hasLoupHookText(s string) bool {
	low := strings.ToLower(s)
	return strings.Contains(low, "loup hook") || strings.Contains(low, `loup" hook`) || strings.Contains(low, `loup' hook`) ||
		strings.Contains(low, "loup.exe hook") || strings.Contains(low, `loup.exe" hook`) || strings.Contains(low, `loup.exe' hook`)
}

// anyWorkspaceFileExists checks immediate monorepo package subdirs for lockfiles/configs
// so polyglot monorepos without a root lockfile never suffer false `loup doctor` GAPs.
func anyWorkspaceFileExists(repoRoot string, names ...string) bool {
	for _, parent := range []string{"apps", "services", "packages", "libs", "web", "api", "backend", "frontend", "server", "client"} {
		pDir := filepath.Join(repoRoot, parent)
		if anyFileExists(pDir, names...) {
			return true
		}
		entries, err := os.ReadDir(pDir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() && !strings.HasPrefix(e.Name(), ".") && e.Name() != "node_modules" {
				if anyFileExists(filepath.Join(pDir, e.Name()), names...) {
					return true
				}
			}
		}
	}
	return false
}
