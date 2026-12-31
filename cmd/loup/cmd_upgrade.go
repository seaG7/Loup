package main

import (
	"cmp"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/pelletier/go-toml/v2"

	"github.com/seaG7/Loup/internal/analytics"
	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/hooks"
	"github.com/seaG7/Loup/internal/model"
	"github.com/seaG7/Loup/internal/rules"
	"github.com/seaG7/Loup/internal/setup"
)

type upgradeCLIOpts struct {
	LocalExplicit bool
	TeamMode      bool
	GlobalMode    bool
	FullHooks     bool
	ResetStats    bool
	DryRun        bool
}

var core3StructRuleLangs = map[string]bool{
	"go": true, "golang": true,
	"ts": true, "typescript": true,
	"tsx": true,
	"js":  true, "javascript": true, "jsx": true,
	"py": true, "python": true,
}

var deprecatedRuleKinds = map[string]bool{
	"ui_slop":   true,
	"copy_slop": true,
	"text_slop": true,
}

func runInitUpgrade(ctx context.Context, repo *gitrepo.Repo, opts upgradeCLIOpts) int {
	// Never pollute a repo where Loup was never installed (unless explicit --global upgrade)!
	if !hasAnyLoupInstallation(repo) && !opts.GlobalMode {
		fmt.Println("loup init --upgrade: no existing Loup installation detected in this repository — run `loup init` (local) or `loup init --team` to initialize")
		return model.ExitOK
	}

	trackedSet := loadTrackedSetFast(ctx, repo)
	isTracked := func(rel string) bool {
		return trackedSet[strings.ToLower(filepath.ToSlash(strings.TrimSpace(rel)))]
	}

	includeTracked := opts.TeamMode
	modeLabel := "local"
	if opts.TeamMode {
		includeTracked = true
		modeLabel = "team"
	} else if !opts.LocalExplicit {
		if hasTrackedTeamLoupInstallation(repo.TopLevel, isTracked) {
			includeTracked = true
			modeLabel = "team (auto)"
		} else {
			includeTracked = false
			modeLabel = "local (auto)"
		}
	}

	// Resolve default branch via in-memory upgrade-tolerant config loader (zero writes in --dry-run!).
	preCfg, _, preErr := config.LoadForUpgrade(repo.TopLevel)
	if preErr != nil {
		preCfg = config.Default()
	}
	defaultBranch := repo.ResolveDefaultBranch(ctx, "", preCfg.Git.DefaultBranch)

	// 1. Setup-layer upgrades FIRST (migrates loup.toml & local.toml BEFORE loading final config for hooks!).
	setupRep, err := setup.UpgradeRepo(setup.UpgradeOptions{
		RepoRoot:                  repo.TopLevel,
		CacheDir:                  repo.CacheDir(),
		DefaultBranch:             defaultBranch,
		IncludeTracked:            includeTracked,
		IncludeStaleSessionCaches: true,
		DryRun:                    opts.DryRun,
		IsTracked:                 isTracked,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "loup init --upgrade: %v\n", err)
		return model.ExitRuntimeError
	}

	// Reload config after migration (or in-memory during --dry-run so profile="full" is preserved accurately!).
	cfg, _, cfgErr := config.LoadForUpgrade(repo.TopLevel)
	if cfgErr != nil {
		cfg = config.Default()
	}
	config.ApplyLocalOverrides(&cfg, repo.CacheDir())
	hookProf := cmp.Or(strings.ToLower(strings.TrimSpace(cfg.Hooks.Profile)), "minimal")
	var extraMigrated []string
	if opts.FullHooks && hookProf != "full" {
		hookProf = "full"
		if includeTracked && isTracked(config.DefaultFileName) {
			target := filepath.Join(repo.TopLevel, config.DefaultFileName)
			if info, lErr := os.Lstat(target); lErr != nil || info.Mode()&os.ModeSymlink == 0 {
				extraMigrated = append(extraMigrated, config.DefaultFileName+" (set hooks.profile = \"full\")")
				if !opts.DryRun {
					syncHookProfileInTOML(target, hookProf)
				}
			}
		} else if repo.CacheDir() != "" {
			target := filepath.Join(repo.CacheDir(), "local.toml")
			if info, lErr := os.Lstat(target); lErr != nil || info.Mode()&os.ModeSymlink == 0 {
				extraMigrated = append(extraMigrated, filepath.ToSlash(target)+" (set hooks.profile = \"full\")")
				if !opts.DryRun {
					syncLocalHookProfile(repo.CacheDir(), "local", hookProf)
				}
			}
		}
	}

	// 2. Hook-layer upgrades (removes deprecated Tier-2 hooks, refreshes Tier-1 hooks, pre-commit, .git/info/exclude).
	hookRep, hErr := hooks.Upgrade(hooks.UpgradeOptions{
		RepoRoot:       repo.TopLevel,
		CommonGitDir:   repo.CommonDir,
		Profile:        hookProf,
		IncludeTracked: includeTracked,
		IncludeGlobal:  opts.GlobalMode,
		DryRun:         opts.DryRun,
		ExtraRemoved:   setupRep.DeletedFiles,
	})
	if hErr != nil {
		fmt.Fprintf(os.Stderr, "loup init --upgrade: %v\n", hErr)
		return model.ExitRuntimeError
	}

	// 3. Read-only audit of `.loup/rules/*.toml` for removed rule kinds / unsupported non-Core-3 structural langs.
	manualItems := scanDeprecatedRuleFiles(repo.TopLevel)

	removed := append(slices.Clone(hookRep.Removed), setupRep.Removed...)
	migrated := append(slices.Clone(setupRep.Migrated), extraMigrated...)
	updated := append(slices.Clone(hookRep.Updated), setupRep.Updated...)
	cleaned := append(slices.Clone(hookRep.Cleaned), setupRep.Cleaned...)
	skipped := append(slices.Clone(hookRep.Skipped), setupRep.Skipped...)

	actionLabel := "applied"
	if opts.DryRun {
		actionLabel = "dry-run"
	}

	totalChanges := len(removed) + len(migrated) + len(updated) + len(cleaned)
	if !opts.DryRun {
		invalidateRepoSnapshot()
		// Stamp manifest version/schema while preserving existing `LocalManifest.Files`!
		manifestMode := "local"
		if includeTracked {
			manifestMode = "team"
		}
		if hasAnyLoupInstallation(repo) {
			_ = setup.UpdateCacheManifestVersion(repo.CacheDir(), manifestMode, resolveVersion(), totalChanges > 0)
			recordWindowsSpawnProbe(ctx, repo)
		}

		// Warm JIT cache (bounded 2s) when JIT context is enabled, repo has Loup installed, and HEAD exists.
		if hasAnyLoupInstallation(repo) && cfg.Hooks.JITContext && repo.CacheDir() != "" {
			if headSHA, shaErr := repo.HeadSHA(ctx); shaErr == nil && headSHA != "" {
				wCtx, wCancel := context.WithTimeout(ctx, 2*time.Second)
				headCfg := hooks.LoadHeadConfigCached(wCtx, repo, headSHA)
				if hooks.IsHeadJITCacheStaleFull(repo.CacheDir(), headSHA, headCfg.Docs.KBDirs) {
					files, _, _ := indexRepoWithOpts(wCtx, repo, astcore.NewParserWithRepo(repo.TopLevel), indexOpts{SkipJITWarm: true})
					hooks.WarmHeadJITCacheWithFiles(wCtx, repo, headSHA, headCfg.Docs.KBDirs, files)
				}
				wCancel()
			}
		}

		if opts.ResetStats {
			now := time.Now().UTC()
			if wErr := analytics.SaveStatsWindow(sharedRunsDir(repo), now, "loup init --upgrade --reset-stats"); wErr == nil {
				cleaned = append(cleaned, fmt.Sprintf("stats-window.json (telemetry window reset to %s)", now.Format("2006-01-02")))
				totalChanges++
			}
		}
	} else if opts.ResetStats {
		cleaned = append(cleaned, "stats-window.json (would reset telemetry window)")
		totalChanges++
	}

	if totalChanges == 0 && len(skipped) == 0 && len(manualItems) == 0 {
		fmt.Printf("loup init --upgrade (%s, %s, v%s): already up to date (0 deprecated or outdated artifacts)\n",
			actionLabel, modeLabel, resolveVersion())
	} else {
		fmt.Printf("loup init --upgrade (%s, %s, v%s): %d change(s)\n",
			actionLabel, modeLabel, resolveVersion(), totalChanges)
		printUpgradeSection("Removed (deprecated)", removed)
		printUpgradeSection("Migrated (config/manifest)", migrated)
		printUpgradeSection("Updated (hooks/skills/CI)", updated)
		printUpgradeSection("Cleaned (obsolete caches/excludes)", cleaned)
		printUpgradeSection("Skipped", skipped)
		printUpgradeSection("Needs manual review", manualItems)
	}

	// Non-intrusive tip if old Stop timeouts linger in hook-trace.tsv and user didn't pass --reset-stats.
	if !opts.ResetStats && repo.CacheDir() != "" {
		runsDir := sharedRunsDir(repo)
		var tr analytics.HookTraceSummary
		if sw, ok := analytics.LoadStatsWindow(runsDir); ok && !sw.ResetAt.IsZero() {
			tr = analytics.LoadHookTrace(runsDir, sw.ResetAt)
		} else {
			tr = analytics.LoadHookTraceRolling(runsDir, 14, 200)
		}
		if tr.StopTimeouts > 0 {
			fmt.Printf("Tip: %d historical Stop timeout(s) remain in the active telemetry window — run `loup stats --reset-window` (or `loup init --upgrade --reset-stats`) for clean post-upgrade stats.\n", tr.StopTimeouts)
		}
	}
	return model.ExitOK
}

// recordWindowsSpawnProbe measures OS process spawn latency once during `loup init` / `loup init --upgrade`
// on Windows (skipping `.test.exe`) and saves `<SharedCacheDir>/spawn-probe.json` for read-only `stats --health`.
func recordWindowsSpawnProbe(ctx context.Context, repo *gitrepo.Repo) {
	if runtime.GOOS != "windows" || repo == nil {
		return
	}
	exe, err := os.Executable()
	if err != nil {
		return
	}
	low := strings.ToLower(exe)
	if strings.HasSuffix(low, ".test") || strings.HasSuffix(low, ".test.exe") {
		return
	}
	probeCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	t0 := time.Now()
	if exec.CommandContext(probeCtx, exe, "version").Run() != nil {
		return
	}
	ms := max(1, int(time.Since(t0).Milliseconds()))
	_ = analytics.SaveSpawnProbe(sharedRunsDir(repo), analytics.SpawnProbe{
		OS:        runtime.GOOS,
		Binary:    filepath.Base(exe),
		SpawnMs:   ms,
		CheckedAt: time.Now().UTC(),
	})
}

func printUpgradeSection(title string, items []string) {
	if len(items) == 0 {
		return
	}
	fmt.Printf("  %s:\n", title)
	for _, it := range items {
		fmt.Printf("    - %s\n", it)
	}
}

func loadTrackedSetFast(ctx context.Context, repo *gitrepo.Repo) map[string]bool {
	out := make(map[string]bool)
	if repo == nil {
		return out
	}
	files, err := repo.ListIndexFiles(ctx)
	if err != nil {
		return out
	}
	for _, f := range files {
		out[strings.ToLower(filepath.ToSlash(f))] = true
	}
	return out
}

func hasTrackedTeamLoupInstallation(repoRoot string, isTracked func(rel string) bool) bool {
	// Dedicated Loup-only files: tracking alone proves team integration.
	dedicatedTeamArtifacts := []string{
		config.DefaultFileName,
		".loup/.manifest.json",
		".claude/skills/loup/SKILL.md",
		".agents/skills/loup/SKILL.md",
		".cursor/rules/loup.mdc",
		".clinerules/loup.md",
		".windsurf/rules/loup.md",
		".opencode/plugins/loup-hook.js",
		".github/workflows/loup-check.yml",
		".gitlab-ci.loup.yml",
	}
	for _, rel := range dedicatedTeamArtifacts {
		if isTracked(rel) {
			return true
		}
	}
	// Shared agent/MCP config files: MUST be tracked AND contain Loup entries (never flip on foreign team configs!).
	sharedConfigFiles := []string{
		".claude/settings.json",
		".codex/hooks.json",
		".cursor/hooks.json",
		".agents/hooks.json",
		".gemini/settings.json",
		".windsurf/hooks.json",
		".grok/hooks/loup.json",
		".mcp.json",
		".cursor/mcp.json",
		"opencode.json",
		".codex/config.toml",
	}
	for _, rel := range sharedConfigFiles {
		if !isTracked(rel) {
			continue
		}
		if raw, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(rel))); err == nil &&
			strings.Contains(strings.ToLower(string(raw)), "loup") {
			return true
		}
	}
	if isTracked(".gitattributes") {
		if raw, err := os.ReadFile(filepath.Join(repoRoot, ".gitattributes")); err == nil {
			s := string(raw)
			if strings.Contains(s, "docs/loup/** linguist-generated=true") ||
				strings.Contains(s, ".loup/context/REPO_MAP.md linguist-generated=true") {
				return true
			}
		}
	}
	for _, md := range []string{"AGENTS.md", "CLAUDE.md"} {
		if isTracked(md) {
			if raw, err := os.ReadFile(filepath.Join(repoRoot, md)); err == nil &&
				strings.Contains(string(raw), "<!-- loup:context-pointer -->") {
				return true
			}
		}
	}
	return false
}

func hasAnyLoupInstallation(repo *gitrepo.Repo) bool {
	if repo == nil {
		return false
	}
	root := repo.TopLevel
	checkPaths := []string{
		config.DefaultFileName,
		".loup/.manifest.json",
		".loup/rules",
		".claude/skills/loup/SKILL.md",
		".agents/skills/loup/SKILL.md",
		".cursor/rules/loup.mdc",
		".clinerules/loup.md",
		".windsurf/rules/loup.md",
		".opencode/plugins/loup-hook.js",
		".github/workflows/loup-check.yml",
		".gitlab-ci.loup.yml",
	}
	for _, rel := range checkPaths {
		if _, err := os.Lstat(filepath.Join(root, filepath.FromSlash(rel))); err == nil {
			return true
		}
	}
	for _, hookFile := range []string{
		".claude/settings.json",
		".claude/settings.local.json",
		".codex/hooks.json",
		".cursor/hooks.json",
		".agents/hooks.json",
		".gemini/settings.json",
		".windsurf/hooks.json",
		".grok/hooks/loup.json",
		".mcp.json",
		".cursor/mcp.json",
		"opencode.json",
		".codex/config.toml",
	} {
		if raw, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(hookFile))); err == nil &&
			strings.Contains(strings.ToLower(string(raw)), "loup") {
			return true
		}
	}
	for _, md := range []string{"AGENTS.md", "CLAUDE.md"} {
		if raw, err := os.ReadFile(filepath.Join(root, md)); err == nil &&
			strings.Contains(string(raw), "<!-- loup:context-pointer -->") {
			return true
		}
	}
	if raw, err := os.ReadFile(filepath.Join(root, ".gitattributes")); err == nil {
		s := string(raw)
		if strings.Contains(s, "docs/loup/** linguist-generated=true") ||
			strings.Contains(s, ".loup/context/REPO_MAP.md linguist-generated=true") {
			return true
		}
	}
	if repo.CommonDir != "" {
		if raw, err := os.ReadFile(filepath.Join(repo.CommonDir, "hooks", "pre-commit")); err == nil &&
			strings.Contains(string(raw), "# --- LOUP-PRE-COMMIT-START ---") {
			return true
		}
	}
	if repo.CacheDir() != "" {
		for _, cf := range []string{"local.toml", "manifest.json", "team-manifest.json", "design-profile.json", "search.cbor.zst", "read-symmap.json", "docs"} {
			if _, err := os.Lstat(filepath.Join(repo.CacheDir(), cf)); err == nil {
				return true
			}
		}
	}
	return false
}

// inspectDoctorUpgradeStatus performs a strictly read-only check for deprecated or outdated Loup artifacts
// in repos where Loup is already installed (0 disk writes, <10ms).
func inspectDoctorUpgradeStatus(ctx context.Context, repo *gitrepo.Repo, cfg config.Config) *setup.DoctorItem {
	if !hasAnyLoupInstallation(repo) {
		return nil
	}
	defaultBranch := repo.ResolveDefaultBranch(ctx, "", cfg.Git.DefaultBranch)
	hookProf := cmp.Or(strings.ToLower(strings.TrimSpace(cfg.Hooks.Profile)), "minimal")

	setupRep, _ := setup.UpgradeRepo(setup.UpgradeOptions{
		RepoRoot:                  repo.TopLevel,
		CacheDir:                  repo.CacheDir(),
		DefaultBranch:             defaultBranch,
		IncludeTracked:            true,
		IncludeStaleSessionCaches: false, // Never flap on normal runtime session temp files!
		DryRun:                    true,
	})
	var extraRemoved []string
	if setupRep != nil {
		extraRemoved = setupRep.DeletedFiles
	}
	hookRep, _ := hooks.Upgrade(hooks.UpgradeOptions{
		RepoRoot:       repo.TopLevel,
		CommonGitDir:   repo.CommonDir,
		Profile:        hookProf,
		IncludeTracked: true,
		IncludeGlobal:  false,
		DryRun:         true,
		ExtraRemoved:   extraRemoved,
	})
	manualItems := scanDeprecatedRuleFiles(repo.TopLevel)

	var pending []string
	if hookRep != nil {
		pending = append(pending, hookRep.Removed...)
		pending = append(pending, hookRep.Updated...)
		pending = append(pending, hookRep.Cleaned...)
	}
	if setupRep != nil {
		pending = append(pending, setupRep.Removed...)
		pending = append(pending, setupRep.Migrated...)
		pending = append(pending, setupRep.Updated...)
		pending = append(pending, setupRep.Cleaned...)
	}
	pending = append(pending, manualItems...)

	if len(pending) == 0 {
		return &setup.DoctorItem{
			Status:  "PASS",
			Check:   "upgrade_status",
			Message: "Loup installation is up to date (0 deprecated artifacts)",
		}
	}
	preview := pending
	suffix := ""
	if len(preview) > 3 {
		suffix = fmt.Sprintf(" (+%d more)", len(preview)-3)
		preview = preview[:3]
	}
	return &setup.DoctorItem{
		Status:  "RISK",
		Check:   "upgrade_status",
		Message: fmt.Sprintf("%d deprecated/outdated Loup artifact(s): %s%s — run `loup init --upgrade --dry-run` to preview or `loup init --upgrade` to migrate", len(pending), strings.Join(preview, "; "), suffix),
	}
}

func scanDeprecatedRuleFiles(repoRoot string) []string {
	dir := filepath.Join(repoRoot, filepath.FromSlash(rules.RulesDir))
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var notices []string
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(strings.ToLower(e.Name()), ".toml") {
			continue
		}
		rel := rules.RulesDir + "/" + e.Name()
		raw, rErr := os.ReadFile(filepath.Join(dir, e.Name()))
		if rErr != nil {
			continue
		}
		var doc struct {
			Rules []struct {
				ID   string `toml:"id"`
				Kind string `toml:"kind"`
				Lang string `toml:"lang"`
			} `toml:"rules"`
		}
		if toml.Unmarshal(raw, &doc) != nil {
			continue
		}
		for _, r := range doc.Rules {
			k := strings.ToLower(strings.TrimSpace(r.Kind))
			if deprecatedRuleKinds[k] {
				notices = append(notices, fmt.Sprintf("%s: rule %q uses removed kind %q (delete or replace)", rel, r.ID, r.Kind))
			} else if k == "ast_pattern" && strings.TrimSpace(r.Lang) != "" {
				l := strings.ToLower(strings.TrimSpace(r.Lang))
				if !core3StructRuleLangs[l] {
					notices = append(notices, fmt.Sprintf("%s: ast_pattern rule %q uses unsupported non-Core-3 lang %q (supported: go, ts, tsx, js, py)", rel, r.ID, r.Lang))
				}
			}
		}
	}
	return notices
}
