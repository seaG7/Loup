package main

import (
	"cmp"
	"context"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/seaG7/Loup/internal/analytics"
	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/docs"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/hooks"
	"github.com/seaG7/Loup/internal/model"
	"github.com/seaG7/Loup/internal/rules"
	"github.com/seaG7/Loup/internal/setup"
	"github.com/seaG7/Loup/internal/verify"
)

func cmdInit(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	dryRun := fs.Bool("dry-run", false, "Preview changes without writing")
	localOnly := fs.Bool("local", false, "Zero-footprint local init (default when no team flags passed; 0 tracked files)")
	teamMode := fs.Bool("team", false, "Team repo setup (writes tracked loup.toml, CI workflow, optional Skill)")
	ciType := fs.String("ci", "auto", "CI template: auto | github | gitlab | none")
	hooksMode := fs.String("hooks", "auto", "Install native AI hooks: auto | all | none")
	fullHooks := fs.Bool("full-hooks", false, "Install full 6-event hook profile instead of minimal fast profile (PreToolUse+Stop)")
	autoWrapFlag := fs.Bool("auto-wrap", false, "Opt-in: enable hooks.auto_wrap for transparent test/build/compact-stream compression")
	installSkill := fs.Bool("skill", false, "Install concise (<=120 tok) conditional Agent Skill (auto-enabled when .claude/.cursor detected)")
	writeAgents := fs.Bool("write-agents", false, "Opt-in: create AGENTS.md pointer file if absent (default: only patch existing AGENTS.md/CLAUDE.md)")
	upgrade := fs.Bool("upgrade", false, "Upgrade existing Loup install: remove deprecated features, migrate configs, refresh hooks/skills/CI")
	globalScope := fs.Bool("global", false, "With --upgrade, also clean deprecated global hooks and refresh installed global Tier-1 hooks")
	resetStats := fs.Bool("reset-stats", false, "With --upgrade, reset active telemetry window in stats-window.json (preserves history)")
	uninstall := fs.Bool("uninstall", false, "Remove Loup CI/setup artifacts")
	purge := fs.Bool("purge", false, "With --uninstall, also remove loup.toml, .loup/, docs/loup/, and local runs")
	if code, ok := parseFlags(fs, args); !ok {
		return code
	}
	if *purge && !*uninstall {
		fmt.Fprintln(os.Stderr, "loup init: --purge requires --uninstall")
		return model.ExitRuntimeError
	}
	if *upgrade && *uninstall {
		fmt.Fprintln(os.Stderr, "loup init: cannot combine --upgrade with --uninstall")
		return model.ExitRuntimeError
	}
	if *globalScope && !*upgrade {
		fmt.Fprintln(os.Stderr, "loup init: --global requires --upgrade (or use `loup hook install --scope global`)")
		return model.ExitRuntimeError
	}
	if *resetStats && !*upgrade {
		fmt.Fprintln(os.Stderr, "loup init: --reset-stats requires --upgrade (or use `loup stats --reset-window`)")
		return model.ExitRuntimeError
	}
	skillExplicit := false
	ciExplicit := false
	localExplicit := false
	hooksExplicit := false
	autoWrapExplicit := false
	writeAgentsExplicit := false
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "skill":
			skillExplicit = true
		case "ci":
			ciExplicit = true
		case "local":
			localExplicit = true
		case "hooks":
			hooksExplicit = true
		case "auto-wrap":
			autoWrapExplicit = true
		case "write-agents":
			writeAgentsExplicit = true
		}
	})
	if *upgrade && (skillExplicit || ciExplicit || hooksExplicit || autoWrapExplicit || writeAgentsExplicit) {
		fmt.Fprintln(os.Stderr, "loup init: --upgrade cannot be combined with fresh-init flags (--auto-wrap, --ci, --hooks, --skill, --write-agents)")
		return model.ExitRuntimeError
	}
	// Reject contradictory --local + team-only flags instead of silently ignoring them!
	if localExplicit && (*teamMode || ciExplicit) {
		fmt.Fprintln(os.Stderr, "loup init: cannot combine --local with --team or --ci (use --team for tracked repo setup)")
		return model.ExitRuntimeError
	}
	// Bare `loup init` defaults to zero-footprint local mode unless team-scoped flags (`--team`, `--ci`) are given!
	if !localExplicit && !*teamMode && !ciExplicit && !*uninstall && !*upgrade {
		*localOnly = true
	}

	// Open git repo directly (WITHOUT parsing loup.toml) so `--uninstall` and `--upgrade` still work if loup.toml has deprecated/malformed keys!
	cwd, err := os.Getwd()
	if err != nil {
		fmt.Fprintf(os.Stderr, "loup init: %v\n", err)
		return model.ExitRuntimeError
	}
	repo, err := gitrepo.Open(ctx, cwd)
	if err != nil {
		fmt.Fprintf(os.Stderr, "loup init: %v\n", err)
		return model.ExitRuntimeError
	}
	if *upgrade {
		return runInitUpgrade(ctx, repo, upgradeCLIOpts{
			LocalExplicit: localExplicit,
			TeamMode:      *teamMode,
			GlobalMode:    *globalScope,
			FullHooks:     *fullHooks,
			ResetStats:    *resetStats,
			DryRun:        *dryRun,
		})
	}
	if *uninstall {
		if *dryRun {
			wouldRemove := previewUninstallItems(ctx, repo, *teamMode, *purge)
			scopeLbl := "local-only"
			if *purge {
				scopeLbl = "purge"
			} else if *teamMode {
				scopeLbl = "team"
			}
			fmt.Printf("loup uninstall (dry-run, %s): would clean %d item(s) (0 files modified)\n", scopeLbl, len(wouldRemove))
			for _, r := range wouldRemove {
				fmt.Printf("  - %s\n", r)
			}
			return model.ExitOK
		}
		var removed []string
		if *teamMode || *purge {
			// Explicit `--uninstall --team` or `--uninstall --purge`: full repo uninstall including tracked files.
			r, uErr := setup.Uninstall(repo.TopLevel, repo.CacheDir(), *purge)
			if uErr != nil {
				fmt.Fprintf(os.Stderr, "loup init --uninstall: %v\n", uErr)
				return model.ExitRuntimeError
			}
			removed = append(removed, r...)
			if hRes, hErr := hooks.Uninstall(repo.TopLevel, "every"); hErr == nil && hRes != nil {
				removed = append(removed, hRes.Files...)
			}
			if hRes, hErr := hooks.UninstallWithScope(repo.TopLevel, "every", "local"); hErr == nil && hRes != nil {
				removed = append(removed, hRes.Files...)
			}
			removed = append(removed, setup.UninstallSkillAndMCP(repo.TopLevel)...)
		} else {
			// Safe default (P0-C6): remove local caches, local hooks, and ONLY untracked Loup files;
			// NEVER delete git-tracked team hooks/skills/loup.toml unless `--team` or `--purge` is passed!
			trackedSet := make(map[string]bool)
			if idxFiles, iErr := repo.ListIndexFiles(ctx); iErr == nil {
				for _, f := range idxFiles {
					trackedSet[strings.ToLower(filepath.ToSlash(f))] = true
				}
			}
			if hRes, hErr := hooks.UninstallWithScope(repo.TopLevel, "every", "local"); hErr == nil && hRes != nil {
				removed = append(removed, hRes.Files...)
			}
			// Remove untracked local skill files written by `loup init --local` without touching git-tracked team files
			// or user-owned sibling entries in `.claude/settings.local.json` / `.agents/hooks.json` (handled surgically above!).
			untrackedCandidates := []string{
				".agents/skills/loup/SKILL.md",
				".claude/skills/loup/SKILL.md",
				".cursor/rules/loup.mdc",
			}
			for _, rel := range untrackedCandidates {
				if trackedSet[strings.ToLower(rel)] {
					continue
				}
				full := filepath.Join(repo.TopLevel, filepath.FromSlash(rel))
				if os.Remove(full) == nil {
					removed = append(removed, rel)
					pruneEmptyParentDirsUpTo(filepath.Dir(full), repo.TopLevel)
				}
			}
			// Clean sterile `.git/loup/` caches & local pre-commit hook ONLY (never touch tracked `.loup/.manifest.json` files!).
			if r, uErr := setup.UninstallLocal(repo.TopLevel, repo.CacheDir()); uErr == nil {
				removed = append(removed, r...)
			}
		}
		_ = hooks.RemoveLocalRepoExcludes(repo.TopLevel)
		if !*teamMode && !*purge {
			fmt.Printf("loup uninstall (local-only): removed %d item(s) (pass --team to also remove tracked repo hooks/skills)\n", len(removed))
		} else {
			fmt.Printf("loup uninstall: removed %d item(s)\n", len(removed))
		}
		for _, r := range removed {
			fmt.Printf("  - %s\n", r)
		}
		return model.ExitOK
	}

	// Validate --hooks upfront BEFORE mutating any repository files!
	hMode := strings.ToLower(strings.TrimSpace(*hooksMode))
	switch hMode {
	case "auto", "", "all", "none":
	default:
		fmt.Fprintf(os.Stderr, "loup init: unknown --hooks mode %q (expected auto | all | none)\n", *hooksMode)
		return model.ExitRuntimeError
	}

	// Single indexRepo pass shared across profile detection, Day-0 docs generation, and readiness summary!
	cfg := config.Default()
	if loaded, cErr := config.Load(repo.TopLevel); cErr == nil {
		cfg = loaded
	}
	// Preserve existing local hook profile overrides when re-running `loup init --local` without `--full-hooks`!
	if *localOnly {
		config.ApplyLocalOverrides(&cfg, repo.CacheDir())
	}
	// Bounded 3s Day-1 index warmup guarantees `loup init` finishes < 5s even on 50k-file repos!
	warmCtx, warmCancel := context.WithTimeout(ctx, 3*time.Second)
	files, g, workingFiles := indexRepoWithOpts(warmCtx, repo, astcore.NewParserWithRepo(repo.TopLevel), indexOpts{SkipSave: *dryRun})
	warmCancel()
	profile := verify.DetectProfile(repo.TopLevel, files, cfg)
	hookProf := cmp.Or(strings.ToLower(strings.TrimSpace(cfg.Hooks.Profile)), "minimal")
	if *fullHooks {
		hookProf = "full"
	}

	if *localOnly {
		if *writeAgents {
			fmt.Fprintln(os.Stderr, "loup init: warning: --write-agents only applies in --team mode (ignored in --local mode to preserve 0 tracked files; pass --team --write-agents to create AGENTS.md)")
		}
		arch := config.DetectArchetype(repo.TopLevel)
		localFiles, lErr := setup.InitLocalWithOptions(repo.CacheDir(), hookProf, *autoWrapFlag, *dryRun)
		if lErr != nil {
			fmt.Fprintf(os.Stderr, "loup init --local: %v\n", lErr)
			return model.ExitRuntimeError
		}
		if *autoWrapFlag && !*dryRun {
			enableLocalAutoWrap(repo.CacheDir())
		}
		if *fullHooks && !*dryRun {
			syncLocalHookProfile(repo.CacheDir(), "local", hookProf)
		}
		var installed []string
		var skipped []hooks.SkippedHook
		installed = append(installed, localFiles...)
		if hMode != "none" {
			var agents []string
			if hMode == "all" {
				agents = []string{"claude", "codex", "cursor", "antigravity"}
			} else {
				// In --local mode (0 tracked files!), install for the union of repo-detected AND globally installed agents
				// so a developer using Cursor/Antigravity on a repo that has `.claude/` still gets their local hooks!
				agents = unionDetectedAgents(setup.DetectAgentDirs(repo.TopLevel), setup.DetectGlobalAgents())
			}
			for _, ag := range agents {
				if hooks.HasGlobalHookInstalled(ag) {
					skipped = append(skipped, hooks.SkippedHook{
						Agent:        ag,
						Path:         "global",
						Reason:       "already active via global hooks (skipped local duplicate)",
						SuggestedCmd: "loup hook install --agent " + ag + " --scope local",
					})
					continue
				}
				res, hErr := hooks.InstallWithProfile(repo.TopLevel, ag, "local", hookProf, *dryRun)
				if hErr != nil {
					fmt.Fprintf(os.Stderr, "loup init --local: warning: failed to install %s hook: %v\n", ag, hErr)
					continue
				}
				if res != nil {
					installed = append(installed, res.Files...)
					skipped = append(skipped, res.Skipped...)
				}
			}
		}
		// Install zero-footprint local Agent Skill (.agents/skills/loup/SKILL.md) excluded via .git/info/exclude
		// when requested via --skill OR when no tracked skill exists yet (gives universal agent awareness with 0 git status diff!).
		skillRel := ".agents/skills/loup/SKILL.md"
		if (*installSkill || !skillExplicit) && !hooks.IsFileGitTracked(repo.TopLevel, skillRel) {
			if written, sErr := setup.InstallLocalAgentSkill(repo.TopLevel, *dryRun); sErr == nil && len(written) > 0 {
				installed = append(installed, written...)
				if !*dryRun {
					_ = hooks.AddLocalRepoExcludes(repo.TopLevel, written)
				}
			}
		}
		// Refresh ONLY untracked stale Loup-managed skill files in --local mode (zero tracked files touched!)
		if refreshed, rErr := setup.RefreshManagedSkillsFiltered(repo.TopLevel, *dryRun, func(rel string) bool {
			return hooks.IsFileGitTracked(repo.TopLevel, rel)
		}); rErr == nil {
			for _, rf := range refreshed {
				if !slices.Contains(installed, rf) {
					installed = append(installed, rf+" (refreshed)")
				}
			}
		}
		if !*dryRun {
			_ = setup.WriteCacheManifestWithVersion(repo.CacheDir(), "local", resolveVersion(), installed)
			recordWindowsSpawnProbe(ctx, repo)
			if headSHA, hErr := repo.HeadSHA(ctx); hErr == nil && headSHA != "" {
				wCtx, wCancel := context.WithTimeout(ctx, 2*time.Second)
				headCfg := hooks.LoadHeadConfigCached(wCtx, repo, headSHA)
				if hooks.IsHeadJITCacheStale(repo.CacheDir(), headSHA, headCfg.Docs.KBDirs) {
					hooks.WarmHeadJITCacheWithFiles(wCtx, repo, headSHA, headCfg.Docs.KBDirs, files)
				}
				wCancel()
			}
		}
		mode := "applied"
		if *dryRun {
			mode = "dry-run"
		}
		fmt.Printf("loup init --local (%s, archetype=%s, hooks=%s) — zero tracked files touched (%d local item(s))\n", mode, arch.Kind, hookProf, len(installed))
		for _, f := range installed {
			fmt.Printf("  - %s\n", f)
		}
		for _, sk := range skipped {
			fmt.Printf("  ! skipped %s (%s): %s -> run `%s`\n", sk.Agent, sk.Path, sk.Reason, sk.SuggestedCmd)
		}
		printDay1Diagnostic(ctx, repo, cfg, files, g, workingFiles, *dryRun)
		fmt.Println("Try:   loup ctx --diff            (diff blast radius, rules & contracts)")
		if arch.HasCLITestRunner {
			fmt.Println("       loup test                  (graph-targeted compressed test run)")
		}
		fmt.Println("       loup check                 (fast integrity gate)")
		fmt.Println("       loup stats --gain          (honest Net-Token Balance Sheet)")
		return model.ExitOK
	}

	detectedAgents := selectAutoHookAgents(setup.DetectAgentDirs(repo.TopLevel), setup.DetectGlobalAgents())
	wantSkill := *installSkill
	if !skillExplicit && len(detectedAgents) > 0 {
		wantSkill = true
	}

	// Skip .gitattributes churn (zero auto-generated repo docs by default)!
	initOpts := setup.InitOptions{
		CI:                 *ciType,
		DefaultBranch:      repo.ResolveDefaultBranch(ctx, "", cfg.Git.DefaultBranch),
		CacheDir:           repo.CacheDir(),
		DryRun:             *dryRun,
		StartupTokenBudget: 150,
		SkipGitattributes:  true,
		HookProfile:        hookProf,
		WriteAgents:        *writeAgents,
	}

	plan, err := setup.PlanAndApplyInit(repo.TopLevel, initOpts)
	if err != nil {
		fmt.Fprintf(os.Stderr, "loup init: %v\n", err)
		return model.ExitRuntimeError
	}
	if *autoWrapFlag && !*dryRun {
		if *teamMode {
			enableAutoWrapInTOML(filepath.Join(repo.TopLevel, config.DefaultFileName))
		} else {
			enableLocalAutoWrap(repo.CacheDir())
		}
	}
	if *fullHooks && *teamMode && !*dryRun {
		syncHookProfileInTOML(filepath.Join(repo.TopLevel, config.DefaultFileName), hookProf)
	}
	if !*dryRun {
		invalidateRepoSnapshot()
	}
	mode := "applied"
	if *dryRun {
		mode = "dry-run"
	}
	fmt.Printf("loup init (%s) — detected stack: %s\n", mode, cmp.Or(strings.Join(plan.DetectedStack, ", "), "generic"))
	for _, f := range plan.Files {
		fmt.Printf("  - %s\n", f)
	}

	if *dryRun {
		switch hMode {
		case "all":
			if res, hErr := hooks.InstallWithProfile(repo.TopLevel, "all", "repo", hookProf, true); hErr == nil {
				for _, f := range res.Files {
					fmt.Printf("  - %s (hook:%s)\n", f, hookProf)
				}
			}
		case "auto", "":
			for _, ag := range detectedAgents {
				if res, hErr := hooks.InstallWithProfile(repo.TopLevel, ag, "repo", hookProf, true); hErr == nil {
					for _, f := range res.Files {
						fmt.Printf("  - %s (hook:%s)\n", f, hookProf)
					}
				}
			}
		}
		if wantSkill {
			var sFiles []string
			var sErr error
			if skillExplicit {
				sFiles, sErr = setup.InstallSkill(repo.TopLevel, true)
			} else {
				sFiles, sErr = setup.InstallSkillAuto(repo.TopLevel, true)
			}
			if sErr == nil {
				for _, f := range sFiles {
					fmt.Printf("  - %s (skill)\n", f)
				}
			}
		}
		if refreshed, rErr := setup.RefreshManagedSkills(repo.TopLevel, true); rErr == nil {
			for _, rf := range refreshed {
				fmt.Printf("  - %s (skill:refreshed)\n", rf)
			}
		}
		return model.ExitOK
	}

	// Wire native hooks BEFORE InstallSkillAuto so `.claude/` / `.cursor/` exist on fresh repos!
	var installedHooks []string
	switch hMode {
	case "all":
		res, hErr := hooks.InstallWithProfile(repo.TopLevel, "all", "repo", hookProf, false)
		if hErr != nil {
			fmt.Fprintf(os.Stderr, "loup init: warning: failed to install hooks: %v\n", hErr)
		} else if len(res.Files) > 0 {
			installedHooks = append(installedHooks, res.Files...)
			fmt.Printf("loup init: installed native hooks (%s; profile=%s)\n", strings.Join(res.Files, ", "), hookProf)
		}
	case "auto", "":
		if len(detectedAgents) > 0 {
			for _, ag := range detectedAgents {
				res, hErr := hooks.InstallWithProfile(repo.TopLevel, ag, "repo", hookProf, false)
				if hErr != nil {
					fmt.Fprintf(os.Stderr, "loup init: warning: failed to install %s hook: %v\n", ag, hErr)
					continue
				}
				installedHooks = append(installedHooks, res.Files...)
			}
			if len(installedHooks) > 0 {
				fmt.Printf("loup init: auto-installed native hooks (%s; profile=%s)\n", strings.Join(installedHooks, ", "), hookProf)
			}
		}
	}

	if wantSkill {
		var sFiles []string
		var sErr error
		if skillExplicit {
			sFiles, sErr = setup.InstallSkill(repo.TopLevel, false)
		} else {
			sFiles, sErr = setup.InstallSkillAuto(repo.TopLevel, false)
		}
		if sErr != nil {
			fmt.Fprintf(os.Stderr, "loup init: warning: install skill: %v\n", sErr)
		} else if len(sFiles) > 0 {
			fmt.Printf("loup init: installed agent skill (%s)\n", strings.Join(sFiles, ", "))
		}
	}
	if refreshed, rErr := setup.RefreshManagedSkills(repo.TopLevel, false); rErr == nil && len(refreshed) > 0 {
		fmt.Printf("loup init: refreshed stale Loup skill(s) (%s)\n", strings.Join(refreshed, ", "))
	}
	recordWindowsSpawnProbe(ctx, repo)

	// Concise 4-line Day-0 readiness summary
	totalExports := 0
	for _, f := range files {
		if f == nil {
			continue
		}
		for _, s := range f.Symbols {
			if s.Exported {
				totalExports++
			}
		}
	}
	hooksLabel := "none (run `loup hook install --agent all`)"
	if len(installedHooks) > 0 {
		hooksLabel = fmt.Sprintf("%d file(s)", len(installedHooks))
	}
	arch := config.DetectArchetype(repo.TopLevel)
	fmt.Printf("\nReady: profile=%s | archetype=%s | %d files, %d exports | hooks=%s\n",
		profile, arch.Kind, len(files), totalExports, hooksLabel)
	printDay1Diagnostic(ctx, repo, cfg, files, g, workingFiles, *dryRun)
	if !*dryRun && runtime.GOOS == "windows" {
		if sp := analytics.LoadSpawnProbe(sharedRunsDir(repo)); sp != nil && sp.SpawnMs > 100 {
			binPath := sp.Binary
			if !filepath.IsAbs(binPath) {
				if exe, eErr := os.Executable(); eErr == nil && filepath.IsAbs(exe) {
					binPath = exe
				}
			}
			if filepath.IsAbs(binPath) {
				psDir := strings.NewReplacer("'", "''", "\r", "", "\n", "").Replace(filepath.Dir(binPath))
				fmt.Printf("Tip:   Windows spawn took %dms (>100ms, likely Defender) — run elevated PowerShell:\n       Add-MpPreference -ExclusionPath '%s'\n", sp.SpawnMs, psDir)
			}
		}
	}
	fmt.Println("Try:   loup ctx --diff            (diff blast radius, rules & contracts)")
	if arch.HasCLITestRunner {
		fmt.Println("       loup test                  (graph-targeted compressed test run)")
	}
	fmt.Println("       loup check                 (fast integrity gate)")
	fmt.Println("       loup map --open            (interactive architecture & metrics studio)")
	return model.ExitOK
}

func pruneEmptyParentDirsUpTo(dir, stopRoot string) {
	cleanStop := filepath.Clean(stopRoot)
	cur := filepath.Clean(dir)
	for cur != "" && cur != cleanStop && strings.HasPrefix(cur, cleanStop+string(filepath.Separator)) {
		entries, err := os.ReadDir(cur)
		if err != nil || len(entries) > 0 {
			break
		}
		_ = os.Remove(cur)
		cur = filepath.Dir(cur)
	}
}

// enableLocalAutoWrap surgically enables `auto_wrap = true` in `<cacheDir>/local.toml` without clobbering sibling keys.
func enableLocalAutoWrap(cacheDir string) {
	if cacheDir == "" {
		return
	}
	_ = os.MkdirAll(cacheDir, 0o755)
	enableAutoWrapInTOML(filepath.Join(cacheDir, "local.toml"))
}

func enableAutoWrapInTOML(tomlPath string) {
	upsertHooksKeyInTOML(tomlPath, "auto_wrap", "true")
}

func syncHookProfileInTOML(tomlPath, profile string) {
	if profile != "minimal" && profile != "standard" && profile != "full" {
		return
	}
	upsertHooksKeyInTOML(tomlPath, "profile", `"`+profile+`"`)
}

func upsertHooksKeyInTOML(tomlPath, key, valueExpr string) {
	if tomlPath == "" {
		return
	}
	raw, err := os.ReadFile(tomlPath)
	if err != nil {
		_ = os.WriteFile(tomlPath, []byte("[hooks]\n"+key+" = "+valueExpr+"\n"), 0o644)
		return
	}
	lines := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
	inHooks := false
	replaced := false
	hooksIdx := -1
	for i, ln := range lines {
		t := strings.TrimSpace(ln)
		if strings.HasPrefix(t, "[") && strings.HasSuffix(t, "]") {
			inHooks = strings.EqualFold(t, "[hooks]")
			if inHooks {
				hooksIdx = i
			}
			continue
		}
		if inHooks && strings.HasPrefix(t, key) {
			if eq := strings.IndexByte(t, '='); eq > 0 && strings.TrimSpace(t[:eq]) == key {
				lines[i] = key + " = " + valueExpr
				replaced = true
				break
			}
		}
	}
	if !replaced {
		if hooksIdx >= 0 {
			lines = append(lines[:hooksIdx+1], append([]string{key + " = " + valueExpr}, lines[hooksIdx+1:]...)...)
		} else {
			lines = append(lines, "", "[hooks]", key+" = "+valueExpr)
		}
	}
	_ = os.WriteFile(tomlPath, []byte(strings.TrimRight(strings.Join(lines, "\n"), "\n")+"\n"), 0o644)
}

// previewUninstallItems mirrors setup.Uninstall / setup.UninstallLocal / hooks.Uninstall strictly read-only
// (0 disk writes) for `loup init --uninstall --dry-run`.
func previewUninstallItems(ctx context.Context, repo *gitrepo.Repo, teamMode, purge bool) []string {
	var out []string
	addUnique := func(s string) {
		if s != "" && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	fileContains := func(rel, needle string) bool {
		raw, err := os.ReadFile(filepath.Join(repo.TopLevel, filepath.FromSlash(rel)))
		return err == nil && strings.Contains(string(raw), needle)
	}
	trackedSet := make(map[string]bool)
	if !teamMode && !purge {
		if idxFiles, iErr := repo.ListIndexFiles(ctx); iErr == nil {
			for _, f := range idxFiles {
				trackedSet[strings.ToLower(filepath.ToSlash(f))] = true
			}
		}
	}
	// Native hook config files that actually contain Loup entries
	hookFiles := []string{".claude/settings.local.json", ".codex/hooks.json", ".cursor/hooks.json", ".agents/hooks.json"}
	if teamMode || purge {
		hookFiles = append([]string{".claude/settings.json"}, hookFiles...)
	}
	for _, rel := range hookFiles {
		if !teamMode && !purge && trackedSet[strings.ToLower(rel)] {
			continue
		}
		if fileContains(rel, "loup") {
			if rel == ".claude/settings.local.json" {
				addUnique(rel + " (loup hook entries & read-only permissions)")
			} else {
				addUnique(rel + " (loup hook entries)")
			}
		}
	}
	// Skill/rule files
	skillFiles := []string{".agents/skills/loup/SKILL.md", ".claude/skills/loup/SKILL.md", ".cursor/rules/loup.mdc"}
	if teamMode || purge {
		skillFiles = append(skillFiles, ".clinerules/loup.md", ".windsurf/rules/loup.md")
	}
	for _, rel := range skillFiles {
		if !teamMode && !purge && trackedSet[strings.ToLower(rel)] {
			continue
		}
		if _, err := os.Stat(filepath.Join(repo.TopLevel, filepath.FromSlash(rel))); err == nil {
			addUnique(rel)
		}
	}
	// Local pre-commit hook Loup block
	if repo.CommonDir != "" {
		if raw, err := os.ReadFile(filepath.Join(repo.CommonDir, "hooks", "pre-commit")); err == nil &&
			strings.Contains(string(raw), "# --- LOUP-PRE-COMMIT-START ---") {
			addUnique(".git/hooks/pre-commit (loup block)")
		}
	}
	if teamMode || purge {
		// Marked blocks in AGENTS.md / CLAUDE.md / .gitattributes and legacy MCP entries
		for _, md := range []string{"AGENTS.md", "CLAUDE.md"} {
			if fileContains(md, "LOUP-START") {
				addUnique(md + " (loup block)")
			}
		}
		if fileContains(".gitattributes", "docs/loup/** linguist-generated=true") {
			addUnique(".gitattributes (loup rules)")
		}
		for _, mcp := range []string{".mcp.json", ".cursor/mcp.json", "opencode.json", ".gemini/settings.json", ".codex/config.toml"} {
			if fileContains(mcp, "loup") {
				addUnique(mcp + " (loup server)")
			}
		}
		for _, wf := range []string{".github/workflows/loup-check.yml", ".gitlab-ci.loup.yml"} {
			if _, err := os.Stat(filepath.Join(repo.TopLevel, filepath.FromSlash(wf))); err == nil {
				addUnique(wf)
			}
		}
		if purge {
			for _, rel := range []string{"loup.toml", ".loup", "docs/loup"} {
				if _, err := os.Stat(filepath.Join(repo.TopLevel, filepath.FromSlash(rel))); err == nil {
					addUnique(rel)
				}
			}
		}
	}
	if repo.CacheDir() != "" {
		if _, err := os.Stat(repo.CacheDir()); err == nil {
			if purge {
				addUnique(filepath.ToSlash(repo.CacheDir()) + " (full cache dir including runs.jsonl)")
			} else {
				addUnique(filepath.ToSlash(repo.CacheDir()) + " (local cache files; preserves runs.jsonl)")
			}
		}
	}
	return out
}

// printDay1Diagnostic prints an immediate, factual structural + frontend Design System snapshot on Day 1
// without spawning git log. When dryRun is true, guarantees 0 disk writes (no design-profile cache write).
func printDay1Diagnostic(ctx context.Context, repo *gitrepo.Repo, cfg config.Config, files []*astcore.FileFacts, g *graph.Graph, workingFiles []string, dryRun bool) {
	repoRoot := repo.TopLevel
	oversized := 0
	for _, f := range files {
		if f != nil && f.LineCount > 1000 && !astcore.IsTestFile(f.Path) && config.ClassifyFileRole(f.Path) == config.RoleFirstParty {
			oversized++
		}
	}
	var hubs []string
	if g != nil {
		domains, edges := g.DomainEdges()
		inDeg := make(map[string]int, len(domains))
		for pair := range edges {
			inDeg[pair[1]]++
		}
		type hubPair struct {
			dom string
			deg int
		}
		var ranked []hubPair
		for _, d := range domains {
			if inDeg[d] >= 4 {
				ranked = append(ranked, hubPair{dom: d, deg: inDeg[d]})
			}
		}
		slices.SortFunc(ranked, func(a, b hubPair) int {
			if c := cmp.Compare(b.deg, a.deg); c != 0 {
				return c
			}
			return cmp.Compare(a.dom, b.dom)
		})
		for _, hp := range ranked {
			hubs = append(hubs, fmt.Sprintf("%s(fan-in=%d)", hp.dom, hp.deg))
		}
	}
	risks := 0
	for _, it := range setup.RunDoctorWithTrackedCount(repoRoot, cfg, files, len(workingFiles)) {
		if it.Status == "RISK" || it.Status == "GAP" {
			risks++
		}
	}
	activeRules, _ := rules.LoadDir(repoRoot)
	if auditRep := docs.AuditContextFiles(repoRoot, g, activeRules); !auditRep.Passed {
		risks++
	}
	hubStr := "none"
	if len(hubs) > 0 {
		hubStr = strings.Join(hubs[:min(3, len(hubs))], ", ")
	}
	fmt.Printf("Day-1 Scan: %d prod/test files | oversized(>1000 LOC)=%d | top hubs: %s | doctor findings=%d\n",
		len(files), oversized, hubStr, risks)
	if len(files) == 0 && len(workingFiles) > 0 {
		fmt.Println("Note: 0 Core-3 (Go/TS/JS/Python) source files detected — Universal Control Plane (wrap, hooks, kb, secrets, tamper, review) is active.")
		fmt.Println("      For compiler-accurate graph/impact/map on Rust, C#, Java, Kotlin, or C++, generate `index.scip` (or `.loup/scip/*.scip`).")
	}
	if linters := detectInstalledLinters(repoRoot, workingFiles); len(linters) > 0 {
		fmt.Printf("Detected Linters: %s — add [[adapters]] to loup.toml (enable with `--adapters` or `LOUP_ALLOW_ADAPTERS=1`) or pass `--ingest <fmt>:<path>`\n",
			strings.Join(linters, ", "))
		if snippet := adapterHintSnippet(linters[0]); snippet != "" {
			fmt.Printf("  Example (loup.toml):\n%s\n", snippet)
		}
	}
}

func detectInstalledLinters(repoRoot string, workingFiles []string) []string {
	topo := config.DiscoverWorkspace(repoRoot)
	hasStack := make(map[string]bool)
	for _, u := range topo.Units {
		for _, s := range u.Stacks {
			hasStack[strings.ToLower(s)] = true
		}
	}
	hasSQL, hasOpenAPI := false, false
	for _, wf := range workingFiles {
		low := strings.ToLower(filepath.ToSlash(wf))
		switch {
		case strings.HasSuffix(low, ".go"):
			hasStack["go"] = true
		case strings.HasSuffix(low, ".py"):
			hasStack["python"] = true
		case strings.HasSuffix(low, ".ts") || strings.HasSuffix(low, ".tsx") || strings.HasSuffix(low, ".js") || strings.HasSuffix(low, ".jsx"):
			hasStack["js/ts"] = true
		case strings.HasSuffix(low, ".sql"):
			hasSQL = true
		}
		base := filepath.Base(low)
		if strings.HasPrefix(base, "openapi.") || strings.HasPrefix(base, "swagger.") {
			hasOpenAPI = true
		}
	}
	candidates := []struct {
		bin      string
		cfgFile  string
		relevant bool
	}{
		{"gitleaks", ".gitleaks.toml", true},
		{"golangci-lint", ".golangci.yml", hasStack["go"]},
		{"ruff", "ruff.toml", hasStack["python"]},
		{"biome", "biome.json", hasStack["js/ts"] || hasStack["node/ts"] || hasStack["typescript"] || hasStack["javascript"]},
		{"squawk", ".squawk.toml", hasSQL},
		{"oasdiff", "", hasOpenAPI},
		{"opengrep", "", true},
		{"trivy", "", true},
	}
	var found []string
	for _, c := range candidates {
		hasCfg := c.cfgFile != "" && func() bool { _, err := os.Stat(filepath.Join(repoRoot, c.cfgFile)); return err == nil }()
		if !c.relevant && !hasCfg {
			continue
		}
		_, inPath := exec.LookPath(c.bin)
		if inPath == nil || hasCfg {
			found = append(found, c.bin)
		}
	}
	return found
}

func adapterHintSnippet(bin string) string {
	switch bin {
	case "gitleaks":
		return "    [[adapters]]\n    name = \"gitleaks\"\n    format = \"gitleaks\"\n    command = [\"gitleaks\", \"detect\", \"--no-git\", \"--report-format\", \"json\", \"--report-path\", \"-\"]\n    domain = \"secret\"\n    supersedes = [\"RAW_SECRET_IN_CODE\", \"GENERIC_HARDCODED_SECRET\", \"SECRET_ENV_FALLBACK_DEFAULT\"]"
	case "golangci-lint":
		return "    [[adapters]]\n    name = \"golangci-lint\"\n    format = \"sarif\"\n    command = [\"golangci-lint\", \"run\", \"--output.sarif.path=stdout\"]\n    domain = \"lint\""
	case "ruff":
		return "    [[adapters]]\n    name = \"ruff\"\n    format = \"sarif\"\n    command = [\"ruff\", \"check\", \"--output-format\", \"sarif\"]\n    files_arg = \"append\"\n    domain = \"lint\""
	case "biome":
		return "    [[adapters]]\n    name = \"biome\"\n    format = \"biome\"\n    command = [\"biome\", \"check\", \"--reporter=json\"]\n    files_arg = \"append\"\n    domain = \"lint\""
	}
	return ""
}

func selectAutoHookAgents(repoAgents, globalAgents []string) []string {
	if len(repoAgents) > 0 {
		return unionDetectedAgents(repoAgents, nil)
	}
	return unionDetectedAgents(nil, globalAgents)
}

func unionDetectedAgents(a, b []string) []string {
	seen := make(map[string]bool, len(a)+len(b))
	out := make([]string, 0, len(a)+len(b))
	for _, list := range [][]string{a, b} {
		for _, ag := range list {
			if ag != "" && !seen[ag] {
				seen[ag] = true
				out = append(out, ag)
			}
		}
	}
	slices.Sort(out)
	return out
}
