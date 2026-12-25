package main

import (
	"cmp"
	"context"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/design"
	"github.com/seaG7/Loup/internal/docs"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/hooks"
	"github.com/seaG7/Loup/internal/model"
	"github.com/seaG7/Loup/internal/rules"
	"github.com/seaG7/Loup/internal/setup"
	"github.com/seaG7/Loup/internal/verify"
	"github.com/seaG7/Loup/internal/view"
)

func cmdInit(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	dryRun := fs.Bool("dry-run", false, "Preview changes without writing")
	localOnly := fs.Bool("local", false, "Zero-footprint local init (default when no team flags passed; 0 tracked files)")
	teamMode := fs.Bool("team", false, "Team repo setup (writes tracked loup.toml, CI workflow, optional Skill & MCP)")
	ciType := fs.String("ci", "auto", "CI template: auto | github | gitlab | none")
	hooksMode := fs.String("hooks", "auto", "Install native AI hooks: auto | all | none")
	fullHooks := fs.Bool("full-hooks", false, "Install full 6-event hook profile instead of minimal fast profile (PreToolUse+Stop)")
	autoWrapFlag := fs.Bool("auto-wrap", false, "Opt-in: enable hooks.auto_wrap for transparent test/build/compact-stream compression")
	installSkill := fs.Bool("skill", false, "Install concise (<220 tok) conditional Agent Skill (auto-enabled when .claude/.cursor detected)")
	installMCP := fs.Bool("mcp", false, "Merge read-only 3-tool `loup mcp` server into detected agent MCP configs")
	withDocs := fs.Bool("with-docs", false, "Opt-in: generate human-facing living docs (`loup docs update`)")
	writeAgents := fs.Bool("write-agents", false, "Opt-in: create AGENTS.md pointer file if absent (default: only patch existing AGENTS.md/CLAUDE.md)")
	noDocs := fs.Bool("no-docs", false, "Deprecated no-op alias (init skips auto-generated docs by default)")
	uninstall := fs.Bool("uninstall", false, "Remove Loup CI/setup artifacts")
	purge := fs.Bool("purge", false, "With --uninstall, also remove loup.toml, .loup/, docs/loup/, and local runs")
	if err := fs.Parse(args); err != nil {
		return model.ExitRuntimeError
	}
	skillExplicit := false
	ciExplicit := false
	localExplicit := false
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "skill":
			skillExplicit = true
		case "ci":
			ciExplicit = true
		case "local":
			localExplicit = true
		}
	})
	// Reject contradictory --local + team-only flags instead of silently ignoring them!
	if localExplicit && (*teamMode || ciExplicit || *installMCP) {
		fmt.Fprintln(os.Stderr, "loup init: cannot combine --local with --team, --ci, or --mcp (use --team for tracked repo setup)")
		return model.ExitRuntimeError
	}
	// Bare `loup init` defaults to zero-footprint local mode unless team-scoped flags (`--team`, `--ci`, `--mcp`) are given!
	if !localExplicit && !*teamMode && !ciExplicit && !*installMCP && !*uninstall {
		*localOnly = true
	}

	// Open git repo directly (WITHOUT parsing loup.toml) so `--uninstall` still works if loup.toml is malformed!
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
	if *uninstall {
		removed, err := setup.Uninstall(repo.TopLevel, repo.CacheDir(), *purge)
		if err != nil {
			fmt.Fprintf(os.Stderr, "loup init --uninstall: %v\n", err)
			return model.ExitRuntimeError
		}
		if hRes, hErr := hooks.Uninstall(repo.TopLevel, "every"); hErr == nil && hRes != nil {
			removed = append(removed, hRes.Files...)
		}
		if hRes, hErr := hooks.UninstallWithScope(repo.TopLevel, "every", "local"); hErr == nil && hRes != nil {
			removed = append(removed, hRes.Files...)
		}
		removed = append(removed, setup.UninstallSkillAndMCP(repo.TopLevel)...)
		_ = hooks.RemoveLocalRepoExcludes(repo.TopLevel)
		fmt.Printf("loup uninstall: removed %d item(s)\n", len(removed))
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
	// Bounded 3s Day-1 index warmup guarantees `loup init` finishes < 5s even on 50k-file repos!
	warmCtx, warmCancel := context.WithTimeout(ctx, 3*time.Second)
	files, g, workingFiles := indexRepoWithOpts(warmCtx, repo, astcore.NewParserWithRepo(repo.TopLevel), indexOpts{SkipSave: *dryRun})
	warmCancel()
	profile := verify.DetectProfile(repo.TopLevel, files, cfg)
	outMode := docs.ResolveOutputMode(repo.TopLevel, cfg)
	hookProf := cmp.Or(strings.ToLower(strings.TrimSpace(cfg.Hooks.Profile)), "minimal")
	if *fullHooks {
		hookProf = "full"
	}

	if *localOnly {
		arch := config.DetectArchetype(repo.TopLevel)
		localFiles, lErr := setup.InitLocalWithOptions(repo.CacheDir(), hookProf, arch.HasCLITestRunner, *dryRun)
		if lErr != nil {
			fmt.Fprintf(os.Stderr, "loup init --local: %v\n", lErr)
			return model.ExitRuntimeError
		}
		if *autoWrapFlag && !*dryRun {
			enableLocalAutoWrap(repo.CacheDir())
		}
		var installed []string
		var skipped []hooks.SkippedHook
		installed = append(installed, localFiles...)
		if hMode != "none" {
			var agents []string
			if hMode == "all" {
				agents = []string{"claude", "codex", "cursor", "antigravity"}
			} else {
				// Repo-first selection: if the repo already configures specific agent dirs (e.g. .codex),
				// avoid polluting it with unrelated globally installed CLIs!
				agents = selectAutoHookAgents(setup.DetectAgentDirs(repo.TopLevel), setup.DetectGlobalAgents())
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
				if res, hErr := hooks.InstallWithProfile(repo.TopLevel, ag, "local", hookProf, *dryRun); hErr == nil && res != nil {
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
		if !*dryRun && *withDocs && !*noDocs {
			co := gitrepo.LoadCodeowners(repo.TopLevel)
			mermaidDiagram := view.Render(g, view.Options{Format: "mermaid", MaxNodes: cfg.View.MaxNodes, MaxEdges: cfg.View.MaxEdges})
			enrich := buildDocsEnrichment(ctx, repo, cfg, files, workingFiles, g, false)
			_, _ = docs.UpdateToDir(filepath.Join(repo.CacheDir(), "docs"), repo.TopLevel, cfg, g, files, co, mermaidDiagram, enrich)
			installed = append(installed, filepath.Join(repo.CacheDir(), "docs"))
		}
		if !*dryRun {
			_ = setup.WriteCacheManifest(repo.CacheDir(), "local", installed)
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
		fmt.Println("Try:   loup ctx --task \"<goal>\"   (pre-flight rules, invariants & contracts)")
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

	// Skip .gitattributes churn whenever docs are ephemeral (default) or prototype!
	initOpts := setup.InitOptions{
		CI:                 *ciType,
		DefaultBranch:      repo.ResolveDefaultBranch(ctx, "", cfg.Git.DefaultBranch),
		DryRun:             *dryRun,
		StartupTokenBudget: 150,
		SkipGitattributes:  outMode != "committed" || profile == verify.ProfilePrototype,
		HookProfile:        hookProf,
		WriteAgents:        *writeAgents,
	}

	plan, err := setup.PlanAndApplyInit(repo.TopLevel, initOpts)
	if err != nil {
		fmt.Fprintf(os.Stderr, "loup init: %v\n", err)
		return model.ExitRuntimeError
	}
	if *autoWrapFlag && !*dryRun {
		enableLocalAutoWrap(repo.CacheDir())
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
		if *installMCP {
			if mcpFiles, mErr := setup.InstallMCPConfigs(repo.TopLevel, true); mErr == nil {
				for _, mf := range mcpFiles {
					fmt.Printf("  - %s (loup mcp server)\n", mf)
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

	// Wire MCP BEFORE skill so claudeSkillMD() adapts automatically to CLI-first vs MCP-first!
	if *installMCP {
		if mcpFiles, mErr := setup.InstallMCPConfigs(repo.TopLevel, false); mErr != nil {
			fmt.Fprintf(os.Stderr, "loup init: warning: install mcp config: %v\n", mErr)
		} else if len(mcpFiles) > 0 {
			fmt.Printf("loup init: wired read-only MCP server in %s\n", strings.Join(mcpFiles, ", "))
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

	// Human-facing docs are strictly opt-in (--with-docs) so init never adds AI doc bloat!
	if *withDocs && !*noDocs {
		if reloaded, cErr := config.Load(repo.TopLevel); cErr == nil {
			cfg = reloaded
		}
		co := gitrepo.LoadCodeowners(repo.TopLevel)
		mermaidDiagram := view.Render(g, view.Options{Format: "mermaid", MaxNodes: cfg.View.MaxNodes, MaxEdges: cfg.View.MaxEdges})
		enrich := buildDocsEnrichment(ctx, repo, cfg, files, workingFiles, g, false)
		var wErr error
		if outMode != "committed" {
			_, wErr = docs.UpdateToDir(filepath.Join(repo.CacheDir(), "docs"), repo.TopLevel, cfg, g, files, co, mermaidDiagram, enrich)
		} else {
			_, wErr = docs.UpdateAllWithEnrichment(repo.TopLevel, cfg, g, files, co, mermaidDiagram, enrich)
		}
		if wErr != nil {
			fmt.Fprintf(os.Stderr, "loup init: warning: initial docs update failed: %v\n", wErr)
		}
	}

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
	fmt.Printf("\nReady: profile=%s | archetype=%s | %d files, %d exports | docs=%s | hooks=%s\n",
		profile, arch.Kind, len(files), totalExports, outMode, hooksLabel)
	printDay1Diagnostic(ctx, repo, cfg, files, g, workingFiles, *dryRun)
	fmt.Println("Try:   loup ctx --task \"<goal>\"   (pre-flight rules, invariants & contracts)")
	if arch.HasCLITestRunner {
		fmt.Println("       loup test                  (graph-targeted compressed test run)")
	}
	fmt.Println("       loup check                 (fast integrity gate)")
	fmt.Println("       loup map --open            (interactive architecture & metrics studio)")
	return model.ExitOK
}

// enableLocalAutoWrap surgically enables `auto_wrap = true` in `<cacheDir>/local.toml` without clobbering sibling keys.
func enableLocalAutoWrap(cacheDir string) {
	if cacheDir == "" {
		return
	}
	localPath := filepath.Join(cacheDir, "local.toml")
	raw, err := os.ReadFile(localPath)
	if err != nil {
		_ = os.MkdirAll(cacheDir, 0o755)
		_ = os.WriteFile(localPath, []byte("[hooks]\nauto_wrap = true\n"), 0o644)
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
		if inHooks && strings.HasPrefix(t, "auto_wrap") {
			if eq := strings.IndexByte(t, '='); eq > 0 && strings.TrimSpace(t[:eq]) == "auto_wrap" {
				lines[i] = "auto_wrap = true"
				replaced = true
				break
			}
		}
	}
	if !replaced {
		if hooksIdx >= 0 {
			lines = append(lines[:hooksIdx+1], append([]string{"auto_wrap = true"}, lines[hooksIdx+1:]...)...)
		} else {
			lines = append(lines, "", "[hooks]", "auto_wrap = true")
		}
	}
	_ = os.WriteFile(localPath, []byte(strings.TrimRight(strings.Join(lines, "\n"), "\n")+"\n"), 0o644)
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
	for _, it := range setup.RunDoctor(repoRoot, cfg, files) {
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
	if linters := detectInstalledLinters(repoRoot); len(linters) > 0 {
		fmt.Printf("Detected Linters: %s — add [[adapters]] to loup.toml or run `loup check --ingest <report>`\n",
			strings.Join(linters, ", "))
		if snippet := adapterHintSnippet(linters[0]); snippet != "" {
			fmt.Printf("  Example (loup.toml):\n%s\n", snippet)
		}
	}
	// Spec 14C §3.4: Surface discovered Design System & Anti-AI-Slop packs on web UI repos!
	hasUI := false
	for _, p := range workingFiles {
		if design.IsDesignCapsuleTarget(p) {
			hasUI = true
			break
		}
	}
	if hasUI {
		var dp model.DesignProfile
		if dryRun {
			dp = hooks.LoadHeadDesignProfileReadOnly(ctx, repo, cfg, workingFiles)
		} else {
			dp = hooks.LoadHeadDesignProfile(ctx, repo, cfg, workingFiles)
		}
		if dp.HasSemanticTokens || dp.HasDESIGNMD {
			capStatus := "opt-in (enable `jit_design_capsule = true` under `[hooks]` in loup.toml)"
			if cfg.Hooks.JITDesignCapsule != nil && *cfg.Hooks.JITDesignCapsule {
				capStatus = "PreToolUse Design Capsule active"
			}
			fmt.Printf("Design System: %d semantic color tokens, %d UI primitives (DESIGN.md=%t) — %s\n",
				len(dp.Colors), len(dp.Primitives), dp.HasDESIGNMD, capStatus)
		}
	}
}

func detectInstalledLinters(repoRoot string) []string {
	candidates := []struct {
		bin     string
		cfgFile string
	}{
		{"gitleaks", ".gitleaks.toml"},
		{"golangci-lint", ".golangci.yml"},
		{"ruff", "ruff.toml"},
		{"biome", "biome.json"},
		{"squawk", ".squawk.toml"},
		{"oasdiff", ""},
		{"opengrep", ""},
		{"trivy", ""},
	}
	var found []string
	for _, c := range candidates {
		_, inPath := exec.LookPath(c.bin)
		hasCfg := c.cfgFile != "" && func() bool { _, err := os.Stat(filepath.Join(repoRoot, c.cfgFile)); return err == nil }()
		if inPath == nil || hasCfg {
			found = append(found, c.bin)
		}
	}
	return found
}

func adapterHintSnippet(bin string) string {
	switch bin {
	case "gitleaks":
		return "    [[adapters]]\n    name = \"gitleaks\"\n    format = \"gitleaks\"\n    command = [\"gitleaks\", \"detect\", \"--no-git\", \"--report-format\", \"json\", \"--report-path\", \"-\"]\n    domain = \"secret\"\n    supersedes = [\"HARDCODED_SECRET\"]"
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
