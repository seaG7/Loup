package main

import (
	"cmp"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/seaG7/Loup/internal/analytics"
	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/docs"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
	"github.com/seaG7/Loup/internal/rules"
	"github.com/seaG7/Loup/internal/view"
)

func cmdDocs(ctx context.Context, args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: loup docs <update [--out <dir>]|show [map|overview|arch|data|metrics]|audit [--format text|json] [--strict]|check>")
		return model.ExitRuntimeError
	}
	sub := args[0]
	if sub == "sync" {
		sub = "update"
	}
	switch sub {
	case "update", "check", "show", "audit":
	default:
		fmt.Fprintln(os.Stderr, "usage: loup docs <update [--out <dir>]|show [map|overview|arch|data|metrics]|audit [--format text|json] [--strict]|check>")
		return model.ExitRuntimeError
	}

	// Zero-write Day-0 wedge: `loup docs audit` works even WITHOUT `loup init` or a git repo and writes 0 bytes!
	if sub == "audit" {
		return cmdDocsAudit(ctx, args[1:])
	}

	repo, cfg, err := openRepoAndConfig(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "loup docs: %v\n", err)
		return model.ExitRuntimeError
	}
	files, g, workingFiles := indexRepo(ctx, repo, astcore.NewParserWithRepo(repo.TopLevel))

	outMode := docs.ResolveOutputMode(repo.TopLevel, cfg)
	if sub == "show" {
		which := "map"
		if len(args) > 1 {
			which = strings.ToLower(strings.TrimSpace(args[1]))
		}
		fileName := ""
		switch which {
		case "map", "repo_map", "repo-map":
			fileName = "REPO_MAP.md"
		case "overview":
			fileName = "OVERVIEW.md"
		case "arch", "architecture":
			fileName = "ARCHITECTURE.md"
		case "data":
			fileName = "DATA.md"
		case "metrics":
			fileName = "METRICS.md"
		default:
			fmt.Fprintf(os.Stderr, "loup docs show: unknown doc %q (expected map | overview | arch | data | metrics)\n", which)
			return model.ExitRuntimeError
		}
		// Render ONLY the single requested doc from already-indexed AST graph (skips Mermaid & unused docs!)
		var co *gitrepo.Codeowners
		if fileName == "OVERVIEW.md" {
			co = gitrepo.LoadCodeowners(repo.TopLevel)
		}
		var mermaidDiagram string
		if fileName == "ARCHITECTURE.md" {
			mermaidDiagram = view.Render(g, view.Options{Format: "mermaid", MaxNodes: cfg.View.MaxNodes, MaxEdges: cfg.View.MaxEdges})
		}
		enrich := buildDocsEnrichment(ctx, repo, cfg, files, workingFiles, g, fileName == "METRICS.md")
		rendered := docs.RenderSingleDoc(fileName, repo.TopLevel, cfg, g, files, co, mermaidDiagram, enrich)
		if strings.TrimSpace(rendered) != "" {
			fmt.Print(rendered)
			return model.ExitOK
		}
		fmt.Fprintf(os.Stderr, "loup docs show: %s not available (analytics may be disabled)\n", fileName)
		return model.ExitOK
	}

	co := gitrepo.LoadCodeowners(repo.TopLevel)
	mermaidDiagram := view.Render(g, view.Options{
		Format:   "mermaid",
		MaxNodes: cfg.View.MaxNodes,
		MaxEdges: cfg.View.MaxEdges,
	})
	enrich := buildDocsEnrichment(ctx, repo, cfg, files, workingFiles, g, sub == "update")

	if sub == "check" {
		if outMode != "committed" {
			activeRules, _ := rules.LoadDir(repo.TopLevel)
			rep := docs.AuditContextFiles(repo.TopLevel, g, activeRules)
			fmt.Printf("loup docs check: PASS (%s mode — zero committed derived docs; AGENTS/CLAUDE audit: %d issue(s))\n", outMode, len(rep.Issues))
			return model.ExitOK
		}
		stale := docs.CheckFreshnessWithEnrichment(repo.TopLevel, cfg, g, files, co, mermaidDiagram, enrich)
		if len(stale) == 0 {
			fmt.Println("loup docs check: PASS (all auto-generated docs are up to date)")
			return model.ExitOK
		}
		fmt.Printf("loup docs check: %d stale auto-generated doc(s):\n", len(stale))
		for _, s := range stale {
			fmt.Printf("  - %s\n", s)
		}
		fmt.Println("Run `loup docs update` to refresh them deterministically.")
		return model.ExitBlocker
	}

	fs := flag.NewFlagSet("docs update", flag.ContinueOnError)
	outFlag := fs.String("out", "", "Write generated docs to a specific output directory (zero git churn)")
	if err := fs.Parse(args[1:]); err != nil {
		return model.ExitRuntimeError
	}

	var res *docs.UpdateResult
	if *outFlag != "" {
		res, err = docs.UpdateToDir(*outFlag, repo.TopLevel, cfg, g, files, co, mermaidDiagram, enrich)
	} else if outMode != "committed" {
		ephemDir := filepath.Join(repo.CacheDir(), "docs")
		res, err = docs.UpdateToDir(ephemDir, repo.TopLevel, cfg, g, files, co, mermaidDiagram, enrich)
	} else {
		if strings.TrimSpace(cfg.Docs.OutputMode) == "" {
			fmt.Fprintln(os.Stderr, "loup docs: existing tracked docs detected (implicit committed mode); set `output_mode = \"ephemeral\"` in [docs] of loup.toml for zero git churn.")
		}
		res, err = docs.UpdateAllWithEnrichment(repo.TopLevel, cfg, g, files, co, mermaidDiagram, enrich)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "loup docs update: %v\n", err)
		return model.ExitRuntimeError
	}
	fmt.Printf("loup docs update (%s): wrote %d file(s) (AI context: ~%d tok, %d exports, %d routes)\n",
		cmp.Or(*outFlag, outMode), len(res.FilesWritten), res.AIContextTokens, res.TotalExports, res.TotalRoutes)
	for _, f := range res.FilesWritten {
		fmt.Printf("  - %s\n", f)
	}
	return model.ExitOK
}

func buildDocsEnrichment(ctx context.Context, repo *gitrepo.Repo, cfg config.Config, files []*astcore.FileFacts, workingFiles []string, g *graph.Graph, includeMetrics bool) docs.DocsEnrichment {
	kbNotes, _ := indexDocs(ctx, repo, cfg, workingFiles)
	enrich := docs.DocsEnrichment{
		Commands: discoverRepoCommands(repo.TopLevel),
		KBNotes:  kbNotes,
	}
	activeRules, err := rules.LoadDir(repo.TopLevel)
	var customIDs []string
	if err == nil {
		for _, r := range activeRules {
			customIDs = append(customIDs, r.ID)
			enrich.ActiveRules = append(enrich.ActiveRules, fmt.Sprintf("`%s` (%s, %s)", r.ID, r.Kind, r.Severity))
		}
		slices.Sort(enrich.ActiveRules)
	}

	if !includeMetrics {
		// In `loup docs check`, skip expensive wall-clock git-history analytics (volatile hotspots are stripped in CheckFreshness!).
		return enrich
	}

	headSHA, _ := repo.HeadSHA(ctx)
	surv, _ := analytics.ComputeCodeSurvivalCachedWithGraph(ctx, repo.TopLevel, repo.CacheDir(), headSHA, 104, 50, g)
	ent, _ := analytics.ComputeStructuralEntropyCached(ctx, repo.TopLevel, repo.CacheDir(), headSHA, files, g, analytics.DefaultCoChangeOptions())

	if surv != nil && !surv.InsufficientHistory {
		for _, m := range surv.Modules {
			if m.ReworkRate >= 0.25 && len(enrich.Hotspots) < 3 {
				enrich.Hotspots = append(enrich.Hotspots, fmt.Sprintf("rework `%s`: %.0f%% rewritten within 14d", m.Domain, m.ReworkRate*100))
			}
		}
	}
	if ent != nil {
		for _, cc := range ent.HiddenCoChanges {
			if len(enrich.Hotspots) >= 5 {
				break
			}
			enrich.Hotspots = append(enrich.Hotspots, fmt.Sprintf("co-change `%s` <-> `%s` (P=%.0f%%, lift=%.1fx)", cc.FileA, cc.FileB, cc.ConditionalP*100, cc.Lift))
		}
	}

	if cfg.Analytics.Enabled {
		events, _ := loadRepoRunEvents(repo)
		runM := analytics.AggregateRuns(events, customIDs, time.Now().UTC())
		trace := analytics.LoadHookTrace(sharedRunsDir(repo), time.Time{})
		gain := analytics.BuildGainSummaryWithTrace(events, trace, 0)
		hotspots := analytics.ComputeHotspotsCachedWithGraph(ctx, repo.TopLevel, repo.CacheDir(), headSHA, files, g)
		knowledge := analytics.ComputeKnowledgeDistributionCachedWithGraph(ctx, repo.TopLevel, repo.CacheDir(), headSHA, hotspots, g)
		fullRep := &analytics.FullReport{
			RepoName:  filepath.Base(repo.TopLevel),
			Survival:  surv,
			Entropy:   ent,
			Hotspots:  hotspots,
			Knowledge: knowledge,
			Runs:      runM,
			Gain:      &gain,
			HookTrace: &trace,
		}
		enrich.MetricsMarkdown = fullRep.RenderMarkdown()
	}
	return enrich
}

func discoverRepoCommands(repoRoot string) []string {
	var cmds []string
	if _, err := os.Stat(filepath.Join(repoRoot, "go.mod")); err == nil {
		cmds = append(cmds, "go test ./...", "go vet ./...")
	}
	if raw, err := os.ReadFile(filepath.Join(repoRoot, "package.json")); err == nil {
		var pkg struct {
			Scripts map[string]string `json:"scripts"`
		}
		if json.Unmarshal(raw, &pkg) == nil {
			for _, name := range []string{"test", "lint", "typecheck", "build"} {
				if _, ok := pkg.Scripts[name]; ok {
					cmds = append(cmds, "npm run "+name)
				}
			}
		}
	}
	if _, err := os.Stat(filepath.Join(repoRoot, "Cargo.toml")); err == nil {
		cmds = append(cmds, "cargo test", "cargo clippy")
	}
	if _, err := os.Stat(filepath.Join(repoRoot, "pyproject.toml")); err == nil {
		cmds = append(cmds, "pytest")
	}
	return cmds
}
