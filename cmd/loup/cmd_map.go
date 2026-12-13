package main

import (
	"cmp"
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/seaG7/Loup/internal/analytics"
	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/mapgen"
	"github.com/seaG7/Loup/internal/model"
	"github.com/seaG7/Loup/internal/rules"
	"github.com/seaG7/Loup/internal/view"
)

func cmdView(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("view", flag.ContinueOnError)
	format := fs.String("format", "auto", "Output format: auto | ascii | mermaid")
	flowQuery := fs.String("flow", "", "Trace end-to-end execution flow for a route, file, symbol, or domain")
	diffMode := fs.Bool("diff", false, "Render compact diff & blast-radius architecture map (optional range arg)")
	// Partition flags before/after positional scope so `loup view internal/graph --format mermaid` works cleanly!
	var flagArgs, posArgs []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			posArgs = append(posArgs, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			flagArgs = append(flagArgs, a)
			if (a == "--format" || a == "-format" || a == "--flow" || a == "-flow") && i+1 < len(args) {
				i++
				flagArgs = append(flagArgs, args[i])
			}
		} else {
			posArgs = append(posArgs, a)
		}
	}
	if err := fs.Parse(flagArgs); err != nil {
		return model.ExitRuntimeError
	}
	posArgs = append(posArgs, fs.Args()...)
	if err := validateFormat(*format, "auto", "ascii", "mermaid"); err != nil {
		fmt.Fprintf(os.Stderr, "loup view: %v\n", err)
		return model.ExitRuntimeError
	}
	fmtMode := *format
	if fmtMode == "auto" {
		fmtMode = "ascii"
	}

	repo, cfg, err := openRepoAndConfig(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "loup view: %v\n", err)
		return model.ExitRuntimeError
	}
	parser := astcore.NewParserWithRepo(repo.TopLevel)
	files, g, _ := indexRepo(ctx, repo, parser)

	if *flowQuery != "" {
		fmt.Print(view.RenderFlow(g, *flowQuery, fmtMode))
		return model.ExitOK
	}

	if *diffMode {
		var changes []gitrepo.FileChange
		var baseRef, headRef string
		var code int
		if len(posArgs) > 0 {
			changes, baseRef, headRef, _, code = resolveExplicitRange(ctx, repo, posArgs[0])
		} else {
			changes, baseRef, headRef, _, code = resolveDiffChanges(ctx, repo, cfg, "", false)
		}
		if code != -1 {
			return code
		}
		changedFiles := make([]string, 0, len(changes))
		changedSet := make(map[string]bool, len(changes))
		for _, ch := range changes {
			changedFiles = append(changedFiles, ch.Path)
			changedSet[ch.Path] = true
		}
		var hiddenCC [][2]string
		if ent, eErr := analytics.ComputeStructuralEntropy(ctx, repo.TopLevel, files, g, analytics.DefaultCoChangeOptions()); eErr == nil && ent != nil {
			for _, cc := range ent.HiddenCoChanges {
				if changedSet[cc.FileA] || changedSet[cc.FileB] {
					hiddenCC = append(hiddenCC, [2]string{cc.FileA, cc.FileB})
				}
			}
		}
		fmt.Print(view.RenderDiff(g, view.DiffSummaryInput{
			BaseRef:         baseRef,
			HeadRef:         headRef,
			ChangedFiles:    changedFiles,
			HiddenCoChanges: hiddenCC,
			Format:          fmtMode,
		}))
		return model.ExitOK
	}

	scope := ""
	if len(posArgs) > 0 {
		scope = posArgs[0]
	}
	fmt.Print(view.Render(g, view.Options{
		Scope:    scope,
		Format:   fmtMode,
		MaxNodes: cfg.View.MaxNodes,
		MaxEdges: cfg.View.MaxEdges,
	}))
	return model.ExitOK
}

// cmdMap generates the self-contained, zero-CDN, file://-safe interactive Architecture Map (`map.html`).
func cmdMap(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("map", flag.ContinueOnError)
	outFlag := fs.String("out", "", "Output HTML path (defaults to <git-dir>/loup/map.html)")
	diffFlag := fs.String("diff", "", "Highlight diff & blast radius (e.g. 'working' or 'HEAD~1..HEAD')")
	scopeFlag := fs.String("scope", "", "Focus map on a single domain and its 1-hop neighbors")
	maxDomains := fs.Int("max-domains", 40, "Max domain cards before collapsing tail into other (+N)")
	openFlag := fs.Bool("open", false, "Open generated map.html in default browser")
	if err := fs.Parse(args); err != nil {
		return model.ExitRuntimeError
	}

	repo, cfg, err := openRepoAndConfig(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "loup map: %v\n", err)
		return model.ExitRuntimeError
	}

	parser := astcore.NewParserWithRepo(repo.TopLevel)
	files, g, workingFiles := indexRepo(ctx, repo, parser)
	notes, sections := indexDocs(ctx, repo, cfg, workingFiles)
	if g != nil {
		g.AttachDocs(sections, notes)
	}
	activeRules, _ := rules.LoadDir(repo.TopLevel)
	co := gitrepo.LoadCodeowners(repo.TopLevel)

	// Optional diff & signature delta signals (also computed for dirty working tree when --diff is omitted!)
	var changedFiles []string
	sigDeltas := make(map[string][]string)
	collectDiffSignals := func(changes []gitrepo.FileChange, baseRef, headRef string) {
		for _, ch := range changes {
			changedFiles = append(changedFiles, ch.Path)
			if ch.Kind == gitrepo.ChangeDeleted {
				continue
			}
			if _, ok := parser.Supports(ch.Path); !ok {
				continue
			}
			var baseBytes, headBytes []byte
			if ch.Kind != gitrepo.ChangeAdded && !ch.Untracked && baseRef != "" {
				baseBytes, _ = repo.ShowFile(ctx, baseRef, cmp.Or(ch.OldPath, ch.Path))
			}
			if headRef == "" {
				headBytes, _ = repo.ReadWorkingFile(ch.Path)
			} else {
				headBytes, _ = repo.ShowFile(ctx, headRef, ch.Path)
			}
			if len(baseBytes) > 0 && len(headBytes) > 0 {
				bf, _ := parser.ParseFile(cmp.Or(ch.OldPath, ch.Path), baseBytes)
				hf, _ := parser.ParseFile(ch.Path, headBytes)
				if deltas := diffExportedSignatures(bf, hf); len(deltas) > 0 {
					sigDeltas[ch.Path] = deltas
				}
			}
		}
	}
	if *diffFlag != "" {
		var changes []gitrepo.FileChange
		var baseRef, headRef string
		var code int
		if strings.EqualFold(*diffFlag, "working") || strings.EqualFold(*diffFlag, "dirty") {
			changes, baseRef, headRef, _, code = resolveDiffChanges(ctx, repo, cfg, "", false)
		} else {
			changes, baseRef, headRef, _, code = resolveExplicitRange(ctx, repo, *diffFlag)
		}
		if code != -1 {
			return code
		}
		collectDiffSignals(changes, baseRef, headRef)
	} else {
		if dirty, dErr := repo.DiffWorkingTree(ctx, "HEAD"); dErr == nil && len(dirty) > 0 {
			collectDiffSignals(dirty, "HEAD", "")
		}
	}

	// Best-effort 14d rework & hidden co-change arcs for Health & Hotspots lens
	reworkByDom := make(map[string]float64)
	if surv, sErr := analytics.ComputeCodeSurvival(ctx, repo.TopLevel, 90, 10); sErr == nil && surv != nil {
		for _, m := range surv.Modules {
			reworkByDom[m.Domain] = m.ReworkRate
		}
	}
	var coArcs []mapgen.CoChangeArc
	if ent, eErr := analytics.ComputeStructuralEntropy(ctx, repo.TopLevel, files, g, analytics.DefaultCoChangeOptions()); eErr == nil && ent != nil {
		for _, cc := range ent.HiddenCoChanges[:min(len(ent.HiddenCoChanges), 16)] {
			da, db := graph.InferDomain(cc.FileA), graph.InferDomain(cc.FileB)
			if da != db {
				coArcs = append(coArcs, mapgen.CoChangeArc{
					FromDomain: da,
					ToDomain:   db,
					FileA:      cc.FileA,
					FileB:      cc.FileB,
					Prob:       cc.ConditionalP,
					Lift:       cc.Lift,
				})
			}
		}
	}

	ir := mapgen.BuildIR(mapgen.Input{
		RepoName:       filepath.Base(repo.TopLevel),
		Scope:          *scopeFlag,
		MaxDomains:     *maxDomains,
		Graph:          g,
		Files:          files,
		Notes:          notes,
		Rules:          activeRules,
		Config:         cfg,
		Codeowners:     co,
		ChangedFiles:   changedFiles,
		SigDeltas:      sigDeltas,
		ReworkByDomain: reworkByDom,
		HiddenCoChange: coArcs,
	})

	outPath := strings.TrimSpace(*outFlag)
	if outPath == "" {
		outPath = filepath.Join(repo.CacheDir(), "map.html")
	}
	if err := mapgen.WriteFile(outPath, ir); err != nil {
		fmt.Fprintf(os.Stderr, "loup map: %v\n", err)
		return model.ExitRuntimeError
	}

	totalNodes := len(ir.Nodes) + len(ir.CompositionRoots) + len(ir.SharedFoundations)
	fmt.Printf("loup map: wrote interactive offline map -> %s (%d domains, %d primary edges, %d cycles)\n",
		outPath, totalNodes, len(ir.Edges), len(ir.Cycles))
	if *openFlag {
		if abs, aErr := filepath.Abs(outPath); aErr == nil {
			openBrowser(abs)
		} else {
			openBrowser(outPath)
		}
	}
	return model.ExitOK
}

// diffExportedSignatures cancels identical signatures in multisets per Kind:Name so multi-class/multi-impl
// methods sharing a name never produce bogus deltas!
func diffExportedSignatures(bf, hf *astcore.FileFacts) []string {
	if bf == nil || hf == nil {
		return nil
	}
	baseByKey := make(map[string]map[string]int)
	for _, s := range bf.Symbols {
		if !s.Exported {
			continue
		}
		k := s.Kind + ":" + s.Name
		if baseByKey[k] == nil {
			baseByKey[k] = make(map[string]int)
		}
		baseByKey[k][s.Signature]++
	}
	headByKey := make(map[string]map[string]int)
	for _, s := range hf.Symbols {
		if !s.Exported {
			continue
		}
		k := s.Kind + ":" + s.Name
		if headByKey[k] == nil {
			headByKey[k] = make(map[string]int)
		}
		headByKey[k][s.Signature]++
	}
	var out []string
	for k, bCounts := range baseByKey {
		hCounts := headByKey[k]
		if len(hCounts) == 0 {
			continue
		}
		var remB, remH []string
		for sig, bc := range bCounts {
			hc := hCounts[sig]
			for range max(0, bc-hc) {
				remB = append(remB, sig)
			}
		}
		for sig, hc := range hCounts {
			bc := bCounts[sig]
			for range max(0, hc-bc) {
				remH = append(remH, sig)
			}
		}
		for i := 0; i < min(len(remB), len(remH)); i++ {
			out = append(out, fmt.Sprintf("%s -> %s", remB[i], remH[i]))
		}
	}
	return out
}
