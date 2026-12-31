package main

import (
	"cmp"
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
	"github.com/seaG7/Loup/internal/review"
	"github.com/seaG7/Loup/internal/rules"
	"github.com/seaG7/Loup/internal/verify"
	"github.com/seaG7/Loup/internal/view"
	"github.com/seaG7/Loup/internal/worktree"
)

func cmdReview(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("review", flag.ContinueOnError)
	baseFlag := fs.String("base", "", "Base git ref")
	ciFlag := fs.Bool("ci", false, "Compare base..HEAD")
	budgetFlag := fs.Int("budget", defaultReviewBudgetTokens, "Max output token budget for text/markdown (0 = unlimited)")
	format := fs.String("format", "text", "Output format: text | agent | json | markdown")
	args = reorderFlags(args, map[string]bool{"base": true, "budget": true, "format": true})
	if code, ok := parseFlags(fs, args); !ok {
		return code
	}
	if err := validateFormat(*format, "text", "agent", "json", "markdown"); err != nil {
		fmt.Fprintf(os.Stderr, "loup review: %v\n", err)
		return model.ExitRuntimeError
	}

	repo, cfg, err := openRepoAndConfig(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "loup review: %v\n", err)
		return model.ExitRuntimeError
	}
	var changes []gitrepo.FileChange
	var diffBase, headRef, headSHA string
	var code int
	if fs.NArg() > 0 {
		changes, diffBase, headRef, headSHA, code = resolveExplicitRange(ctx, repo, fs.Arg(0))
	} else {
		changes, diffBase, headRef, headSHA, code = resolveDiffChanges(ctx, repo, cfg, *baseFlag, *ciFlag)
	}
	if code != -1 {
		return code
	}
	if len(changes) == 0 {
		if *format == "json" {
			if err := writeJSON(&review.Packet{Items: []review.Item{}}); err != nil {
				fmt.Fprintf(os.Stderr, "loup review: %v\n", err)
				return model.ExitRuntimeError
			}
			return model.ExitOK
		}
		fmt.Println("loup review: 0 files changed")
		return model.ExitOK
	}

	baseBundle := verify.LoadTrustedBaseBundle(ctx, repo, diffBase, cfg, astcore.NewParserWithRepo(repo.TopLevel))
	trustedCfg := baseBundle.Config
	effStage := verify.DetectStage(verify.Options{CI: *ciFlag, Config: trustedCfg})
	allKB := effStage == verify.StageMergeQueue || effStage == verify.StageRelease
	parser := baseBundle.Parser
	if parser == nil {
		parser = verify.LoadTrustedParser(ctx, repo, diffBase, astcore.NewParserWithRepo(repo.TopLevel))
	}
	var (
		files           []*astcore.FileFacts
		g               *graph.Graph
		workingFiles    []string
		factsCache      *graph.FactsCache
		baseFactsLookup func(path string, baseBytes []byte) *astcore.FileFacts
		kbNotes         []model.KBNote
		hotspotByFile   map[string]float64
	)
	if diffNeedsCodeGraph(changes, parser, trustedCfg, allKB, false, false) {
		kbCfg := cfg
		kbCfg.Docs.KBDirs = trustedCfg.Docs.KBDirs
		if headRef != "" {
			var revWG sync.WaitGroup
			revWG.Add(2)
			go func() {
				defer revWG.Done()
				files, g, workingFiles, factsCache = indexRepoFull(ctx, repo, parser, indexOpts{TrustedConfig: &trustedCfg, SkipJITWarm: true})
			}()
			go func() {
				defer revWG.Done()
				kbNotes, _ = indexDocsAtRef(ctx, repo, kbCfg, headRef)
			}()
			revWG.Wait()
		} else {
			files, g, workingFiles, factsCache = indexRepoFull(ctx, repo, parser, indexOpts{TrustedConfig: &trustedCfg, SkipJITWarm: true})
			kbNotes, _ = indexDocs(ctx, repo, kbCfg, workingFiles)
		}
		baseFactsLookup = buildBaseFactsLookupFromCache(factsCache)
		hotspotByFile = loadHotspotScoresForReview(ctx, repo, headSHA, files, g)
	}
	var customRules []model.RuleSpec
	if baseBundle.Loaded {
		customRules = baseBundle.CustomRules
	} else {
		customRules, _ = rules.LoadDir(repo.TopLevel)
	}

	vRep, vErr := verify.Run(ctx, repo, parser, changes, verify.Options{
		BaseRef:             diffBase,
		HeadRef:             headRef,
		CI:                  *ciFlag,
		AllKB:               allKB,
		CurrentSHA:          headSHA,
		Config:              trustedCfg,
		CustomRules:         customRules,
		Graph:               g,
		RepoFiles:           files,
		WorkingFiles:        workingFiles,
		KBNotes:             kbNotes,
		HotspotScoreByFile:  hotspotByFile,
		TrustedPolicyLoaded: true,
		TrustedParserLoaded: true,
		BaseFactsLookup:     baseFactsLookup,
		BaseBundle:          &baseBundle,
	})
	if vErr != nil {
		fmt.Fprintf(os.Stderr, "loup review: warning: verify: %v\n", vErr)
	}
	var wtCollisions []string
	// Auto-surface parallel worktree collisions in `loup review` (0ms on 1 worktree, bounded 300ms when >1!).
	if !*ciFlag && headRef == "" && vRep != nil && worktree.HasMultipleWorktreesFast(repo) {
		wtCtx, wtCancel := context.WithTimeout(ctx, 300*time.Millisecond)
		defaultBranch := repo.ResolveDefaultBranch(wtCtx, *baseFlag, cfg.Git.DefaultBranch)
		wtChangedExports := make(map[string]bool)
		for _, p := range vRep.ASTPairs {
			switch {
			case p.Base != nil && p.Head == nil && hasAnyExportedSym(p.Base):
				wtChangedExports[p.Path] = true
			case p.Base == nil && p.Head != nil && hasAnyExportedSym(p.Head):
				wtChangedExports[p.Path] = true
			case p.Base != nil && p.Head != nil && exportedSymbolsChanged(p.Base, p.Head):
				wtChangedExports[p.Path] = true
			}
		}
		if conflicts, wErr := worktree.CheckConflictsWithExports(wtCtx, repo, defaultBranch, changes, wtChangedExports, g, customRules); wErr == nil && len(conflicts) > 0 {
			for _, c := range conflicts {
				wtCollisions = append(wtCollisions, c.Message)
				fPath := ""
				if len(c.CurrentFiles) > 0 {
					fPath = c.CurrentFiles[0]
				}
				vRep.Findings = append(vRep.Findings, model.Finding{
					RuleID:       "WORKTREE:" + strings.ToUpper(c.Kind),
					Category:     "worktree-conflict",
					Severity:     model.SevAdvisory,
					AdvisoryOnly: true,
					File:         fPath,
					Line:         1,
					Message:      c.Message,
				})
				vRep.AdvisoryCount++
			}
		}
		wtCancel()
	}
	rework14d := computeChangedFiles14dRework(ctx, repo, changes)

	baseFacts := make(map[string]*astcore.FileFacts)
	headFacts := make(map[string]*astcore.FileFacts)
	if vRep != nil {
		// Mirror `loup ci` strictly: use rep.ASTPairs so excluded paths never diverge SurfaceDelta / HumanReviewTier.
		for _, pair := range vRep.ASTPairs {
			if pair.Base != nil {
				baseFacts[pair.Path] = pair.Base
			}
			if pair.Head != nil {
				headFacts[pair.Path] = pair.Head
			}
		}
	}
	// Backfill only when verify.Run failed (vRep == nil) so normal review matches loup ci 1:1.
	var missingSpecs []string
	var missingChanges []gitrepo.FileChange
	if vRep == nil {
		for _, ch := range changes {
			if _, ok := parser.Supports(ch.Path); !ok {
				continue
			}
			needBase := ch.Kind != gitrepo.ChangeAdded && !ch.Untracked && baseFacts[ch.Path] == nil
			needHead := ch.Kind != gitrepo.ChangeDeleted && headFacts[ch.Path] == nil
			if !needBase && !needHead {
				continue
			}
			missingChanges = append(missingChanges, ch)
			if needBase {
				missingSpecs = append(missingSpecs, diffBase+":"+filepath.ToSlash(cmp.Or(ch.OldPath, ch.Path)))
			}
			if needHead && headRef != "" {
				missingSpecs = append(missingSpecs, headRef+":"+filepath.ToSlash(ch.Path))
			}
		}
	}
	if len(missingChanges) > 0 {
		indexedByPath := make(map[string]*astcore.FileFacts, len(files))
		for _, f := range files {
			if f != nil {
				indexedByPath[f.Path] = f
			}
		}
		blobs, bErr := repo.BatchShowFiles(ctx, missingSpecs)
		if bErr != nil {
			blobs = nil
		}
		for _, ch := range missingChanges {
			if ch.Kind != gitrepo.ChangeAdded && !ch.Untracked && baseFacts[ch.Path] == nil {
				refPath := cmp.Or(ch.OldPath, ch.Path)
				spec := diffBase + ":" + filepath.ToSlash(refPath)
				var b []byte
				if blobs != nil {
					b = blobs[spec]
				} else {
					b, _ = repo.ShowFile(ctx, diffBase, refPath)
				}
				if len(b) > 0 {
					baseFacts[ch.Path], _ = parser.ParseFile(refPath, b)
				}
			}
			if ch.Kind != gitrepo.ChangeDeleted && headFacts[ch.Path] == nil {
				if headRef == "" {
					if cached, ok := indexedByPath[ch.Path]; ok {
						headFacts[ch.Path] = cached
					} else if b, rErr := repo.ReadWorkingFile(ch.Path); rErr == nil && len(b) > 0 {
						headFacts[ch.Path], _ = parser.ParseFile(ch.Path, b)
					}
				} else {
					spec := headRef + ":" + filepath.ToSlash(ch.Path)
					var b []byte
					if blobs != nil {
						b = blobs[spec]
					} else {
						b, _ = repo.ShowFile(ctx, headRef, ch.Path)
					}
					if len(b) > 0 {
						headFacts[ch.Path], _ = parser.ParseFile(ch.Path, b)
					}
				}
			}
		}
	}

	if err := buildAndPrintReviewPacketWithExtras(ctx, repo.TopLevel, changes, vRep, baseFacts, headFacts, diffBase, headRef, g, kbNotes, files, workingFiles, hotspotByFile, rework14d, wtCollisions, *budgetFlag, *format); err != nil {
		fmt.Fprintf(os.Stderr, "loup review: %v\n", err)
		return model.ExitRuntimeError
	}
	recordCmdUsageEvent(repo, cfg, "review")
	return model.ExitOK
}

// buildReviewPacket is the single shared packet constructor for `loup review`, `loup check --review`, and `loup ci`
// so SurfaceDelta, Risk, UntouchedCallers, and HumanReviewTier maintain 100% parity across local and CI runs.
func buildReviewPacketWithExtras(
	repoRoot string,
	changes []gitrepo.FileChange,
	vRep *verify.Report,
	baseFacts, headFacts map[string]*astcore.FileFacts,
	diffBase, headRef string,
	g *graph.Graph,
	kbNotes []model.KBNote,
	files []*astcore.FileFacts,
	workingFiles []string,
	hotspotByFile map[string]float64,
	rework14d, wtCollisions []string,
	includeMermaid bool,
) *review.Packet {
	if baseFacts == nil {
		baseFacts = make(map[string]*astcore.FileFacts)
	}
	if headFacts == nil {
		headFacts = make(map[string]*astcore.FileFacts)
	}
	var findings []model.Finding
	var risk model.RiskSummary
	var numStat map[string]int
	var baseRaw, headRaw map[string][]byte
	if vRep != nil {
		findings = vRep.Findings
		risk = vRep.Risk
		numStat = vRep.NumStatByFile
		baseRaw = vRep.BaseRawByPath
		headRaw = vRep.HeadRawByPath
		for _, pair := range vRep.ASTPairs {
			if pair.Base != nil && baseFacts[pair.Path] == nil {
				baseFacts[pair.Path] = pair.Base
			}
			if pair.Head != nil && headFacts[pair.Path] == nil {
				headFacts[pair.Path] = pair.Head
			}
		}
	}
	changedPaths := make([]string, 0, len(changes))
	for _, ch := range changes {
		changedPaths = append(changedPaths, ch.Path)
	}
	var diffMermaid string
	if includeMermaid && g != nil {
		diffMermaid = view.RenderDiff(g, view.DiffSummaryInput{
			BaseRef:      diffBase,
			HeadRef:      cmp.Or(headRef, "WORKING_TREE"),
			ChangedFiles: changedPaths,
			Format:       "mermaid",
		})
	}
	return review.BuildWithOptions(changes, baseFacts, headFacts, findings, g, review.BuildOptions{
		Codeowners:         gitrepo.LoadCodeowners(repoRoot),
		KBNotes:            kbNotes,
		RepoFiles:          files,
		WorkingFiles:       workingFiles,
		RepoRoot:           repoRoot,
		DiffMermaid:        diffMermaid,
		Risk:               risk,
		NumStatByFile:      numStat,
		BaseRawByPath:      baseRaw,
		HeadRawByPath:      headRaw,
		HotspotScoreByFile: hotspotByFile,
		ProjectMemory:      filterMemoryForPaths(repoRoot, changedPaths),
		Rework14dFiles:     rework14d,
		WorktreeCollisions: wtCollisions,
	})
}

func buildReviewPacket(
	repoRoot string,
	changes []gitrepo.FileChange,
	vRep *verify.Report,
	baseFacts, headFacts map[string]*astcore.FileFacts,
	diffBase, headRef string,
	g *graph.Graph,
	kbNotes []model.KBNote,
	files []*astcore.FileFacts,
	workingFiles []string,
	hotspotByFile map[string]float64,
	includeMermaid bool,
) *review.Packet {
	return buildReviewPacketWithExtras(repoRoot, changes, vRep, baseFacts, headFacts, diffBase, headRef, g, kbNotes, files, workingFiles, hotspotByFile, nil, nil, includeMermaid)
}

// buildAndPrintReviewPacket unifies `loup check --review` and `loup review` packet construction and rendering,
// reusing `vRep.NumStatByFile` (no redundant git diff --numstat!) and pre-computed `hotspotByFile`.
func buildAndPrintReviewPacket(
	ctx context.Context,
	repoRoot string,
	changes []gitrepo.FileChange,
	vRep *verify.Report,
	baseFacts, headFacts map[string]*astcore.FileFacts,
	diffBase, headRef string,
	g *graph.Graph,
	kbNotes []model.KBNote,
	files []*astcore.FileFacts,
	workingFiles []string,
	hotspotByFile map[string]float64,
	budgetTokens int,
	format string,
) error {
	var rework14d []string
	if r, rErr := gitrepo.Open(ctx, repoRoot); rErr == nil {
		rework14d = computeChangedFiles14dRework(ctx, r, changes)
	}
	var wtCollisions []string
	if vRep != nil {
		for _, f := range vRep.Findings {
			if strings.HasPrefix(f.RuleID, "WORKTREE:") {
				wtCollisions = append(wtCollisions, f.Message)
			}
		}
	}
	return buildAndPrintReviewPacketWithExtras(ctx, repoRoot, changes, vRep, baseFacts, headFacts, diffBase, headRef, g, kbNotes, files, workingFiles, hotspotByFile, rework14d, wtCollisions, budgetTokens, format)
}

func buildAndPrintReviewPacketWithExtras(
	_ context.Context,
	repoRoot string,
	changes []gitrepo.FileChange,
	vRep *verify.Report,
	baseFacts, headFacts map[string]*astcore.FileFacts,
	diffBase, headRef string,
	g *graph.Graph,
	kbNotes []model.KBNote,
	files []*astcore.FileFacts,
	workingFiles []string,
	hotspotByFile map[string]float64,
	rework14d, wtCollisions []string,
	budgetTokens int,
	format string,
) error {
	pkt := buildReviewPacketWithExtras(repoRoot, changes, vRep, baseFacts, headFacts, diffBase, headRef, g, kbNotes, files, workingFiles, hotspotByFile, rework14d, wtCollisions, format == "markdown")
	switch format {
	case "json":
		return writeJSON(pkt)
	case "agent":
		fmt.Print(pkt.FormatAgentWithBudget(budgetTokens))
	case "markdown":
		fmt.Print(pkt.FormatMarkdownWithBudget(budgetTokens))
	default:
		fmt.Print(pkt.FormatTextWithBudget(budgetTokens))
	}
	return nil
}

// computeChangedFiles14dRework identifies changed files touched >=3 times in the last 14 days (bounded <=300ms!).
func computeChangedFiles14dRework(ctx context.Context, repo *gitrepo.Repo, changes []gitrepo.FileChange) []string {
	if repo == nil || len(changes) == 0 {
		return nil
	}
	changedSet := make(map[string]bool, len(changes))
	for _, ch := range changes {
		changedSet[filepath.ToSlash(ch.Path)] = true
	}
	rCtx, cancel := context.WithTimeout(ctx, 300*time.Millisecond)
	defer cancel()
	out, err := gitrepo.NewCommand(rCtx, repo.TopLevel, "--no-optional-locks", "log", "--since=14.days.ago", "--name-only", "--pretty=format:", "--max-count=120").Output()
	if err != nil || len(out) == 0 {
		return nil
	}
	counts := make(map[string]int)
	for ln := range strings.SplitSeq(strings.ReplaceAll(string(out), "\r\n", "\n"), "\n") {
		p := filepath.ToSlash(strings.TrimSpace(ln))
		if p != "" && changedSet[p] {
			counts[p]++
		}
	}
	var hot []string
	for p, c := range counts {
		if c >= 3 {
			hot = append(hot, p)
		}
	}
	slices.Sort(hot)
	return hot
}
