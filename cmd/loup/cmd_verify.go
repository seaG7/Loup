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
	"time"

	"github.com/seaG7/Loup/internal/analytics"
	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/docindex"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/hooks"
	"github.com/seaG7/Loup/internal/model"
	"github.com/seaG7/Loup/internal/review"
	"github.com/seaG7/Loup/internal/rules"
	"github.com/seaG7/Loup/internal/verify"
	"github.com/seaG7/Loup/internal/view"
	"github.com/seaG7/Loup/internal/worktree"
)

func cmdCheck(ctx context.Context, args []string) int {
	cmdStart := time.Now()
	if len(args) > 0 {
		switch args[0] {
		case "baseline":
			return cmdBaseline(ctx, args[1:])
		case "rule":
			return cmdRule(ctx, args[1:])
		}
	}
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	baseFlag := fs.String("base", "", "Base git ref (default: auto-resolved)")
	ciFlag := fs.Bool("ci", false, "Compare base..HEAD instead of working tree")
	stageFlag := fs.String("stage", "", "Override verification stage: local | pr | merge_queue | release")
	modeFlag := fs.String("mode", "", "Override verification mode: fast | balanced | strict")
	fastFlag := fs.Bool("fast", false, "Shorthand for --mode fast")
	historyN := fs.Int("history", 0, "Audit last N first-parent commits")
	checkWT := fs.Bool("worktrees", false, "Also detect semantic conflicts across parallel git worktrees")
	fixFlag := fs.Bool("fix", false, "Apply safe deterministic autofixes from BaseRef structural rules (local working tree only)")
	fixTestsFlag := fs.Bool("fix-tests", false, "Allow --fix to modify test files (default: denied)")
	fixExternalFlag := fs.Bool("fix-external", false, "Allow --fix to apply single-file external SARIF fixes[] (local working tree only)")
	dryRunFlag := fs.Bool("dry-run", false, "Preview --fix edits without modifying files on disk")
	var ingestFlags stringSliceFlag
	fs.Var(&ingestFlags, "ingest", "Ingest external scanner report (<format>:<path> or <path>, repeatable)")
	ingestScope := fs.String("ingest-scope", "diff", "External finding scope: diff | file | repo")
	adaptersFlag := fs.Bool("adapters", false, "Execute BaseRef-trusted [[adapters]] commands (opt-in; also via LOUP_ALLOW_ADAPTERS=1)")
	reviewFlag := fs.Bool("review", false, "Also render the deterministic commit review packet in one pass")
	advisoriesFlag := fs.Bool("advisories", false, "Expand full advisory list instead of 1-line rollup")
	explainFlag := fs.Bool("explain", false, "Print deterministic verification decision trace (stage, profile, risk, baseline, superseding)")
	uncommittedFlag := fs.Bool("uncommitted", false, "Check only uncommitted working-tree changes vs HEAD (skip committed branch history)")
	stagedFlag := fs.Bool("staged", false, "Check only staged Git index changes vs HEAD (ideal for pre-commit hooks)")
	record := fs.Bool("record", false, "Explicitly record telemetry (enabled by default when analytics.enabled = true)")
	noRecord := fs.Bool("no-record", false, "Disable local runs.jsonl telemetry for this invocation")
	format := fs.String("format", "text", "Output format: text | agent | json | sarif | gitlab-codequality | github-review | markdown")
	eventFlag := fs.String("event", "", "Override GitHub review event (COMMENT | REQUEST_CHANGES | APPROVE) when --format github-review")
	args = reorderFlags(args, map[string]bool{
		"base": true, "stage": true, "mode": true, "history": true, "format": true, "event": true, "ingest": true, "ingest-scope": true,
	})
	if code, ok := parseFlags(fs, args); !ok {
		return code
	}
	if *fastFlag {
		*modeFlag = "fast"
	}
	if *reviewFlag {
		if err := validateFormat(*format, "text", "json", "markdown"); err != nil {
			fmt.Fprintf(os.Stderr, "loup check --review: %v\n", err)
			return model.ExitRuntimeError
		}
	} else if err := validateFormat(*format, "text", "agent", "json", "sarif", "gitlab-codequality", "github-review"); err != nil {
		fmt.Fprintf(os.Stderr, "loup check: %v\n", err)
		return model.ExitRuntimeError
	}
	if ev := strings.ToUpper(strings.TrimSpace(*eventFlag)); ev != "" && ev != "COMMENT" && ev != "REQUEST_CHANGES" && ev != "APPROVE" {
		fmt.Fprintf(os.Stderr, "loup check: invalid --event %q (allowed: COMMENT, REQUEST_CHANGES, APPROVE)\n", *eventFlag)
		return model.ExitRuntimeError
	}
	if (*fixFlag || *fixExternalFlag) && (*ciFlag || *stagedFlag || fs.NArg() > 0) {
		fmt.Fprintln(os.Stderr, "loup check --fix: refused in --ci, --staged, or commit-range mode (local working tree only)")
		return model.ExitRuntimeError
	}

	repo, cfg, err := openRepoAndConfig(ctx)
	if err != nil {
		rangeArg := ""
		if fs.NArg() > 0 {
			rangeArg = fs.Arg(0)
		}
		baseForFallback := *baseFlag
		if *uncommittedFlag || *stagedFlag {
			baseForFallback = "HEAD"
		}
		if code, handled := checkConfigParseTamperFallback(ctx, baseForFallback, *ciFlag, rangeArg, *format); handled {
			return code
		}
		fmt.Fprintf(os.Stderr, "loup check: %v\n", err)
		return model.ExitRuntimeError
	}

	parser := astcore.NewParserWithRepo(repo.TopLevel)
	if *historyN > 0 {
		customRules, err := rules.LoadDir(repo.TopLevel)
		if err != nil {
			fmt.Fprintf(os.Stderr, "loup check: %v\n", err)
			return model.ExitRuntimeError
		}
		return runHistoryAudit(ctx, repo, cfg, parser, customRules, *historyN)
	}

	var changes []gitrepo.FileChange
	var diffBase, headRef, headSHA string
	var code int
	if fs.NArg() > 0 {
		changes, diffBase, headRef, headSHA, code = resolveExplicitRange(ctx, repo, fs.Arg(0))
	} else if *stagedFlag {
		headSHA, _ = repo.HeadSHA(ctx)
		diffBase = "HEAD"
		if headSHA == "" {
			diffBase = gitrepo.EmptyTreeSHA
		}
		var sErr error
		changes, sErr = repo.DiffStaged(ctx, diffBase)
		if sErr != nil {
			fmt.Fprintf(os.Stderr, "loup check --staged: %v\n", sErr)
			return model.ExitRuntimeError
		}
		code = -1
	} else if *uncommittedFlag {
		changes, diffBase, headRef, headSHA, code = resolveDiffChanges(ctx, repo, cfg, "HEAD", false)
	} else {
		changes, diffBase, headRef, headSHA, code = resolveDiffChanges(ctx, repo, cfg, *baseFlag, *ciFlag)
	}
	if code != -1 {
		return code
	}

	// SECURITY P0: Load BaseRef-trusted policy ONCE and check RULE_TAMPERING_IN_CODE_COMMIT BEFORE working-tree rules!
	var trustedCheckCfg config.Config
	trustedLoaded := false
	if len(changes) > 0 {
		trustedCheckCfg = verify.LoadTrustedPolicyConfig(ctx, repo, diffBase, cfg)
		trustedLoaded = true
		trustedPre := trustedCheckCfg
		if tamp := verify.CheckRuleTamperingInRepo(ctx, repo, changes, diffBase, headRef, *stagedFlag, trustedPre.Verify.BaselinePath); len(tamp) > 0 {
			tampRep := &verify.Report{
				BaseRef:      diffBase,
				HeadRef:      cmp.Or(headRef, "WORKING_TREE"),
				FilesChecked: len(changes),
				Findings:     tamp,
				BlockerCount: len(tamp),
				ExitCode:     model.ExitBlocker,
			}
			if !*noRecord {
				src := "check"
				if *ciFlag {
					src = "ci"
				}
				recordVerifyTelemetry(repo, cfg, src, headSHA, nil, tampRep, changes, nil, 0, 0, *record)
			}
			if err := renderReportWithOpts(tampRep, *format, *advisoriesFlag); err != nil {
				fmt.Fprintf(os.Stderr, "loup check: %v\n", err)
				return model.ExitRuntimeError
			}
			return model.ExitBlocker
		}
	}

	customRules, err := rules.LoadDir(repo.TopLevel)
	if err != nil {
		fmt.Fprintf(os.Stderr, "loup check: %v\n", err)
		return model.ExitRuntimeError
	}
	repoWideIngest := len(ingestFlags) > 0 && strings.EqualFold(strings.TrimSpace(*ingestScope), "repo")
	if len(changes) == 0 && !repoWideIngest {
		// Record 0-change runs ONLY on explicit --record (never auto-inflate FirstGreenRate or break fail streaks on clean trees!).
		if *record && !*noRecord && cfg.Analytics.Enabled {
			src := "check"
			if *ciFlag {
				src = "ci"
			}
			if wErr := analytics.AppendRunEvent(sharedRunsDir(repo), model.CommitRunEvent{
				SchemaVersion: 1,
				Timestamp:     time.Now().UTC(),
				Branch:        resolveTelemetryBranch(repo),
				CommitSHA:     headSHA,
				Passed:        true,
				Source:        src,
			}); wErr != nil {
				fmt.Fprintf(os.Stderr, "loup check --record: %v\n", wErr)
			}
		}
		if *format == "text" {
			fmt.Println("loup check: PASS (0 files changed)")
		} else if err := renderReport(&verify.Report{BaseRef: diffBase, HeadRef: cmp.Or(headRef, "WORKING_TREE")}, *format); err != nil {
			fmt.Fprintf(os.Stderr, "loup check: %v\n", err)
			return model.ExitRuntimeError
		}
		return model.ExitOK
	}

	var baseBundle verify.BasePolicyBundle
	if trustedLoaded {
		baseBundle = verify.LoadTrustedBaseBundleWithConfig(ctx, repo, diffBase, trustedCheckCfg, parser)
	} else {
		baseBundle = verify.LoadTrustedBaseBundle(ctx, repo, diffBase, cfg, parser)
		trustedCheckCfg = baseBundle.Config
	}
	if baseBundle.Parser != nil {
		parser = baseBundle.Parser
	} else {
		parser = verify.LoadTrustedParser(ctx, repo, diffBase, parser)
	}
	effStage := verify.DetectStage(verify.Options{CI: *ciFlag, Stage: *stageFlag, Config: trustedCheckCfg})
	allKB := effStage == verify.StageMergeQueue || effStage == verify.StageRelease
	var (
		files           []*astcore.FileFacts
		g               *graph.Graph
		workingFiles    []string
		factsCache      *graph.FactsCache
		baseFactsLookup func(path string, baseBytes []byte) *astcore.FileFacts
		kbNotes         []model.KBNote
		hotspotByFile   map[string]float64
	)
	if diffNeedsCodeGraph(changes, parser, trustedCheckCfg, allKB, *checkWT, repoWideIngest) {
		files, g, workingFiles, factsCache = indexRepoFull(ctx, repo, parser, indexOpts{
			TrustedConfig: &trustedCheckCfg,
			StagedOnly:    *stagedFlag,
			SkipJITWarm:   *ciFlag || *noRecord,
		})
		baseFactsLookup = buildBaseFactsLookupFromCache(factsCache)
		kbCfg := cfg
		kbCfg.Docs.KBDirs = trustedCheckCfg.Docs.KBDirs
		if *stagedFlag {
			kbNotes, _ = indexDocsAtRef(ctx, repo, kbCfg, ":0")
		} else if headRef == "" {
			kbNotes, _ = indexDocs(ctx, repo, kbCfg, workingFiles)
		} else {
			kbNotes, _ = indexDocsAtRef(ctx, repo, kbCfg, headRef)
		}
		if *reviewFlag {
			hotspotByFile = loadHotspotScoresForReview(ctx, repo, headSHA, files, g)
		}
	}
	ingestedFindings, ingErr := loadIngestedFindings(ingestFlags, repo.TopLevel)
	if ingErr != nil {
		fmt.Fprintf(os.Stderr, "loup check: %v\n", ingErr)
		return model.ExitRuntimeError
	}
	adapterFindings, supersededRules, _ := runTrustedAdapters(ctx, repo, trustedCheckCfg, changes, diffBase, headRef, *adaptersFlag, *stagedFlag)
	extFindings := append(slices.Clone(ingestedFindings), adapterFindings...)
	verifyStart := time.Now()
	rep, err := verify.Run(ctx, repo, parser, changes, verify.Options{
		BaseRef:             diffBase,
		HeadRef:             headRef,
		StagedOnly:          *stagedFlag,
		CI:                  *ciFlag,
		Stage:               *stageFlag,
		Mode:                *modeFlag,
		AllKB:               allKB,
		CurrentSHA:          headSHA,
		Config:              trustedCheckCfg,
		CustomRules:         customRules,
		Graph:               g,
		RepoFiles:           files,
		WorkingFiles:        workingFiles,
		KBNotes:             kbNotes,
		HotspotScoreByFile:  hotspotByFile,
		TrustedPolicyLoaded: true,
		TrustedParserLoaded: true,
		ExternalFindings:    extFindings,
		SupersededRules:     supersededRules,
		IngestScope:         *ingestScope,
		BaseFactsLookup:     baseFactsLookup,
		BaseBundle:          &baseBundle,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "loup check: %v\n", err)
		return model.ExitRuntimeError
	}
	verifyDurMs := max(1, int(time.Since(verifyStart).Milliseconds()))
	// Persist newly parsed `oid:` Base FileFacts strictly AFTER verify.Run completes (zero race,
	// skipped on --no-record / --ci / --staged!) so repeat `loup check --base HEAD~1` gets 100% Base hits.
	if factsCache != nil && len(rep.ParsedBaseFacts) > 0 && len(rep.ParsedBaseFacts) <= 64 && !*noRecord && !*ciFlag && !*stagedFlag {
		_ = factsCache.AppendDelta(repo.CacheDir(), rep.ParsedBaseFacts)
	}

	if *checkWT {
		defaultBranch := repo.ResolveDefaultBranch(ctx, *baseFlag, cfg.Git.DefaultBranch)
		wtChangedExports := make(map[string]bool)
		for _, p := range rep.ASTPairs {
			switch {
			case p.Base != nil && p.Head == nil && hasAnyExportedSym(p.Base):
				wtChangedExports[p.Path] = true
			case p.Base == nil && p.Head != nil && hasAnyExportedSym(p.Head):
				wtChangedExports[p.Path] = true
			case p.Base != nil && p.Head != nil && exportedSymbolsChanged(p.Base, p.Head):
				wtChangedExports[p.Path] = true
			}
		}
		var trustedWTRules []model.RuleSpec
		if baseBundle.Loaded && baseBundle.BaseRef == diffBase {
			trustedWTRules = baseBundle.CustomRules
		} else {
			trustedWTRules = verify.LoadTrustedCustomRules(ctx, repo, diffBase, customRules)
		}
		conflicts, wtErr := worktree.CheckConflictsWithExports(ctx, repo, defaultBranch, changes, wtChangedExports, g, trustedWTRules)
		if wtErr != nil {
			fmt.Fprintf(os.Stderr, "loup check --worktrees: warning: %v\n", wtErr)
		} else if len(conflicts) > 0 {
			var wtFindings []model.Finding
			for _, c := range conflicts {
				sev := model.SevAdvisory
				if c.Severity == "blocker" {
					sev = model.SevBlocker
				}
				f := ""
				if len(c.CurrentFiles) > 0 {
					f = c.CurrentFiles[0]
				}
				wtFindings = append(wtFindings, model.Finding{
					RuleID:   "WORKTREE:" + strings.ToUpper(c.Kind),
					Category: "worktree-conflict",
					Severity: sev,
					File:     f,
					Line:     1,
					Message:  c.Message,
				})
			}
			wtFindings = verify.ApplyStageAndRiskPolicy(wtFindings, rep.Stage, cmp.Or(*modeFlag, trustedCheckCfg.Verify.Mode), rep.Profile, rep.Risk)
			if baseBL, blErr := verify.LoadBaselineFromRef(ctx, repo, diffBase, trustedCheckCfg.Verify.BaselinePath); blErr == nil && baseBL != nil {
				wtFindings, _ = verify.ApplyBaselineWithFacts(wtFindings, rep.HeadRawByPath, nil, baseBL, nil)
			}
			finalWT := verify.FinalizeFindings(wtFindings, rep.ASTPairs, verify.Options{
				Config:          trustedCheckCfg,
				CI:              *ciFlag,
				Stage:           string(rep.Stage),
				CurrentSHA:      headSHA,
				SkipUnusedAllow: true,
			})
			for _, f := range finalWT {
				rep.Findings = append(rep.Findings, f)
				if f.OverriddenBy != "" {
					continue
				}
				if f.Severity == model.SevBlocker {
					rep.BlockerCount++
					rep.ExitCode = model.ExitBlocker
				} else {
					rep.AdvisoryCount++
				}
			}
		}
	}

	var preFixRep *verify.Report
	appliedFixes := 0
	if *fixFlag || *fixExternalFlag {
		preFixRep = rep
		fc, applied, appliedFiles := runCheckAutoFix(repo.TopLevel, headRef, trustedCheckCfg, *ciFlag, *fixTestsFlag, *fixExternalFlag, *dryRunFlag, parser, changes, rep)
		if fc != model.ExitOK {
			return fc
		}
		if !*dryRunFlag {
			appliedFixes = applied
		}
		// Re-run verification after applying edits so the exit code and printed report reflect post-fix state!
		if applied > 0 && !*dryRunFlag {
			files, g, workingFiles = indexRepoWithOpts(ctx, repo, parser, indexOpts{
				TrustedConfig: &trustedCheckCfg,
				StagedOnly:    *stagedFlag,
			})
			postExt := make([]model.Finding, 0, len(ingestedFindings))
			for _, f := range ingestedFindings {
				if *fixExternalFlag && f.Fix != nil && appliedFiles[filepath.ToSlash(f.Fix.File)] {
					continue
				}
				postExt = append(postExt, f)
			}
			postSuperseded := supersededRules
			if *adaptersFlag {
				postAdapter, postSup, _ := runTrustedAdapters(ctx, repo, trustedCheckCfg, changes, diffBase, headRef, true)
				postExt = append(postExt, postAdapter...)
				postSuperseded = postSup
			}
			if postRep, postErr := verify.Run(ctx, repo, parser, changes, verify.Options{
				BaseRef:             diffBase,
				HeadRef:             headRef,
				StagedOnly:          *stagedFlag,
				CI:                  *ciFlag,
				Stage:               *stageFlag,
				Mode:                *modeFlag,
				AllKB:               allKB,
				CurrentSHA:          headSHA,
				Config:              trustedCheckCfg,
				CustomRules:         customRules,
				Graph:               g,
				RepoFiles:           files,
				WorkingFiles:        workingFiles,
				KBNotes:             kbNotes,
				HotspotScoreByFile:  hotspotByFile,
				TrustedPolicyLoaded: true,
				TrustedParserLoaded: true,
				ExternalFindings:    postExt,
				SupersededRules:     postSuperseded,
				IngestScope:         *ingestScope,
			}); postErr == nil && postRep != nil {
				rep = postRep
			}
		}
	}

	if rep.BlockerCount == 0 && !reportHasOverrides(rep) && headRef == "" && !*stagedFlag && diffBase == "HEAD" && !*ciFlag {
		if fp := hooks.ComputeStopCleanFingerprint(repo, headSHA, trustedCheckCfg, changes); fp != "" {
			hooks.SaveStopCleanCached(repo.CacheDir(), headSHA, fp)
		}
	}
	if !*noRecord && cfg.Analytics.Enabled {
		src := "check"
		if *ciFlag {
			src = "ci"
		}
		phaseMap := map[string]int{"verify": verifyDurMs}
		for k, v := range rep.PhaseMs {
			if k != "" && v > 0 {
				phaseMap[k] = v
			}
		}
		recordVerifyTelemetry(repo, cfg, src, headSHA, preFixRep, rep, changes, g, appliedFixes, countStaleMemories(repo.TopLevel, files), *record, cmdTelemetryMeta{
			DurationMs: max(1, int(time.Since(cmdStart).Milliseconds())),
			PhaseMs:    phaseMap,
		})
	}

	if *reviewFlag {
		if err := buildAndPrintReviewPacket(ctx, repo.TopLevel, changes, rep, nil, nil, diffBase, headRef, g, kbNotes, files, workingFiles, hotspotByFile, defaultReviewBudgetTokens, *format); err != nil {
			fmt.Fprintf(os.Stderr, "loup check --review: %v\n", err)
			return model.ExitRuntimeError
		}
		return rep.ExitCode
	}

	if *explainFlag {
		printCheckExplain(os.Stderr, rep, diffBase, headRef, supersededRules)
	}
	if *format == "github-review" {
		pkt := buildReviewPacket(repo.TopLevel, changes, rep, nil, nil, diffBase, headRef, g, kbNotes, files, workingFiles, hotspotByFile, false)
		if err := renderGitHubReviewReportWithOpts(rep, *eventFlag, pkt); err != nil {
			fmt.Fprintf(os.Stderr, "loup check: %v\n", err)
			return model.ExitRuntimeError
		}
		return rep.ExitCode
	}
	if err := renderReportWithOpts(rep, *format, *advisoriesFlag); err != nil {
		fmt.Fprintf(os.Stderr, "loup check: %v\n", err)
		return model.ExitRuntimeError
	}
	if *format == "text" && rep.BlockerCount > 0 {
		if nudge := buildBlockerImpactNudge(repo.CacheDir(), rep.Findings); nudge != "" {
			fmt.Println(nudge)
		}
	}
	return rep.ExitCode
}

func reportHasOverrides(rep *verify.Report) bool {
	if rep == nil {
		return false
	}
	for _, f := range rep.Findings {
		if f.OverriddenBy != "" {
			return true
		}
	}
	return false
}

func printCheckExplain(w *os.File, rep *verify.Report, diffBase, headRef string, superseded map[string][]string) {
	if rep == nil || w == nil {
		return
	}
	overridden := 0
	for _, f := range rep.Findings {
		if f.OverriddenBy != "" {
			overridden++
		}
	}
	fmt.Fprintf(w, "[loup check --explain] stage=%s profile=%s risk=%d(%s) base=%s head=%s files=%d\n",
		rep.Stage, rep.Profile, rep.Risk.Score, rep.Risk.Tier, cmp.Or(diffBase, "(none)"), cmp.Or(headRef, "WORKING_TREE"), rep.FilesChecked)
	if len(rep.Risk.Reasons) > 0 {
		fmt.Fprintf(w, "  risk_reasons: %s (behavioral_loc=%d mechanical_loc=%d)\n",
			strings.Join(rep.Risk.Reasons, "; "), rep.Risk.BehavioralLOC, rep.Risk.MechanicalLOC)
	}
	fmt.Fprintf(w, "  findings: blockers=%d advisories=%d overridden=%d baseline_matched=%d superseded_rules=%d\n",
		rep.BlockerCount, rep.AdvisoryCount, overridden, rep.BaselineMatched, len(superseded))
}

func cmdReview(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("review", flag.ContinueOnError)
	baseFlag := fs.String("base", "", "Base git ref")
	ciFlag := fs.Bool("ci", false, "Compare base..HEAD")
	budgetFlag := fs.Int("budget", defaultReviewBudgetTokens, "Max output token budget for text/markdown (0 = unlimited)")
	format := fs.String("format", "text", "Output format: text | json | markdown")
	args = reorderFlags(args, map[string]bool{"base": true, "budget": true, "format": true})
	if code, ok := parseFlags(fs, args); !ok {
		return code
	}
	if err := validateFormat(*format, "text", "json", "markdown"); err != nil {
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

	trustedCfg := verify.LoadTrustedPolicyConfig(ctx, repo, diffBase, cfg)
	effStage := verify.DetectStage(verify.Options{CI: *ciFlag, Config: trustedCfg})
	allKB := effStage == verify.StageMergeQueue || effStage == verify.StageRelease

	baseBundle := verify.LoadTrustedBaseBundleWithConfig(ctx, repo, diffBase, trustedCfg, astcore.NewParserWithRepo(repo.TopLevel))
	parser := baseBundle.Parser
	if parser == nil {
		parser = verify.LoadTrustedParser(ctx, repo, diffBase, astcore.NewParserWithRepo(repo.TopLevel))
	}
	var (
		files         []*astcore.FileFacts
		g             *graph.Graph
		workingFiles  []string
		kbNotes       []model.KBNote
		hotspotByFile map[string]float64
	)
	if diffNeedsCodeGraph(changes, parser, trustedCfg, allKB, false, false) {
		files, g, workingFiles = indexRepoWithOpts(ctx, repo, parser, indexOpts{TrustedConfig: &trustedCfg, SkipJITWarm: true})
		kbCfg := cfg
		kbCfg.Docs.KBDirs = trustedCfg.Docs.KBDirs
		if headRef == "" {
			kbNotes, _ = indexDocs(ctx, repo, kbCfg, workingFiles)
		} else {
			kbNotes, _ = indexDocsAtRef(ctx, repo, kbCfg, headRef)
		}
		hotspotByFile = loadHotspotScoresForReview(ctx, repo, headSHA, files, g)
	}
	customRules, _ := rules.LoadDir(repo.TopLevel)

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
		BaseBundle:          &baseBundle,
	})
	if vErr != nil {
		fmt.Fprintf(os.Stderr, "loup review: warning: verify: %v\n", vErr)
	}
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

	if err := buildAndPrintReviewPacket(ctx, repo.TopLevel, changes, vRep, baseFacts, headFacts, diffBase, headRef, g, kbNotes, files, workingFiles, hotspotByFile, *budgetFlag, *format); err != nil {
		fmt.Fprintf(os.Stderr, "loup review: %v\n", err)
		return model.ExitRuntimeError
	}
	return model.ExitOK
}

// buildReviewPacket is the single shared packet constructor for `loup review`, `loup check --review`, and `loup ci`
// so SurfaceDelta, Risk, UntouchedCallers, and HumanReviewTier maintain 100% parity across local and CI runs.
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
	})
}

// buildAndPrintReviewPacket unifies `loup check --review` and `loup review` packet construction and rendering,
// reusing `vRep.NumStatByFile` (no redundant git diff --numstat!) and pre-computed `hotspotByFile`.
func buildAndPrintReviewPacket(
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
	budgetTokens int,
	format string,
) error {
	pkt := buildReviewPacket(repoRoot, changes, vRep, baseFacts, headFacts, diffBase, headRef, g, kbNotes, files, workingFiles, hotspotByFile, format == "markdown")
	switch format {
	case "json":
		return writeJSON(pkt)
	case "markdown":
		fmt.Print(pkt.FormatMarkdownWithBudget(budgetTokens))
	default:
		fmt.Print(pkt.FormatTextWithBudget(budgetTokens))
	}
	return nil
}

func diffNeedsCodeGraph(changes []gitrepo.FileChange, parser astcore.Parser, cfg config.Config, allKB, checkWT, repoWideIngest bool) bool {
	if len(changes) == 0 || allKB || checkWT || repoWideIngest {
		return true
	}
	kbDirs := cfg.Docs.KBDirs
	if len(kbDirs) == 0 {
		kbDirs = docindex.DefaultKBDirs
	}
	for _, ch := range changes {
		// Deleting or renaming a doc/asset can still trigger KB_BROKEN_PATH_LINK / DOC_SYMBOL_OR_PATH_DRIFT!
		if ch.Kind == gitrepo.ChangeDeleted || ch.OldPath != "" {
			return true
		}
		norm := filepath.ToSlash(ch.Path)
		low := strings.ToLower(norm)
		if parser != nil {
			if _, ok := parser.Supports(norm); ok {
				return true
			}
		}
		if verify.IsPolicyFileWithConfig(norm, cfg) || verify.IsToolchainConfigFile(norm, cfg.Verify.ProtectedConfigs) || verify.IsAgentHookConfigFile(norm) {
			return true
		}
		base := strings.ToLower(filepath.Base(norm))
		if base == "claude.md" || base == "agents.md" || base == "gemini.md" || base == "copilot-instructions.md" || base == ".cursorrules" || base == "skill.md" {
			return true
		}
		if strings.HasPrefix(low, ".loup/") || strings.HasPrefix(low, ".github/") || strings.HasPrefix(low, ".gitlab/") || strings.HasPrefix(low, ".husky/") {
			return true
		}
		if docindex.IsKBPath(norm, kbDirs) {
			return true
		}
		if isManifestOrLockfileName(base) {
			return true
		}
		ext := strings.ToLower(filepath.Ext(norm))
		isPlainDoc := ext == ".md" || ext == ".mdx" || ext == ".txt" || ext == ".rst" || ext == ".adoc"
		if ext == ".txt" && (strings.HasPrefix(base, "requirements") || strings.HasPrefix(base, "constraints") || base == "cmakelists.txt") {
			return true
		}
		isAsset := config.ClassifyFileRole(norm) == config.RoleAsset
		if !isPlainDoc && !isAsset {
			return true
		}
	}
	return false
}

func isManifestOrLockfileName(lowerBase string) bool {
	if strings.HasSuffix(lowerBase, ".lock") || strings.HasSuffix(lowerBase, ".lockb") || strings.HasSuffix(lowerBase, ".lockfile") {
		return true
	}
	switch lowerBase {
	case "go.sum", "go.mod", "go.work", "go.work.sum",
		"package.json", "package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml",
		"packages.lock.json", "packages-lock.json", "pyproject.toml", "pipfile", "setup.py", "setup.cfg":
		return true
	}
	return false
}

func runHistoryAudit(ctx context.Context, repo *gitrepo.Repo, cfg config.Config, parser astcore.Parser, customRules []model.RuleSpec, n int) int {
	commits, err := repo.RecentCommits(ctx, n)
	if err != nil {
		fmt.Fprintf(os.Stderr, "loup check --history: %v\n", err)
		return model.ExitRuntimeError
	}
	if repo.IsShallow && len(commits) < n {
		fmt.Fprintf(os.Stderr, "loup: warning: shallow repository has only %d commits (requested %d)\n", len(commits), n)
	}
	// Keep historical commit audits strictly diff-self-contained (never mix today's working-tree
	// Graph/RepoFiles into historical parent..commit diffs, which produces false cross-file drift!).
	totalBlockers, totalAdv := 0, 0
	for _, c := range commits {
		if c.ParentSHA == "" || c.IsMerge {
			continue
		}
		changes, err := repo.DiffRange(ctx, c.ParentSHA, c.SHA)
		if err != nil {
			continue
		}
		rep, err := verify.Run(ctx, repo, parser, changes, verify.Options{
			BaseRef:     c.ParentSHA,
			HeadRef:     c.SHA,
			CI:          true,
			CurrentSHA:  c.SHA,
			Config:      cfg,
			CustomRules: customRules,
		})
		if err != nil {
			continue
		}
		totalBlockers += rep.BlockerCount
		totalAdv += rep.AdvisoryCount
		if rep.BlockerCount > 0 || rep.AdvisoryCount > 0 {
			fmt.Printf("commit %s (%s): %d blocker(s), %d advisory\n", c.SHA[:min(8, len(c.SHA))], c.Subject, rep.BlockerCount, rep.AdvisoryCount)
			for _, f := range rep.Findings {
				fmt.Printf("  [%s] %s %s:%d — %s\n", strings.ToUpper(string(f.Severity)), f.RuleID, f.File, f.Line, f.Message)
			}
		}
	}
	fmt.Printf("Audited %d first-parent commit(s): %d blocker(s), %d advisory\n", len(commits), totalBlockers, totalAdv)
	return model.ExitOK
}
