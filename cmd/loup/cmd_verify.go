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
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
	"github.com/seaG7/Loup/internal/review"
	"github.com/seaG7/Loup/internal/rules"
	"github.com/seaG7/Loup/internal/verify"
	"github.com/seaG7/Loup/internal/view"
	"github.com/seaG7/Loup/internal/worktree"
)

func cmdCheck(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	baseFlag := fs.String("base", "", "Base git ref (default: auto-resolved)")
	ciFlag := fs.Bool("ci", false, "Compare base..HEAD instead of working tree")
	stageFlag := fs.String("stage", "", "Override verification stage: local | pr | merge_queue | release")
	modeFlag := fs.String("mode", "", "Override verification mode: fast | balanced | strict")
	fastFlag := fs.Bool("fast", false, "Shorthand for --mode fast")
	historyN := fs.Int("history", 0, "Audit last N first-parent commits")
	checkWT := fs.Bool("worktrees", false, "Also detect semantic conflicts across parallel git worktrees")
	mutateFlag := fs.Bool("mutate", false, "Run optional diff-scoped micro-mutation check in an isolated temp worktree")
	mutateCmd := fs.String("mutate-cmd", "", "Optional custom test runner command for --mutate")
	mutateJobs := fs.Int("mutate-jobs", 0, "Parallel workers for mutation schemata (0=auto, 1=serial)")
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
	record := fs.Bool("record", false, "Explicitly record telemetry (enabled by default when analytics.enabled = true)")
	noRecord := fs.Bool("no-record", false, "Disable local runs.jsonl telemetry for this invocation")
	format := fs.String("format", "text", "Output format: text | agent | json | sarif | gitlab-codequality | github-review | markdown")
	args = reorderFlags(args, map[string]bool{
		"base": true, "stage": true, "mode": true, "history": true, "mutate-cmd": true, "mutate-jobs": true, "format": true, "ingest": true, "ingest-scope": true,
	})
	if err := fs.Parse(args); err != nil {
		return model.ExitRuntimeError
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
	if (*fixFlag || *fixExternalFlag) && (*ciFlag || fs.NArg() > 0) {
		fmt.Fprintln(os.Stderr, "loup check --fix: refused in --ci or commit-range mode (local working tree only)")
		return model.ExitRuntimeError
	}

	repo, cfg, err := openRepoAndConfig(ctx)
	if err != nil {
		rangeArg := ""
		if fs.NArg() > 0 {
			rangeArg = fs.Arg(0)
		}
		baseForFallback := *baseFlag
		if *uncommittedFlag {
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
	} else if *uncommittedFlag {
		changes, diffBase, headRef, headSHA, code = resolveDiffChanges(ctx, repo, cfg, "HEAD", false)
	} else {
		changes, diffBase, headRef, headSHA, code = resolveDiffChanges(ctx, repo, cfg, *baseFlag, *ciFlag)
	}
	if code != -1 {
		return code
	}

	// SECURITY P0: Check RULE_TAMPERING_IN_CODE_COMMIT BEFORE loading working-tree .loup/rules (parity with cmdCI)!
	if len(changes) > 0 {
		trustedPre := verify.LoadTrustedPolicyConfig(ctx, repo, diffBase, cfg)
		rawPaths := make([]string, 0, len(changes)*2)
		var baseTOML, headTOML []byte
		for _, ch := range changes {
			rawPaths = append(rawPaths, ch.Path)
			if ch.OldPath != "" {
				rawPaths = append(rawPaths, ch.OldPath)
			}
			if strings.EqualFold(filepath.ToSlash(ch.Path), "loup.toml") || strings.EqualFold(filepath.ToSlash(ch.OldPath), "loup.toml") {
				if diffBase != "" {
					baseTOML, _ = repo.ShowFile(ctx, diffBase, "loup.toml")
				}
				if headRef == "" {
					headTOML, _ = repo.ReadWorkingFile("loup.toml")
				} else {
					headTOML, _ = repo.ShowFile(ctx, headRef, "loup.toml")
				}
			}
		}
		if tamp := verify.CheckRuleTamperingWithTOML(rawPaths, baseTOML, headTOML, trustedPre.Verify.BaselinePath); len(tamp) > 0 {
			tampRep := &verify.Report{
				BaseRef:      diffBase,
				HeadRef:      cmp.Or(headRef, "WORKING_TREE"),
				FilesChecked: len(changes),
				Findings:     tamp,
				BlockerCount: len(tamp),
				ExitCode:     model.ExitBlocker,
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
				Branch:        repo.CurrentBranch(ctx),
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

	trustedCheckCfg := verify.LoadTrustedPolicyConfig(ctx, repo, diffBase, cfg)
	parser = verify.LoadTrustedParser(ctx, repo, diffBase, parser)
	files, g, workingFiles := indexRepo(ctx, repo, parser)
	kbCfg := cfg
	kbCfg.Docs.KBDirs = trustedCheckCfg.Docs.KBDirs
	var kbNotes []model.KBNote
	if headRef == "" {
		kbNotes, _ = indexDocs(ctx, repo, kbCfg, workingFiles)
	} else {
		kbNotes, _ = indexDocsAtRef(ctx, repo, kbCfg, headRef)
	}
	effStage := verify.DetectStage(verify.Options{CI: *ciFlag, Stage: *stageFlag, Config: trustedCheckCfg})
	allKB := effStage == verify.StageMergeQueue || effStage == verify.StageRelease
	var hotspotByFile map[string]float64
	effMode := strings.ToLower(strings.TrimSpace(cmp.Or(*modeFlag, trustedCheckCfg.Verify.Mode)))
	if effMode != "fast" {
		// Load warm cached hotspot scores at 0ms; only spawn cold `git log` ComputeHotspots when --review is requested!
		hotspotByFile = analytics.LoadCachedHotspotScores(repo.CacheDir(), headSHA)
		if hotspotByFile == nil && *reviewFlag {
			if hs := analytics.ComputeHotspots(ctx, repo.TopLevel, files); hs != nil {
				hotspotByFile = hs.HotspotScoreByFile
				analytics.SaveCachedHotspotScores(repo.CacheDir(), headSHA, hotspotByFile)
			}
		}
	}
	ingestedFindings, ingErr := loadIngestedFindings(ingestFlags, repo.TopLevel)
	if ingErr != nil {
		fmt.Fprintf(os.Stderr, "loup check: %v\n", ingErr)
		return model.ExitRuntimeError
	}
	adapterFindings, supersededRules := runTrustedAdapters(ctx, repo, trustedCheckCfg, changes, diffBase, headRef, *adaptersFlag)
	extFindings := append(slices.Clone(ingestedFindings), adapterFindings...)
	rep, err := verify.Run(ctx, repo, parser, changes, verify.Options{
		BaseRef:             diffBase,
		HeadRef:             headRef,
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
		Mutate:              *mutateFlag,
		HotspotScoreByFile:  hotspotByFile,
		MutateCmd:           *mutateCmd,
		MutateJobs:          *mutateJobs,
		TrustedPolicyLoaded: true,
		TrustedParserLoaded: true,
		ExternalFindings:    extFindings,
		SupersededRules:     supersededRules,
		IngestScope:         *ingestScope,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "loup check: %v\n", err)
		return model.ExitRuntimeError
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
		trustedWTRules := verify.LoadTrustedCustomRules(ctx, repo, diffBase, customRules)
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
			finalWT := verify.FinalizeFindings(wtFindings, rep.ASTPairs, verify.Options{
				Config:          trustedCheckCfg,
				CI:              *ciFlag,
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

	appliedFixes := 0
	if *fixFlag || *fixExternalFlag {
		fc, applied, appliedFiles := runCheckAutoFix(repo.TopLevel, headRef, *ciFlag, *fixTestsFlag, *fixExternalFlag, *dryRunFlag, parser, changes, rep)
		if fc != model.ExitOK {
			return fc
		}
		if !*dryRunFlag {
			appliedFixes = applied
		}
		// Re-run verification after applying edits so the exit code and printed report reflect post-fix state!
		if applied > 0 && !*dryRunFlag {
			files, g, workingFiles = indexRepo(ctx, repo, parser)
			postExt := make([]model.Finding, 0, len(ingestedFindings))
			for _, f := range ingestedFindings {
				if *fixExternalFlag && f.Fix != nil && appliedFiles[filepath.ToSlash(f.Fix.File)] {
					continue
				}
				postExt = append(postExt, f)
			}
			postSuperseded := supersededRules
			if *adaptersFlag {
				postAdapter, postSup := runTrustedAdapters(ctx, repo, trustedCheckCfg, changes, diffBase, headRef, true)
				postExt = append(postExt, postAdapter...)
				postSuperseded = postSup
			}
			if postRep, postErr := verify.Run(ctx, repo, parser, changes, verify.Options{
				BaseRef:             diffBase,
				HeadRef:             headRef,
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
				Mutate:              *mutateFlag,
				HotspotScoreByFile:  hotspotByFile,
				MutateCmd:           *mutateCmd,
				MutateJobs:          *mutateJobs,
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

	if !*noRecord && cfg.Analytics.Enabled {
		byRule := make(map[string]int)
		overrides := make(map[string]int)
		failClasses := make(map[model.FailureClass]int)
		extByAdapter := make(map[string]int)
		for _, f := range rep.Findings {
			if f.External && f.OverriddenBy == "" {
				adName := strings.TrimPrefix(f.Category, "tool:")
				if adName == "" {
					adName = "external"
				}
				extByAdapter[adName]++
			}
			if f.OverriddenBy != "" {
				overrides[f.RuleID]++
			} else if f.Severity == model.SevBlocker {
				byRule[f.RuleID]++
				failClasses[model.FailIntegrityBlock]++
			}
		}
		changedPaths := make([]string, 0, len(changes))
		for _, ch := range changes {
			changedPaths = append(changedPaths, ch.Path)
		}
		blastNodes := 0
		if g != nil {
			blastNodes = len(g.BlastRadius(changedPaths, 1))
		}
		src := "check"
		if *ciFlag {
			src = "ci"
		}
		locChanged := 0
		for _, n := range rep.NumStatByFile {
			locChanged += n
		}
		if wErr := analytics.AppendRunEvent(sharedRunsDir(repo), model.CommitRunEvent{
			SchemaVersion:             1,
			Timestamp:                 time.Now().UTC(),
			Branch:                    repo.CurrentBranch(ctx),
			CommitSHA:                 headSHA,
			Passed:                    rep.ExitCode == model.ExitOK,
			Source:                    src,
			FailureClasses:            failClasses,
			FindingsByRule:            byRule,
			OverridesByRule:           overrides,
			SuppressionPressure:       rep.SuppressionPressure,
			LinesChanged:              locChanged,
			BlastRadiusNodes:          blastNodes,
			AutofixesApplied:          appliedFixes,
			ExternalFindingsByAdapter: extByAdapter,
		}); wErr != nil && *record {
			fmt.Fprintf(os.Stderr, "loup check --record: %v\n", wErr)
		}
	}

	if *reviewFlag {
		if err := buildAndPrintReviewPacket(ctx, repo.TopLevel, changes, rep, nil, nil, diffBase, headRef, g, kbNotes, files, workingFiles, hotspotByFile, 4000, *format); err != nil {
			fmt.Fprintf(os.Stderr, "loup check --review: %v\n", err)
			return model.ExitRuntimeError
		}
		return rep.ExitCode
	}

	if *explainFlag {
		printCheckExplain(os.Stderr, rep, diffBase, headRef, supersededRules)
	}
	if err := renderReportWithOpts(rep, *format, *advisoriesFlag); err != nil {
		fmt.Fprintf(os.Stderr, "loup check: %v\n", err)
		return model.ExitRuntimeError
	}
	return rep.ExitCode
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
	budgetFlag := fs.Int("budget", 4000, "Max output token budget for text/markdown (0 = unlimited)")
	format := fs.String("format", "text", "Output format: text | json | markdown")
	args = reorderFlags(args, map[string]bool{"base": true, "budget": true, "format": true})
	if err := fs.Parse(args); err != nil {
		return model.ExitRuntimeError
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

	parser := astcore.NewParserWithRepo(repo.TopLevel)
	files, g, workingFiles := indexRepo(ctx, repo, parser)
	kbCfg := cfg
	kbCfg.Docs.KBDirs = trustedKBDirsFromRef(ctx, repo, diffBase, cfg.Docs.KBDirs)
	var kbNotes []model.KBNote
	if headRef == "" {
		kbNotes, _ = indexDocs(ctx, repo, kbCfg, workingFiles)
	} else {
		kbNotes, _ = indexDocsAtRef(ctx, repo, kbCfg, headRef)
	}
	customRules, _ := rules.LoadDir(repo.TopLevel)

	vRep, vErr := verify.Run(ctx, repo, parser, changes, verify.Options{
		BaseRef:     diffBase,
		HeadRef:     headRef,
		CI:          *ciFlag,
		CurrentSHA:  headSHA,
		Config:      cfg,
		CustomRules: customRules,
		Graph:       g,
		RepoFiles:   files,
		KBNotes:     kbNotes,
	})
	if vErr != nil {
		fmt.Fprintf(os.Stderr, "loup review: warning: verify: %v\n", vErr)
	}
	baseFacts := make(map[string]*astcore.FileFacts)
	headFacts := make(map[string]*astcore.FileFacts)
	if vRep != nil {
		// Reuse already-parsed ASTPairs from verify.Run (avoids redundant double parse on non-excluded files!)
		for _, pair := range vRep.ASTPairs {
			if pair.Base != nil {
				baseFacts[pair.Path] = pair.Base
			}
			if pair.Head != nil {
				headFacts[pair.Path] = pair.Head
			}
		}
	}
	// Backfill any supported changed files not present in vRep.ASTPairs (e.g. excluded paths or verify error)
	var missingSpecs []string
	var missingChanges []gitrepo.FileChange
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

	if err := buildAndPrintReviewPacket(ctx, repo.TopLevel, changes, vRep, baseFacts, headFacts, diffBase, headRef, g, kbNotes, files, workingFiles, nil, *budgetFlag, *format); err != nil {
		fmt.Fprintf(os.Stderr, "loup review: %v\n", err)
		return model.ExitRuntimeError
	}
	return model.ExitOK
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
	if format == "markdown" && g != nil {
		diffMermaid = view.RenderDiff(g, view.DiffSummaryInput{
			BaseRef:      diffBase,
			HeadRef:      cmp.Or(headRef, "WORKING_TREE"),
			ChangedFiles: changedPaths,
			Format:       "mermaid",
		})
	}
	reviewHotspots := hotspotByFile
	if reviewHotspots == nil {
		if hs := analytics.ComputeHotspots(ctx, repoRoot, files); hs != nil {
			reviewHotspots = hs.HotspotScoreByFile
		}
	}
	pkt := review.BuildWithOptions(changes, baseFacts, headFacts, findings, g, review.BuildOptions{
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
		HotspotScoreByFile: reviewHotspots,
		ProjectMemory:      filterMemoryForPaths(repoRoot, changedPaths),
	})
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

func runHistoryAudit(ctx context.Context, repo *gitrepo.Repo, cfg config.Config, parser astcore.Parser, customRules []model.RuleSpec, n int) int {
	commits, err := repo.RecentCommits(ctx, n)
	if err != nil {
		fmt.Fprintf(os.Stderr, "loup check --history: %v\n", err)
		return model.ExitRuntimeError
	}
	if repo.IsShallow && len(commits) < n {
		fmt.Fprintf(os.Stderr, "loup: warning: shallow repository has only %d commits (requested %d)\n", len(commits), n)
	}
	files, g, _ := indexRepo(ctx, repo, parser)
	totalBlockers, totalAdv := 0, 0
	for _, c := range commits {
		if c.ParentSHA == "" {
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
			Graph:       g,
			RepoFiles:   files,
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
