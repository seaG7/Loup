package main

import (
	"cmp"
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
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
	"github.com/seaG7/Loup/internal/worktree"
)

func cmdCheck(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	baseFlag := fs.String("base", "", "Base git ref (default: auto-resolved)")
	ciFlag := fs.Bool("ci", false, "Compare base..HEAD instead of working tree")
	historyN := fs.Int("history", 0, "Audit last N first-parent commits")
	checkWT := fs.Bool("worktrees", false, "Also detect semantic conflicts across parallel git worktrees")
	mutateFlag := fs.Bool("mutate", false, "Run optional diff-scoped micro-mutation check in an isolated temp worktree")
	mutateCmd := fs.String("mutate-cmd", "", "Optional custom test runner command for --mutate")
	record := fs.Bool("record", false, "Explicitly record telemetry (enabled by default when analytics.enabled = true)")
	noRecord := fs.Bool("no-record", false, "Disable local runs.jsonl telemetry for this invocation")
	format := fs.String("format", "text", "Output format: text | json | sarif | gitlab-codequality")
	if err := fs.Parse(args); err != nil {
		return model.ExitRuntimeError
	}
	if err := validateFormat(*format, "text", "json", "sarif", "gitlab-codequality"); err != nil {
		fmt.Fprintf(os.Stderr, "loup check: %v\n", err)
		return model.ExitRuntimeError
	}

	repo, cfg, err := openRepoAndConfig(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "loup check: %v\n", err)
		return model.ExitRuntimeError
	}

	parser := astcore.NewParserWithRepo(repo.TopLevel)
	customRules, err := rules.LoadDir(repo.TopLevel)
	if err != nil {
		fmt.Fprintf(os.Stderr, "loup check: %v\n", err)
		return model.ExitRuntimeError
	}

	if *historyN > 0 {
		return runHistoryAudit(ctx, repo, cfg, parser, customRules, *historyN)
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
		// Record 0-change runs ONLY on explicit --record (never auto-inflate FirstGreenRate or break fail streaks on clean trees!).
		if *record && !*noRecord && cfg.Analytics.Enabled {
			src := "check"
			if *ciFlag {
				src = "ci"
			}
			if wErr := analytics.AppendRunEvent(repo.CacheDir(), model.CommitRunEvent{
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

	files, g, workingFiles := indexRepo(ctx, repo, parser)
	kbCfg := cfg
	kbCfg.Docs.KBDirs = trustedKBDirsFromRef(ctx, repo, diffBase, cfg.Docs.KBDirs)
	var kbNotes []model.KBNote
	if headRef == "" {
		kbNotes, _ = indexDocs(ctx, repo, kbCfg, workingFiles)
	} else {
		kbNotes, _ = indexDocsAtRef(ctx, repo, kbCfg, headRef)
	}
	rep, err := verify.Run(ctx, repo, parser, changes, verify.Options{
		BaseRef:     diffBase,
		HeadRef:     headRef,
		CI:          *ciFlag,
		CurrentSHA:  headSHA,
		Config:      cfg,
		CustomRules: customRules,
		Graph:       g,
		RepoFiles:   files,
		KBNotes:     kbNotes,
		Mutate:      *mutateFlag,
		MutateCmd:   *mutateCmd,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "loup check: %v\n", err)
		return model.ExitRuntimeError
	}

	if *checkWT {
		defaultBranch := repo.ResolveDefaultBranch(ctx, *baseFlag, cfg.Git.DefaultBranch)
		conflicts, wtErr := worktree.CheckConflicts(ctx, repo, defaultBranch, changes, g, customRules)
		if wtErr != nil {
			fmt.Fprintf(os.Stderr, "loup check --worktrees: warning: %v\n", wtErr)
		} else {
			for _, c := range conflicts {
				sev := model.SevAdvisory
				if c.Severity == "blocker" {
					sev = model.SevBlocker
					rep.BlockerCount++
					rep.ExitCode = model.ExitBlocker
				} else {
					rep.AdvisoryCount++
				}
				f := ""
				if len(c.CurrentFiles) > 0 {
					f = c.CurrentFiles[0]
				}
				rep.Findings = append(rep.Findings, model.Finding{
					RuleID:   "WORKTREE:" + strings.ToUpper(c.Kind),
					Category: "worktree-conflict",
					Severity: sev,
					File:     f,
					Line:     1,
					Message:  c.Message,
				})
			}
		}
	}

	if !*noRecord && cfg.Analytics.Enabled {
		byRule := make(map[string]int)
		overrides := make(map[string]int)
		failClasses := make(map[model.FailureClass]int)
		for _, f := range rep.Findings {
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
		locChanged := repo.DiffNumStat(ctx, diffBase, headRef)
		if wErr := analytics.AppendRunEvent(repo.CacheDir(), model.CommitRunEvent{
			SchemaVersion:       1,
			Timestamp:           time.Now().UTC(),
			Branch:              repo.CurrentBranch(ctx),
			CommitSHA:           headSHA,
			Passed:              rep.ExitCode == model.ExitOK,
			Source:              src,
			FailureClasses:      failClasses,
			FindingsByRule:      byRule,
			OverridesByRule:     overrides,
			SuppressionPressure: rep.SuppressionPressure,
			LinesChanged:        locChanged,
			BlastRadiusNodes:    blastNodes,
		}); wErr != nil && *record {
			fmt.Fprintf(os.Stderr, "loup check --record: %v\n", wErr)
		}
	}

	if err := renderReport(rep, *format); err != nil {
		fmt.Fprintf(os.Stderr, "loup check: %v\n", err)
		return model.ExitRuntimeError
	}
	return rep.ExitCode
}

func cmdReview(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("review", flag.ContinueOnError)
	baseFlag := fs.String("base", "", "Base git ref")
	ciFlag := fs.Bool("ci", false, "Compare base..HEAD")
	format := fs.String("format", "text", "Output format: text | json")
	if err := fs.Parse(args); err != nil {
		return model.ExitRuntimeError
	}
	if err := validateFormat(*format, "text", "json"); err != nil {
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
	indexedByPath := make(map[string]*astcore.FileFacts, len(files))
	for _, f := range files {
		if f != nil {
			indexedByPath[f.Path] = f
		}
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
	var vFindings []model.Finding
	if vRep != nil {
		vFindings = vRep.Findings
	}

	var batchSpecs []string
	for _, ch := range changes {
		if _, ok := parser.Supports(ch.Path); !ok {
			continue
		}
		if ch.Kind != gitrepo.ChangeAdded && !ch.Untracked {
			batchSpecs = append(batchSpecs, diffBase+":"+filepath.ToSlash(cmp.Or(ch.OldPath, ch.Path)))
		}
		if ch.Kind != gitrepo.ChangeDeleted && headRef != "" {
			batchSpecs = append(batchSpecs, headRef+":"+filepath.ToSlash(ch.Path))
		}
	}
	batchBlobs, batchErr := repo.BatchShowFiles(ctx, batchSpecs)
	if batchErr != nil {
		batchBlobs = nil
	}

	baseFacts := make(map[string]*astcore.FileFacts)
	headFacts := make(map[string]*astcore.FileFacts)
	for _, ch := range changes {
		if _, ok := parser.Supports(ch.Path); !ok {
			continue
		}
		if ch.Kind != gitrepo.ChangeAdded && !ch.Untracked {
			refPath := cmp.Or(ch.OldPath, ch.Path)
			spec := diffBase + ":" + filepath.ToSlash(refPath)
			var b []byte
			if batchBlobs != nil {
				b = batchBlobs[spec]
			} else {
				b, _ = repo.ShowFile(ctx, diffBase, refPath)
			}
			if len(b) > 0 {
				baseFacts[ch.Path], _ = parser.ParseFile(refPath, b)
			}
		}
		if ch.Kind != gitrepo.ChangeDeleted {
			if headRef == "" {
				if cached, ok := indexedByPath[ch.Path]; ok {
					headFacts[ch.Path] = cached
				} else if b, err := repo.ReadWorkingFile(ch.Path); err == nil && len(b) > 0 {
					headFacts[ch.Path], _ = parser.ParseFile(ch.Path, b)
				}
			} else {
				spec := headRef + ":" + filepath.ToSlash(ch.Path)
				var b []byte
				if batchBlobs != nil {
					b = batchBlobs[spec]
				} else {
					b, _ = repo.ShowFile(ctx, headRef, ch.Path)
				}
				if len(b) > 0 {
					headFacts[ch.Path], _ = parser.ParseFile(ch.Path, b)
				}
			}
		}
	}

	co := gitrepo.LoadCodeowners(repo.TopLevel)
	pkt := review.BuildWithCodeowners(changes, baseFacts, headFacts, vFindings, g, co)
	if *format == "json" {
		if err := writeJSON(pkt); err != nil {
			fmt.Fprintf(os.Stderr, "loup review: %v\n", err)
			return model.ExitRuntimeError
		}
		return model.ExitOK
	}
	fmt.Print(pkt.FormatText())
	return model.ExitOK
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

func cmdChanged(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("changed", flag.ContinueOnError)
	baseFlag := fs.String("base", "", "Base git ref")
	ciFlag := fs.Bool("ci", false, "Compare base..HEAD instead of working tree (default true when --tests is off)")
	testsFlag := fs.Bool("tests", false, "Select minimal graph-impacted affected test files and runnable test commands")
	format := fs.String("format", "text", "Output format: text | json | github-outputs")
	if err := fs.Parse(args); err != nil {
		return model.ExitRuntimeError
	}
	if err := validateFormat(*format, "text", "json", "github-outputs"); err != nil {
		fmt.Fprintf(os.Stderr, "loup changed: %v\n", err)
		return model.ExitRuntimeError
	}

	repo, cfg, err := openRepoAndConfig(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "loup changed: %v\n", err)
		return model.ExitRuntimeError
	}
	useCI := *ciFlag || !*testsFlag
	changes, _, _, _, code := resolveDiffChanges(ctx, repo, cfg, *baseFlag, useCI)
	if code != -1 {
		if *format == "github-outputs" && !*testsFlag {
			fmt.Println("workflows=true\nsql=true\nopenapi=true\ncode=true")
			return model.ExitOK
		}
		return code
	}

	if *testsFlag {
		changedPaths := make([]string, 0, len(changes))
		for _, ch := range changes {
			changedPaths = append(changedPaths, ch.Path)
		}
		files, g, workingFiles := indexRepo(ctx, repo, astcore.NewParserWithRepo(repo.TopLevel))
		impacted := append([]string{}, changedPaths...)
		if g != nil && len(changedPaths) > 0 {
			impacted = append(impacted, g.BlastRadius(changedPaths, 2)...)
		}
		testFiles := graph.FindPairedTests(g, files, workingFiles, impacted)
		testCmds := graph.InferTestCommands(repo.TopLevel, testFiles)

		switch *format {
		case "json":
			out := struct {
				ChangedFiles  []string `json:"changed_files"`
				AffectedTests []string `json:"affected_tests"`
				Commands      []string `json:"commands"`
			}{ChangedFiles: changedPaths, AffectedTests: testFiles, Commands: testCmds}
			if err := writeJSON(out); err != nil {
				fmt.Fprintf(os.Stderr, "loup changed --tests: %v\n", err)
				return model.ExitRuntimeError
			}
		case "github-outputs":
			safeTests := sanitizeGitHubOutputValue(strings.Join(testFiles, " "))
			safeCmds := sanitizeGitHubOutputValue(strings.Join(testCmds, " ; "))
			fmt.Printf("affected_tests=%s\ntest_commands=%s\n", safeTests, safeCmds)
		default:
			if len(testFiles) == 0 {
				fmt.Println("loup changed --tests: 0 affected test files")
				return model.ExitOK
			}
			fmt.Printf("=== LOUP AFFECTED TESTS (%d file(s)) ===\n", len(testFiles))
			for _, tf := range testFiles {
				fmt.Printf("  - %s\n", tf)
			}
			if len(testCmds) > 0 {
				fmt.Println("\n[Run Commands]")
				for _, c := range testCmds {
					fmt.Printf("  %s\n", c)
				}
			}
		}
		return model.ExitOK
	}

	var workflows, sqlFiles, openapi, codeChanged bool
	for _, ch := range changes {
		l := strings.ToLower(ch.Path)
		switch {
		case strings.HasPrefix(l, ".github/workflows/"):
			workflows = true
		case strings.HasSuffix(l, ".sql"):
			sqlFiles = true
		case strings.Contains(l, "openapi"):
			openapi = true
		case strings.HasSuffix(l, ".md") || filepath.Base(l) == ".gitignore" || filepath.Base(l) == ".gitattributes":
		default:
			codeChanged = true
		}
	}
	if *format == "github-outputs" {
		fmt.Printf("workflows=%v\nsql=%v\nopenapi=%v\ncode=%v\n", workflows, sqlFiles, openapi, codeChanged)
		return model.ExitOK
	}
	if *format == "json" {
		if err := writeJSON(changes); err != nil {
			return model.ExitRuntimeError
		}
		return model.ExitOK
	}
	for _, ch := range changes {
		fmt.Printf("%s\t%s\n", ch.Kind, ch.Path)
	}
	return model.ExitOK
}

func cmdRule(ctx context.Context, args []string) int {
	if len(args) == 0 || args[0] != "test" {
		fmt.Fprintln(os.Stderr, "usage: loup rule test")
		return model.ExitRuntimeError
	}
	repo, _, err := openRepoAndConfig(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "loup rule test: %v\n", err)
		return model.ExitRuntimeError
	}
	specs, err := rules.LoadDir(repo.TopLevel)
	if err != nil {
		fmt.Fprintf(os.Stderr, "loup rule test: %v\n", err)
		return model.ExitRuntimeError
	}
	errs := rules.RunFixtures(specs)
	if len(errs) > 0 {
		for _, e := range errs {
			fmt.Fprintf(os.Stderr, "FAIL: %v\n", e)
		}
		return model.ExitBlocker
	}
	if sgErr := rules.RunAstGrepTests(ctx, repo.TopLevel); sgErr != nil {
		fmt.Fprintf(os.Stderr, "FAIL: %v\n", sgErr)
		return model.ExitBlocker
	}
	fmt.Printf("PASS: %d rule(s) validated and all embedded fixtures passed\n", len(specs))
	return model.ExitOK
}

// resolveExplicitRange parses positional `A..B` / `A...B` or single commit `<sha>` arguments for check/review.
func resolveExplicitRange(ctx context.Context, repo *gitrepo.Repo, arg string) ([]gitrepo.FileChange, string, string, string, int) {
	var diffBase, headRef string
	if left, right, ok := strings.Cut(arg, "..."); ok {
		headRef = cmp.Or(right, "HEAD")
		baseArg := cmp.Or(left, "HEAD~1")
		mb, err := repo.MergeBase(ctx, baseArg, headRef)
		if err != nil {
			if errors.Is(err, gitrepo.ErrShallowNoMergeBase) {
				fmt.Fprintf(os.Stderr, "loup: %v\n", err)
				return nil, "", "", "", model.ExitRuntimeError
			}
			diffBase = baseArg
		} else {
			diffBase = mb
		}
	} else if left, right, ok := strings.Cut(arg, ".."); ok {
		diffBase = cmp.Or(left, "HEAD~1")
		headRef = cmp.Or(right, "HEAD")
	} else {
		headRef = arg
		if _, err := repo.ResolveCommitSHA(ctx, arg+"~1"); err == nil {
			diffBase = arg + "~1"
		} else {
			diffBase = gitEmptyTree
		}
	}
	headSHA, shaErr := repo.ResolveCommitSHA(ctx, headRef)
	if shaErr != nil {
		fmt.Fprintf(os.Stderr, "loup: cannot resolve commit %q: %v\n", headRef, shaErr)
		return nil, "", "", "", model.ExitRuntimeError
	}
	changes, err := repo.DiffRange(ctx, diffBase, headRef)
	if err != nil {
		fmt.Fprintf(os.Stderr, "loup: invalid range %q: %v\n", arg, err)
		return nil, "", "", "", model.ExitRuntimeError
	}
	return changes, diffBase, headRef, headSHA, -1
}

// sanitizeGitHubOutputValue strips CR/LF/NUL bytes so untrusted filenames can never inject new lines into $GITHUB_OUTPUT.
func sanitizeGitHubOutputValue(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == 0 {
			return ' '
		}
		return r
	}, s)
}
