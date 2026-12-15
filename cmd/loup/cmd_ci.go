package main

import (
	"cmp"
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/seaG7/Loup/internal/analytics"
	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/docs"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/model"
	"github.com/seaG7/Loup/internal/review"
	"github.com/seaG7/Loup/internal/rules"
	"github.com/seaG7/Loup/internal/verify"
	"github.com/seaG7/Loup/internal/view"
)

// cmdCI executes the single-pass Wave 12 CI pipeline (one `indexRepo`, rule fixture tests,
// risk-tiered `verify.Run`, change-centric `review.Packet`, optional `--docs-out`,
// native GitHub `::error::` annotations, and `$GITHUB_STEP_SUMMARY` written BEFORE exiting non-zero!).
func cmdCI(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("ci", flag.ContinueOnError)
	baseFlag := fs.String("base", "", "Base git ref (default: auto-resolved)")
	stageFlag := fs.String("stage", "", "Override stage: local | pr | merge_queue | release")
	modeFlag := fs.String("mode", "", "Override mode: fast | balanced | strict")
	annotationsFlag := fs.Bool("annotations", os.Getenv("GITHUB_ACTIONS") == "true", "Emit GitHub ::error:: annotations for blocker findings")
	summaryOut := fs.String("summary-out", os.Getenv("GITHUB_STEP_SUMMARY"), "Write Markdown review summary to this file (default: $GITHUB_STEP_SUMMARY)")
	docsOut := fs.String("docs-out", "", "Optional directory to emit derived docs/architecture artifacts (zero git churn)")
	noRecord := fs.Bool("no-record", false, "Skip local runs.jsonl telemetry")
	var ingestFlags stringSliceFlag
	fs.Var(&ingestFlags, "ingest", "Ingest external scanner report (<format>:<path> or <path>, repeatable)")
	ingestScope := fs.String("ingest-scope", "diff", "External finding scope: diff | file | repo")
	adaptersFlag := fs.Bool("adapters", false, "Execute BaseRef-trusted [[adapters]] commands (opt-in; also via LOUP_ALLOW_ADAPTERS=1)")
	format := fs.String("format", "text", "Output format: text | json | sarif | gitlab-codequality | github-review")
	args = reorderFlags(args, map[string]bool{
		"base": true, "stage": true, "mode": true, "summary-out": true, "docs-out": true, "format": true, "ingest": true, "ingest-scope": true,
	})
	if err := fs.Parse(args); err != nil {
		return model.ExitRuntimeError
	}
	if err := validateFormat(*format, "text", "json", "sarif", "gitlab-codequality", "github-review"); err != nil {
		fmt.Fprintf(os.Stderr, "loup ci: %v\n", err)
		return model.ExitRuntimeError
	}
	// Never corrupt structured JSON/SARIF/GitLab stdout with GitHub ::error:: workflow commands!
	emitAnnotations := *annotationsFlag && *format == "text"

	repo, cfg, err := openRepoAndConfig(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "loup ci: %v\n", err)
		return model.ExitRuntimeError
	}

	// 1. Resolve diff changes in CI mode (base..HEAD) FIRST so RULE_TAMPERING_IN_CODE_COMMIT runs
	//    BEFORE untrusted HEAD rule fixtures can fail or mask policy tampering!
	var changes []gitrepo.FileChange
	var diffBase, headRef, headSHA string
	var code int
	if fs.NArg() > 0 {
		changes, diffBase, headRef, headSHA, code = resolveExplicitRange(ctx, repo, fs.Arg(0))
	} else {
		changes, diffBase, headRef, headSHA, code = resolveDiffChanges(ctx, repo, cfg, *baseFlag, true)
	}
	if code != -1 {
		return code
	}

	trustedCfg := verify.LoadTrustedPolicyConfig(ctx, repo, diffBase, cfg)
	if len(changes) > 0 {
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
		if tamp := verify.CheckRuleTamperingWithTOML(rawPaths, baseTOML, headTOML, trustedCfg.Verify.BaselinePath); len(tamp) > 0 {
			for _, f := range tamp {
				fmt.Fprintf(os.Stderr, "loup ci: [BLOCKER] %s (%s): %s\n", f.RuleID, f.File, f.Message)
			}
			return model.ExitBlocker
		}
	}

	// 2. Validate custom rules & embedded fixtures (strictly after tampering check!)
	customRules, err := rules.LoadDir(repo.TopLevel)
	if err != nil {
		fmt.Fprintf(os.Stderr, "loup ci: load rules: %v\n", err)
		return model.ExitRuntimeError
	}
	if errs := rules.RunFixtures(customRules); len(errs) > 0 {
		for _, e := range errs {
			fmt.Fprintf(os.Stderr, "loup ci: rule fixture FAIL: %v\n", e)
		}
		return model.ExitBlocker
	}
	if sgErr := rules.RunAstGrepTests(ctx, repo.TopLevel); sgErr != nil {
		fmt.Fprintf(os.Stderr, "loup ci: ast-grep fixture FAIL: %v\n", sgErr)
		return model.ExitBlocker
	}

	parser := verify.LoadTrustedParser(ctx, repo, diffBase, astcore.NewParserWithRepo(repo.TopLevel))
	files, g, workingFiles := indexRepo(ctx, repo, parser)

	// Optional derived docs artifact output (zero git churn!)
	if *docsOut != "" {
		co := gitrepo.LoadCodeowners(repo.TopLevel)
		mmd := view.Render(g, view.Options{Format: "mermaid", MaxNodes: cfg.View.MaxNodes, MaxEdges: cfg.View.MaxEdges})
		enrich := buildDocsEnrichment(ctx, repo, cfg, files, workingFiles, g, false)
		if _, dErr := docs.UpdateToDir(*docsOut, repo.TopLevel, cfg, g, files, co, mmd, enrich); dErr != nil {
			fmt.Fprintf(os.Stderr, "loup ci: warning: docs-out: %v\n", dErr)
		}
	}

	if len(changes) == 0 {
		if *format == "text" {
			fmt.Println("loup ci: PASS (0 files changed)")
		} else if err := renderReport(&verify.Report{BaseRef: diffBase, HeadRef: cmp.Or(headRef, "HEAD")}, *format); err != nil {
			fmt.Fprintf(os.Stderr, "loup ci: %v\n", err)
			return model.ExitRuntimeError
		}
		return model.ExitOK
	}

	kbCfg := cfg
	kbCfg.Docs.KBDirs = trustedCfg.Docs.KBDirs
	kbNotes, _ := indexDocsAtRef(ctx, repo, kbCfg, cmp.Or(headRef, "HEAD"))
	effectiveStage := verify.DetectStage(verify.Options{CI: true, Stage: *stageFlag, Config: trustedCfg})
	allKB := effectiveStage == verify.StageMergeQueue || effectiveStage == verify.StageRelease

	extFindings, ingErr := loadIngestedFindings(ingestFlags, repo.TopLevel)
	if ingErr != nil {
		fmt.Fprintf(os.Stderr, "loup ci: %v\n", ingErr)
		return model.ExitRuntimeError
	}
	adapterFindings, supersededRules := runTrustedAdapters(ctx, repo, trustedCfg, changes, diffBase, headRef, *adaptersFlag)
	extFindings = append(extFindings, adapterFindings...)

	// 3. Single-pass verification engine (reusing trustedCfg + workingFiles!)
	rep, err := verify.Run(ctx, repo, parser, changes, verify.Options{
		BaseRef:             diffBase,
		HeadRef:             headRef,
		CI:                  true,
		Stage:               *stageFlag,
		Mode:                *modeFlag,
		AllKB:               allKB,
		CurrentSHA:          headSHA,
		Config:              trustedCfg,
		CustomRules:         customRules,
		Graph:               g,
		RepoFiles:           files,
		WorkingFiles:        workingFiles,
		KBNotes:             kbNotes,
		TrustedPolicyLoaded: true,
		TrustedParserLoaded: true,
		ExternalFindings:    extFindings,
		SupersededRules:     supersededRules,
		IngestScope:         *ingestScope,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "loup ci: %v\n", err)
		return model.ExitRuntimeError
	}

	// 4. Build change-centric review packet (reusing parsed ASTPairs + CSR graph!)
	baseFacts := make(map[string]*astcore.FileFacts, len(rep.ASTPairs))
	headFacts := make(map[string]*astcore.FileFacts, len(rep.ASTPairs))
	for _, pair := range rep.ASTPairs {
		if pair.Base != nil {
			baseFacts[pair.Path] = pair.Base
		}
		if pair.Head != nil {
			headFacts[pair.Path] = pair.Head
		}
	}
	changedPaths := make([]string, 0, len(changes))
	for _, ch := range changes {
		changedPaths = append(changedPaths, ch.Path)
	}
	var diffMermaid string
	if g != nil {
		diffMermaid = view.RenderDiff(g, view.DiffSummaryInput{
			BaseRef:      diffBase,
			HeadRef:      cmp.Or(headRef, "HEAD"),
			ChangedFiles: changedPaths,
			Format:       "mermaid",
		})
	}
	pkt := review.BuildWithOptions(changes, baseFacts, headFacts, rep.Findings, g, review.BuildOptions{
		Codeowners:    gitrepo.LoadCodeowners(repo.TopLevel),
		KBNotes:       kbNotes,
		RepoFiles:     files,
		WorkingFiles:  workingFiles,
		RepoRoot:      repo.TopLevel,
		DiffMermaid:   diffMermaid,
		Risk:          rep.Risk,
		NumStatByFile: rep.NumStatByFile,
		BaseRawByPath: rep.BaseRawByPath,
		HeadRawByPath: rep.HeadRawByPath,
		ProjectMemory: filterMemoryForPaths(repo.TopLevel, changedPaths),
	})

	// 5. Write Markdown step summary BEFORE returning exit code!
	if *summaryOut != "" {
		if f, oErr := os.OpenFile(*summaryOut, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644); oErr == nil {
			_, _ = f.WriteString(pkt.FormatMarkdown() + "\n")
			_ = f.Close()
		}
	}

	// 6. Emit native GitHub ::error:: annotations (up to 10 blockers, strictly on text format!)
	if emitAnnotations {
		emitGitHubAnnotations(rep.Findings, 10)
	}

	// 7. Record local CI telemetry when enabled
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
		blastNodes := 0
		if g != nil {
			blastNodes = len(g.BlastRadius(changedPaths, 1))
		}
		locChanged := 0
		for _, n := range rep.NumStatByFile {
			locChanged += n
		}
		_ = analytics.AppendRunEvent(sharedRunsDir(repo), model.CommitRunEvent{
			SchemaVersion:       1,
			Timestamp:           time.Now().UTC(),
			Branch:              repo.CurrentBranch(ctx),
			CommitSHA:           headSHA,
			Passed:              rep.ExitCode == model.ExitOK,
			Source:              "ci",
			FailureClasses:      failClasses,
			FindingsByRule:      byRule,
			OverridesByRule:     overrides,
			SuppressionPressure: rep.SuppressionPressure,
			LinesChanged:        locChanged,
			BlastRadiusNodes:    blastNodes,
		})
	}

	if err := renderReport(rep, *format); err != nil {
		fmt.Fprintf(os.Stderr, "loup ci: %v\n", err)
		return model.ExitRuntimeError
	}
	return rep.ExitCode
}

func emitGitHubAnnotations(findings []model.Finding, limit int) {
	escProp := func(s string) string {
		r := strings.NewReplacer("%", "%25", "\r", "%0D", "\n", "%0A", ",", "%2C", ":", "%3A")
		return r.Replace(s)
	}
	escMsg := func(s string) string {
		r := strings.NewReplacer("%", "%25", "\r", "%0D", "\n", "%0A")
		return r.Replace(s)
	}
	count := 0
	for _, f := range findings {
		if f.OverriddenBy != "" || f.Severity != model.SevBlocker {
			continue
		}
		fmt.Printf("::error file=%s,line=%d,title=Loup %s::%s\n",
			escProp(f.File), max(1, f.Line), escProp(f.RuleID), escMsg(f.Message))
		count++
		if count >= limit {
			break
		}
	}
}

// cmdBaseline manages `.loup/baseline.json` brownfield adoption snapshots (`capture` and `tighten`).
func cmdBaseline(ctx context.Context, args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: loup baseline <capture [--base <ref>] [--repo-kb] [--allow-dirty] | tighten>")
		return model.ExitRuntimeError
	}
	switch args[0] {
	case "capture":
		fs := flag.NewFlagSet("baseline capture", flag.ContinueOnError)
		baseFlag := fs.String("base", "", "Base git ref for capturing current diff findings")
		repoKB := fs.Bool("repo-kb", false, "Capture existing repo-wide KB integrity issues into baseline")
		allowDirty := fs.Bool("allow-dirty", false, "Allow capturing baseline while working tree has uncommitted changes")
		var ingestFlags stringSliceFlag
		fs.Var(&ingestFlags, "ingest", "Also capture findings from external scanner report (<format>:<path>, repeatable)")
		adaptersFlag := fs.Bool("adapters", false, "Also capture findings from BaseRef-trusted [[adapters]]")
		if err := fs.Parse(reorderFlags(args[1:], map[string]bool{"base": true, "ingest": true})); err != nil {
			return model.ExitRuntimeError
		}
		repo, cfg, err := openRepoAndConfig(ctx)
		if err != nil {
			fmt.Fprintf(os.Stderr, "loup baseline capture: %v\n", err)
			return model.ExitRuntimeError
		}
		if !*allowDirty {
			// Check full working tree (including untracked files!) so dirty work isn't accidentally baselined.
			if wtChanges, dErr := repo.DiffWorkingTree(ctx, "HEAD"); dErr == nil && len(wtChanges) > 0 {
				fmt.Fprintf(os.Stderr, "loup baseline capture: refusing to capture baseline on dirty working tree (%d uncommitted file(s)); commit/stash first or pass --allow-dirty\n", len(wtChanges))
				return model.ExitRuntimeError
			}
		}
		parser := astcore.NewParserWithRepo(repo.TopLevel)
		files, g, workingFiles := indexRepo(ctx, repo, parser)
		customRules, _ := rules.LoadDir(repo.TopLevel)
		kbNotes, _ := indexDocs(ctx, repo, cfg, workingFiles)

		var findings []model.Finding
		rawByPath := make(map[string][]byte)
		if *repoKB {
			findings = append(findings, verify.CheckKBIntegrity(kbNotes, files, workingFiles, nil)...)
		} else {
			extFindings, ingErr := loadIngestedFindings(ingestFlags, repo.TopLevel)
			if ingErr != nil {
				fmt.Fprintf(os.Stderr, "loup baseline capture: %v\n", ingErr)
				return model.ExitRuntimeError
			}
			changes, diffBase, headRef, headSHA, code := resolveDiffChanges(ctx, repo, cfg, *baseFlag, true)
			if code != -1 {
				return code
			}
			if len(changes) > 0 {
				adapterFindings, supersededRules := runTrustedAdapters(ctx, repo, cfg, changes, diffBase, headRef, *adaptersFlag)
				extFindings = append(extFindings, adapterFindings...)
				rep, rErr := verify.Run(ctx, repo, parser, changes, verify.Options{
					BaseRef:          diffBase,
					HeadRef:          headRef,
					CI:               true,
					AllKB:            true,
					CurrentSHA:       headSHA,
					Config:           cfg,
					CustomRules:      customRules,
					Graph:            g,
					RepoFiles:        files,
					KBNotes:          kbNotes,
					ExternalFindings: extFindings,
					SupersededRules:  supersededRules,
					IngestScope:      "repo",
				})
				if rErr != nil {
					fmt.Fprintf(os.Stderr, "loup baseline capture: %v\n", rErr)
					return model.ExitRuntimeError
				}
				findings = append(findings, rep.Findings...)
			} else if len(extFindings) > 0 {
				findings = append(findings, extFindings...)
			}
		}
		for _, f := range findings {
			if f.File == "" {
				continue
			}
			rel := filepath.ToSlash(f.File)
			if _, ok := rawByPath[rel]; !ok {
				if raw, rErr := repo.ReadWorkingFile(rel); rErr == nil {
					rawByPath[rel] = raw
				}
			}
		}

		// Merge with any existing baseline fingerprints (never baseline Tier-A HardBlockers!).
		basePath := cfg.Verify.BaselinePath
		bl, _ := verify.LoadBaselineFromDisk(repo.TopLevel, basePath)
		if bl == nil {
			bl = &verify.BaselineFile{SchemaVersion: 1, Fingerprints: make(map[string]int)}
		}
		factsByPath := make(map[string]*astcore.FileFacts, len(files))
		for _, ff := range files {
			if ff != nil {
				factsByPath[filepath.ToSlash(ff.Path)] = ff
			}
		}
		newBL := verify.BuildBaselineFromFindings(findings, rawByPath, factsByPath)
		added := 0
		for fp, cnt := range newBL.Fingerprints {
			if cnt > bl.Fingerprints[fp] {
				added += cnt - bl.Fingerprints[fp]
				bl.Fingerprints[fp] = cnt
			}
		}
		outPath, wErr := verify.WriteBaseline(repo.TopLevel, basePath, bl)
		if wErr != nil {
			fmt.Fprintf(os.Stderr, "loup baseline capture: %v\n", wErr)
			return model.ExitRuntimeError
		}
		fmt.Printf("loup baseline capture: recorded %d new fingerprint(s) (%d unique total) in %s\n",
			added, len(bl.Fingerprints), filepath.ToSlash(outPath))
		return model.ExitOK

	case "tighten":
		repo, cfg, err := openRepoAndConfig(ctx)
		if err != nil {
			fmt.Fprintf(os.Stderr, "loup baseline tighten: %v\n", err)
			return model.ExitRuntimeError
		}
		basePath := cfg.Verify.BaselinePath
		bl, err := verify.LoadBaselineFromDisk(repo.TopLevel, basePath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "loup baseline tighten: %v\n", err)
			return model.ExitRuntimeError
		}
		parser := astcore.NewParserWithRepo(repo.TopLevel)
		files, g, workingFiles := indexRepo(ctx, repo, parser)
		kbNotes, _ := indexDocs(ctx, repo, cfg, workingFiles)
		activeRules, _ := rules.LoadDir(repo.TopLevel)

		// Only boundary_deny custom rules are stateless; co_change / require_doc are diff-only and MUST be preserved!
		boundaryRuleIDs := make(map[string]bool)
		var boundaryOnly []model.RuleSpec
		for _, r := range activeRules {
			if r.Kind == model.RuleBoundaryDeny {
				boundaryOnly = append(boundaryOnly, r)
				boundaryRuleIDs["CUSTOM:"+strings.ToUpper(r.ID)] = true
			}
		}

		// Collect live stateless findings ONLY for the stateless allowlist (NEVER wipe diff-only baseline entries!).
		liveFindings := verify.CheckKBIntegrity(kbNotes, files, workingFiles, nil)
		statelessFiles := make(map[string]bool)
		for fp := range bl.Fingerprints {
			if lastColon := strings.LastIndexByte(fp, ':'); lastColon > 0 {
				if ruleID, rel, ok := splitFingerprintRuleAndPath(fp[:lastColon]); ok && rel != "" && isStatelessTightenRule(ruleID, boundaryRuleIDs) {
					statelessFiles[rel] = true
				}
			}
		}
		rawByPath := make(map[string][]byte)
		for _, f := range liveFindings {
			rel := filepath.ToSlash(f.File)
			if _, ok := rawByPath[rel]; !ok {
				if raw, rErr := repo.ReadWorkingFile(rel); rErr == nil {
					rawByPath[rel] = raw
				}
			}
		}
		factsByPath := make(map[string]*astcore.FileFacts, len(files))
		repoHasPostgres := false
		for _, ff := range files {
			if ff == nil {
				continue
			}
			factsByPath[filepath.ToSlash(ff.Path)] = ff
			for _, imp := range ff.Imports {
				li := strings.ToLower(imp.Target)
				if strings.Contains(li, "pgx") || strings.Contains(li, "postgres") || strings.Contains(li, "lib/pq") || strings.Contains(li, "psycopg") {
					repoHasPostgres = true
				}
			}
		}
		for rel := range statelessFiles {
			raw, rErr := repo.ReadWorkingFile(rel)
			if rErr != nil || len(raw) == 0 {
				continue
			}
			rawByPath[rel] = raw
			tf, _ := verify.CheckTextFile(rel, nil, raw)
			liveFindings = append(liveFindings, tf...)
			liveFindings = append(liveFindings, verify.CheckSilentFallbacks(rel, nil, raw)...)
			liveFindings = append(liveFindings, verify.CheckSQLMigrationSafety(rel, nil, raw, cfg.Verify.SQLDialect, repoHasPostgres)...)
		}
		if len(boundaryOnly) > 0 && g != nil && len(statelessFiles) > 0 {
			var changedList []string
			for rel := range statelessFiles {
				changedList = append(changedList, rel)
			}
			liveFindings = append(liveFindings, rules.Evaluate(boundaryOnly, rules.EvalContext{Graph: g, ChangedFiles: changedList})...)
		}
		liveBL := verify.BuildBaselineFromFindings(liveFindings, rawByPath, factsByPath)

		before := len(bl.Fingerprints)
		diffPreserved := 0
		kept := make(map[string]int, len(bl.Fingerprints))
		for fp, cnt := range bl.Fingerprints {
			lastColon := strings.LastIndexByte(fp, ':')
			if lastColon > 0 {
				ruleID, rel, ok := splitFingerprintRuleAndPath(fp[:lastColon])
				if ok && rel != "" {
					if _, statErr := os.Stat(filepath.Join(repo.TopLevel, filepath.FromSlash(rel))); statErr != nil {
						continue // File deleted -> retire entry!
					}
					if strings.HasPrefix(ruleID, "KB_") || isStatelessTightenRule(ruleID, boundaryRuleIDs) {
						if liveCnt := liveBL.Fingerprints[fp]; liveCnt > 0 {
							kept[fp] = min(cnt, liveCnt)
						}
						continue
					}
					diffPreserved++
				}
			}
			kept[fp] = cnt
		}
		bl.Fingerprints = kept
		outPath, wErr := verify.WriteBaseline(repo.TopLevel, basePath, bl)
		if wErr != nil {
			fmt.Fprintf(os.Stderr, "loup baseline tighten: %v\n", wErr)
			return model.ExitRuntimeError
		}
		fmt.Printf("loup baseline tighten: retired %d stale fingerprint(s) (%d -> %d; %d diff-only preserved) in %s\n",
			before-len(kept), before, len(kept), diffPreserved, filepath.ToSlash(outPath))
		return model.ExitOK

	default:
		fmt.Fprintln(os.Stderr, "usage: loup baseline <capture [--base <ref>] [--repo-kb] [--allow-dirty] | tighten>")
		return model.ExitRuntimeError
	}
}

func isStatelessTightenRule(ruleID string, boundaryRuleIDs map[string]bool) bool {
	up := strings.ToUpper(ruleID)
	switch up {
	case "HARDCODED_HOME_PATH", "ENV_SECRET_EXPOSED_TO_CLIENT", "SNAPSHOT_AUTO_UPDATE_FLAG",
		"UNSAFE_MCP_CONFIG", "SILENT_ERROR_FALLBACK", "SQL_DESTRUCTIVE_DROP", "SQL_UNSAFE_NOT_NULL":
		return true
	}
	return boundaryRuleIDs[up]
}

func splitFingerprintRuleAndPath(prefix string) (ruleID, rel string, ok bool) {
	prefix = strings.TrimPrefix(prefix, "ast:")
	for _, pref := range []string{"CUSTOM:", "ASTGREP:", "WORKTREE:"} {
		if strings.HasPrefix(prefix, pref) {
			rest := prefix[len(pref):]
			if sub, pathPart, found := strings.Cut(rest, ":"); found {
				return pref + sub, pathPart, true
			}
		}
	}
	return strings.Cut(prefix, ":")
}
