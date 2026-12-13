package main

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/seaG7/Loup/internal/analytics"
	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/digest"
	"github.com/seaG7/Loup/internal/docs"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
	"github.com/seaG7/Loup/internal/rules"
	"github.com/seaG7/Loup/internal/view"
)

func cmdDocs(ctx context.Context, args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: loup docs <update|check|sync|audit>")
		return model.ExitRuntimeError
	}
	sub := args[0]
	if sub == "sync" {
		sub = "update"
	} else if sub == "audit" {
		sub = "check"
	}
	if sub != "update" && sub != "check" {
		fmt.Fprintln(os.Stderr, "usage: loup docs <update|check|sync|audit>")
		return model.ExitRuntimeError
	}
	repo, cfg, err := openRepoAndConfig(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "loup docs: %v\n", err)
		return model.ExitRuntimeError
	}
	files, g, _ := indexRepo(ctx, repo, astcore.NewParserWithRepo(repo.TopLevel))
	co := gitrepo.LoadCodeowners(repo.TopLevel)
	mermaidDiagram := view.Render(g, view.Options{
		Format:   "mermaid",
		MaxNodes: cfg.View.MaxNodes,
		MaxEdges: cfg.View.MaxEdges,
	})
	enrich := buildDocsEnrichment(ctx, repo, cfg, files, g, sub == "update")

	if sub == "check" {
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

	res, err := docs.UpdateAllWithEnrichment(repo.TopLevel, cfg, g, files, co, mermaidDiagram, enrich)
	if err != nil {
		fmt.Fprintf(os.Stderr, "loup docs update: %v\n", err)
		return model.ExitRuntimeError
	}
	fmt.Printf("loup docs update: wrote %d file(s) (AI context: ~%d tok, %d exports, %d routes)\n",
		len(res.FilesWritten), res.AIContextTokens, res.TotalExports, res.TotalRoutes)
	for _, f := range res.FilesWritten {
		fmt.Printf("  - %s\n", f)
	}
	return model.ExitOK
}

func buildDocsEnrichment(ctx context.Context, repo *gitrepo.Repo, cfg config.Config, files []*astcore.FileFacts, g *graph.Graph, includeMetrics bool) docs.DocsEnrichment {
	enrich := docs.DocsEnrichment{
		Commands: discoverRepoCommands(repo.TopLevel),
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

	surv, _ := analytics.ComputeCodeSurvival(ctx, repo.TopLevel, 90, 50)
	ent, _ := analytics.ComputeStructuralEntropy(ctx, repo.TopLevel, files, g, analytics.DefaultCoChangeOptions())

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
		events, _ := analytics.LoadRunEvents(repo.CacheDir())
		runM := analytics.AggregateRuns(events, customIDs, time.Now().UTC())
		fullRep := &analytics.FullReport{
			RepoName: filepath.Base(repo.TopLevel),
			Survival: surv,
			Entropy:  ent,
			Runs:     runM,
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

func cmdCtx(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("ctx", flag.ContinueOnError)
	budget := fs.Int("budget", 2000, "Max output token budget (~4 chars/token)")
	diffMode := fs.Bool("diff", false, "Build surgical context for current dirty diff (falls back to HEAD~1..HEAD if clean)")
	noInlineKB := fs.Bool("no-inline-kb", false, "Show KB note pointers only instead of inlining top 1-2 active KB notes")
	// Allow targets either before or after flags while strictly honoring `--` and boolean flags!
	var flagArgs, posArgs []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			posArgs = append(posArgs, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			flagArgs = append(flagArgs, a)
			// Only consume next token for value-taking flags (`--budget`, `-budget`)
			if (a == "--budget" || a == "-budget") && i+1 < len(args) {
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
	if len(posArgs) == 0 && !*diffMode {
		fmt.Fprintln(os.Stderr, "usage: loup ctx [--budget N] [--diff] [--no-inline-kb] [target1 target2 ...]")
		return model.ExitRuntimeError
	}
	repo, cfg, err := openRepoAndConfig(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "loup ctx: %v\n", err)
		return model.ExitRuntimeError
	}
	parser := astcore.NewParserWithRepo(repo.TopLevel)
	files, g, workingFiles := indexRepo(ctx, repo, parser)
	notes, sections := indexDocs(ctx, repo, cfg, workingFiles)
	if g != nil {
		g.AttachDocs(sections, notes)
	}

	var diffNote string
	var extraSeeds []string
	if *diffMode {
		changes, cErr := repo.DiffWorkingTree(ctx, "HEAD")
		if cErr != nil || len(changes) == 0 {
			if histChanges, hErr := repo.DiffRange(ctx, "HEAD~1", "HEAD"); hErr == nil && len(histChanges) > 0 {
				changes = histChanges
				diffNote = "working tree clean — showing context for last commit (HEAD~1..HEAD)"
			}
		} else {
			diffNote = fmt.Sprintf("working tree diff (%d changed file(s))", len(changes))
		}
		if len(changes) == 0 {
			fmt.Println("loup ctx --diff: no changed files in working tree or HEAD~1..HEAD.")
			return model.ExitOK
		}
		bulk := len(changes) > 20
		var diffTargets []string
		for _, ch := range changes {
			if bulk && isBulkSkippedPath(ch.Path) {
				continue
			}
			if ch.Kind == gitrepo.ChangeDeleted {
				// Deleted files are absent from live working-tree graph `g`: match remaining files' imports
				// against the deleted file's directory/stem so PPR still surfaces affected callers!
				extraSeeds = append(extraSeeds, findDeletedFileDependents(files, ch.Path)...)
				continue
			}
			diffTargets = append(diffTargets, ch.Path)
		}
		if len(diffTargets) == 0 && len(extraSeeds) > 0 {
			diffTargets = extraSeeds
		}
		posArgs = append(diffTargets, posArgs...)
	}

	fmt.Print(docs.ContextSliceMulti(repo.TopLevel, g, files, workingFiles, docs.ContextOptions{
		BudgetTokens:  *budget,
		Targets:       posArgs,
		Seeds:         extraSeeds,
		DiffNote:      diffNote,
		NoInlineKB:    *noInlineKB,
		KBDirs:        cfg.Docs.KBDirs,
		Notes:         notes,
		Sections:      sections,
		DocsPreloaded: true,
	}))
	return model.ExitOK
}

// findDeletedFileDependents scans remaining files' imports for references to a deleted file's directory or stem.
func findDeletedFileDependents(files []*astcore.FileFacts, deletedPath string) []string {
	del := strings.ReplaceAll(filepath.ToSlash(deletedPath), `\`, "/")
	dir := filepath.ToSlash(filepath.Dir(del))
	if dir == "." {
		dir = ""
	}
	base := filepath.Base(del)
	stem := strings.TrimSuffix(base, filepath.Ext(base))
	var out []string
	seen := make(map[string]bool)
	for _, f := range files {
		if f == nil || seen[f.Path] {
			continue
		}
		for _, imp := range f.Imports {
			t := strings.ReplaceAll(imp.Target, `\`, "/")
			if (dir != "" && (strings.HasSuffix(t, "/"+dir) || t == dir)) ||
				(stem != "" && (strings.HasSuffix(t, "/"+stem) || t == "./"+stem || t == "../"+stem)) {
				seen[f.Path] = true
				out = append(out, f.Path)
				break
			}
		}
	}
	slices.Sort(out)
	return out
}

func isBulkSkippedPath(rel string) bool {
	l := strings.ToLower(filepath.Base(rel))
	switch l {
	case "go.sum", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "cargo.lock", "poetry.lock", "uv.lock":
		return true
	}
	return strings.HasSuffix(l, ".pb.go") || strings.HasSuffix(l, ".gen.go") || strings.HasSuffix(l, ".min.js")
}

func cmdDigest(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("digest", flag.ContinueOnError)
	sarifPath := fs.String("sarif", "", "Path to SARIF 2.1.0 file")
	junitPath := fs.String("junit", "", "Path to JUnit XML file")
	goJSONPath := fs.String("go-test-json", "", "Path to go test -json output")
	squawkPath := fs.String("squawk", "", "Path to squawk --reporter=json output")
	oasPath := fs.String("oasdiff", "", "Path to oasdiff breaking --format json output")
	astGrepPath := fs.String("ast-grep", "", "Path to ast-grep scan --json=compact output")
	trufflePath := fs.String("trufflehog", "", "Path to trufflehog --json output")
	biomePath := fs.String("biome", "", "Path to biome check --reporter=json output")
	fromGH := fs.String("from-gh", "", "Fetch failed GitHub Actions run logs: owner/repo:run_id (opt-in network)")
	budget := fs.Int("budget", 3000, "Max output token budget (~4 chars/token)")
	record := fs.Bool("record", true, "Append digest telemetry to local <git-dir>/loup/runs.jsonl (default true)")
	noRecord := fs.Bool("no-record", false, "Skip automatic telemetry recording to <git-dir>/loup/runs.jsonl")
	format := fs.String("format", "text", "Output format: text | json")
	if err := fs.Parse(args); err != nil {
		return model.ExitRuntimeError
	}
	if err := validateFormat(*format, "text", "json"); err != nil {
		fmt.Fprintf(os.Stderr, "loup digest: %v\n", err)
		return model.ExitRuntimeError
	}

	var brief *digest.Brief
	var rawBytes int
	switch {
	case *fromGH != "":
		ownerRepo, runID, ok := strings.Cut(*fromGH, ":")
		if !ok {
			fmt.Fprintln(os.Stderr, "loup digest: --from-gh requires owner/repo:run_id")
			return model.ExitRuntimeError
		}
		offlineCfg := config.Default()
		config.NormalizeAndApplyEnv(&offlineCfg)
		if offlineCfg.IsOffline() {
			fmt.Fprintln(os.Stderr, "loup digest --from-gh: blocked by LOUP_OFFLINE=1")
			return model.ExitRuntimeError
		}
		if cwd, cwdErr := os.Getwd(); cwdErr == nil {
			if repo, gErr := gitrepo.Open(ctx, cwd); gErr == nil {
				repoCfg, cErr := config.Load(repo.TopLevel)
				if cErr != nil {
					fmt.Fprintf(os.Stderr, "loup digest --from-gh: refusing network call with unreadable %s: %v\n", config.DefaultFileName, cErr)
					return model.ExitRuntimeError
				}
				if repoCfg.IsOffline() {
					fmt.Fprintln(os.Stderr, "loup digest --from-gh: blocked by offline = true in loup.toml")
					return model.ExitRuntimeError
				}
			} else if _, statErr := os.Stat(filepath.Join(cwd, config.DefaultFileName)); statErr == nil {
				repoCfg, cErr := config.Load(cwd)
				if cErr != nil || repoCfg.IsOffline() {
					fmt.Fprintf(os.Stderr, "loup digest --from-gh: blocked by %s\n", config.DefaultFileName)
					return model.ExitRuntimeError
				}
			}
		}
		raw, err := digest.FetchFailedGitHubRunLogs(ctx, ownerRepo, runID, cmp.Or(os.Getenv("GITHUB_TOKEN"), os.Getenv("GH_TOKEN")), false)
		if err != nil {
			fmt.Fprintf(os.Stderr, "loup digest --from-gh: %v\n", err)
			return model.ExitRuntimeError
		}
		rawBytes += len(raw)
		brief = digest.ParseRawLog(raw)
	case *junitPath != "":
		raw, err := os.ReadFile(*junitPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "loup digest: %v\n", err)
			return model.ExitRuntimeError
		}
		rawBytes += len(raw)
		brief, err = digest.ParseJUnitXML(raw)
		if err != nil {
			fmt.Fprintf(os.Stderr, "loup digest: %v\n", err)
			return model.ExitRuntimeError
		}
	case *goJSONPath != "":
		raw, err := os.ReadFile(*goJSONPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "loup digest: %v\n", err)
			return model.ExitRuntimeError
		}
		rawBytes += len(raw)
		brief = digest.ParseGoTestJSON(raw)
	default:
		brief = &digest.Brief{FailureClasses: make(map[model.FailureClass]int)}
		if *sarifPath == "" && *squawkPath == "" && *oasPath == "" && *astGrepPath == "" && *trufflePath == "" && *biomePath == "" {
			raw, err := io.ReadAll(io.LimitReader(os.Stdin, 32*1024*1024))
			if err != nil {
				fmt.Fprintf(os.Stderr, "loup digest: %v\n", err)
				return model.ExitRuntimeError
			}
			rawBytes += len(raw)
			brief = digest.ParseRawLog(raw)
		}
	}

	for _, pair := range []struct {
		p     string
		fn    func([]byte) ([]model.Finding, error)
		class model.FailureClass
	}{
		{*sarifPath, digest.ParseSARIF, model.FailLintStyle},
		{*squawkPath, digest.ParseSquawkJSON, model.FailContractBreak},
		{*oasPath, digest.ParseOASDiffJSON, model.FailContractBreak},
		{*astGrepPath, digest.ParseAstGrepJSON, model.FailIntegrityBlock},
		{*trufflePath, digest.ParseTrufflehogJSON, model.FailIntegrityBlock},
		{*biomePath, digest.ParseBiomeJSON, model.FailLintStyle},
	} {
		if pair.p == "" {
			continue
		}
		raw, err := os.ReadFile(pair.p)
		if err != nil {
			fmt.Fprintf(os.Stderr, "loup digest: %v\n", err)
			return model.ExitRuntimeError
		}
		rawBytes += len(raw)
		fs, err := pair.fn(raw)
		if err != nil {
			fmt.Fprintf(os.Stderr, "loup digest: %v\n", err)
			return model.ExitRuntimeError
		}
		brief.ToolFindings = append(brief.ToolFindings, fs...)
		if len(fs) > 0 {
			if brief.FailureClasses == nil {
				brief.FailureClasses = make(map[model.FailureClass]int)
			}
			brief.FailureClasses[pair.class] += len(fs)
		}
	}

	// Best-effort 5-line source snippet enrichment when running inside a repository.
	if cwd, err := os.Getwd(); err == nil {
		if repo, rErr := gitrepo.Open(ctx, cwd); rErr == nil {
			brief.EnrichWithSourceSnippets(repo.TopLevel)
		} else {
			brief.EnrichWithSourceSnippets(cwd)
		}
	}

	explicitRecord := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "record" {
			explicitRecord = true
		}
	})
	if *format == "json" {
		jsonBytes, err := json.MarshalIndent(brief, "", "  ")
		if err != nil {
			fmt.Fprintf(os.Stderr, "loup digest: %v\n", err)
			return model.ExitRuntimeError
		}
		if *record && !*noRecord {
			recordDigestEvent(ctx, "digest", brief, rawBytes, string(jsonBytes), explicitRecord)
		}
		fmt.Println(string(jsonBytes))
		return model.ExitOK
	}
	rendered := brief.FormatTextWithBudget(*budget)
	if *record && !*noRecord {
		recordDigestEvent(ctx, "digest", brief, rawBytes, rendered, explicitRecord)
	}
	fmt.Print(rendered)
	return model.ExitOK
}

// cmdWrap executes a command and distills its output for AI/CI loops (60-90% token savings, $0 LLM).
// On exit 0: emits a 1-line PASS summary. On failure: emits a clustered Repair Brief + 5-line source snippets
// and preserves the child command's exact non-zero exit code.
func cmdWrap(ctx context.Context, args []string) int {
	// Parse wrap flags first (flag.FlagSet stops cleanly at the first non-flag or `--`, handling `--budget 800 go test` AND `--bogus`!).
	fs := flag.NewFlagSet("wrap", flag.ContinueOnError)
	budget := fs.Int("budget", 3000, "Max failure output token budget (~4 chars/token)")
	record := fs.Bool("record", true, "Record run outcome to local <git-dir>/loup/runs.jsonl (default true)")
	noRecord := fs.Bool("no-record", false, "Skip automatic telemetry recording to <git-dir>/loup/runs.jsonl")
	if err := fs.Parse(args); err != nil {
		return model.ExitRuntimeError
	}
	explicitRecord := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "record" {
			explicitRecord = true
		}
	})
	childArgs := fs.Args()
	if len(childArgs) == 0 {
		fmt.Fprintln(os.Stderr, "usage: loup wrap [--budget N] [--no-record] -- <command> [args...]")
		return model.ExitRuntimeError
	}

	start := time.Now()
	cmd := exec.CommandContext(ctx, childArgs[0], childArgs[1:]...)
	cmd.Env = append(os.Environ(), "LOUP_IN_WRAP=1")
	cmd.WaitDelay = 3 * time.Second
	capBuf := newHeadTailBuffer(16*1024*1024, 16*1024*1024)
	cmd.Stdout = capBuf
	cmd.Stderr = capBuf
	err := cmd.Run()
	elapsed := time.Since(start).Round(time.Millisecond)
	raw := capBuf.Bytes()
	rawLines := capBuf.TotalLines()

	cmdStr := strings.Join(childArgs, " ")
	if err == nil {
		summary := fmt.Sprintf("loup wrap: PASS (%s | %d lines suppressed | %s)\n", cmdStr, rawLines, elapsed)
		if *record && !*noRecord {
			recordDigestEvent(ctx, "wrap", &digest.Brief{
				RawLines:       max(rawLines, 1),
				OutLines:       1,
				FailureClasses: map[model.FailureClass]int{},
			}, len(raw), summary, explicitRecord)
		}
		fmt.Print(summary)
		return model.ExitOK
	}

	exitCode := 1
	if ee, ok := errors.AsType[*exec.ExitError](err); ok {
		// Preserve positive exit codes AND still distill crash/OOM/SIGKILL logs when ExitCode() == -1!
		if ee.ExitCode() > 0 {
			exitCode = ee.ExitCode()
		}
	} else {
		fmt.Fprintf(os.Stderr, "loup wrap: failed to execute %q: %v\n", childArgs[0], err)
		return model.ExitRuntimeError
	}

	brief := digest.ParseRawLog(raw)
	if len(brief.Failures) == 0 {
		// Child exited non-zero without recognized failure keywords: preserve last <=40 lines cleanly!
		lines := strings.Split(strings.TrimRight(string(raw), "\r\n"), "\n")
		if len(lines) > 40 {
			lines = lines[len(lines)-40:]
		}
		fc := model.FailTestAssertion
		brief.FailureClasses[fc]++
		brief.Failures = append(brief.Failures, digest.FailureItem{
			Source:       "wrap-exit",
			FailureClass: fc,
			Title:        fmt.Sprintf("Command exited with code %d: %s", exitCode, cmdStr),
			Details:      strings.Join(lines, "\n"),
			ReproCmd:     cmdStr,
		})
	} else {
		for i := range brief.Failures {
			if brief.Failures[i].ReproCmd == "" {
				brief.Failures[i].ReproCmd = cmdStr
			}
		}
	}

	if cwd, cErr := os.Getwd(); cErr == nil {
		if repo, rErr := gitrepo.Open(ctx, cwd); rErr == nil {
			brief.EnrichWithSourceSnippets(repo.TopLevel)
		} else {
			brief.EnrichWithSourceSnippets(cwd)
		}
	}

	rendered := brief.FormatTextWithBudget(*budget)
	if brief.RawLines < rawLines {
		brief.RawLines = rawLines
	}
	if *record && !*noRecord {
		recordDigestEvent(ctx, "wrap", brief, len(raw), rendered, explicitRecord)
	}
	fmt.Print(rendered)
	return exitCode
}

func recordDigestEvent(ctx context.Context, source string, brief *digest.Brief, rawBytes int, rendered string, logErrors bool) {
	repo, cfg, err := openRepoAndConfig(ctx)
	if err != nil || !cfg.Analytics.Enabled {
		return
	}
	headSHA, _ := repo.HeadSHA(ctx)
	passed := len(brief.Failures) == 0 && len(brief.ToolFindings) == 0
	outLines := strings.Count(rendered, "\n")
	tokensSaved := 0
	if rawBytes > len(rendered) {
		tokensSaved = (rawBytes - len(rendered)) / 4
	}
	if wErr := analytics.AppendRunEvent(repo.CacheDir(), model.CommitRunEvent{
		SchemaVersion:  1,
		Timestamp:      time.Now().UTC(),
		Branch:         repo.CurrentBranch(ctx),
		CommitSHA:      headSHA,
		Source:         source,
		Passed:         passed,
		FailureClasses: brief.FailureClasses,
		DigestRawLines: max(brief.RawLines, 1),
		DigestOutLines: outLines,
		TokensSavedEst: tokensSaved,
	}); wErr != nil && logErrors {
		fmt.Fprintf(os.Stderr, "loup %s: record telemetry: %v\n", source, wErr)
	}
}

// headTailBuffer safely captures up to headLimit + tailLimit bytes (mutex-protected),
// preserving BOTH early build headers and final crash/failure tails on >32 MB logs!
type headTailBuffer struct {
	mu        sync.Mutex
	head      bytes.Buffer
	headLimit int
	tail      []byte
	tailLimit int
	truncated bool
	lines     int
	lastByte  byte
	hasBytes  bool
}

func newHeadTailBuffer(headLimit, tailLimit int) *headTailBuffer {
	return &headTailBuffer{headLimit: headLimit, tailLimit: tailLimit}
}

func (b *headTailBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	origLen := len(p)
	if origLen == 0 {
		return 0, nil
	}
	b.lines += bytes.Count(p, []byte{'\n'})
	b.lastByte = p[origLen-1]
	b.hasBytes = true

	rem := b.headLimit - b.head.Len()
	if rem > 0 {
		if len(p) <= rem {
			b.head.Write(p)
			return origLen, nil
		}
		b.head.Write(p[:rem])
		p = p[rem:]
	}
	if b.tailLimit <= 0 {
		b.truncated = true
		return origLen, nil
	}
	if len(p) >= b.tailLimit {
		b.truncated = true
		b.tail = append(b.tail[:0], p[len(p)-b.tailLimit:]...)
	} else {
		b.tail = append(b.tail, p...)
		if len(b.tail) > b.tailLimit {
			b.truncated = true
			overflow := len(b.tail) - b.tailLimit
			copy(b.tail, b.tail[overflow:])
			b.tail = b.tail[:b.tailLimit]
		}
	}
	return origLen, nil
}

func (b *headTailBuffer) TotalLines() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.hasBytes && b.lastByte != '\n' {
		return b.lines + 1
	}
	return b.lines
}

func (b *headTailBuffer) Bytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.tail) == 0 {
		return bytes.Clone(b.head.Bytes())
	}
	var out bytes.Buffer
	out.Write(b.head.Bytes())
	if b.truncated {
		out.WriteString("\n... (middle output omitted by loup wrap 32MB cap) ...\n")
	}
	out.Write(b.tail)
	return out.Bytes()
}
