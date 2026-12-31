package main

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/model"
	"github.com/seaG7/Loup/internal/review"
	"github.com/seaG7/Loup/internal/rules"
	"github.com/seaG7/Loup/internal/verify"
)

// runCheckAutoFix enforces ALL Spec §2.1 safety guards for `loup check --fix`:
//   - Refuses `--ci` or commit ranges (`headRef != ""`) with ExitRuntimeError (local working-tree only!)
//   - Uses trusted BaseRef rules already verified in `rep`
//   - Captures SHA-256 hashes of parsed HeadRawByPath for TOCTOU protection
//   - Applies edits via verify.ApplyFixes (os.OpenRoot, hard-deny policy/AI/gen/test, post-fix parse verification).
func runCheckAutoFix(repoRoot, headRef string, trustedCfg config.Config, ciMode, fixTests, fixExternal, dryRun bool, parser astcore.Parser, changes []gitrepo.FileChange, rep *verify.Report) (int, int, map[string]bool) {
	if ciMode || headRef != "" {
		fmt.Fprintln(os.Stderr, "loup check --fix: refused in --ci or commit-range mode (autofix operates strictly on local working tree)")
		return model.ExitRuntimeError, 0, nil
	}
	if rep == nil {
		return model.ExitOK, 0, nil
	}
	allowedFiles := make(map[string]bool, len(changes)+2)
	for _, ch := range changes {
		if ch.Kind != gitrepo.ChangeDeleted {
			allowedFiles[filepath.ToSlash(ch.Path)] = true
		}
	}
	expectedHashes := buildAutofixExpectedHashes(repoRoot, rep, allowedFiles)
	res, err := verify.ApplyFixes(rep.Findings, verify.AutoFixOptions{
		RepoRoot:       repoRoot,
		Config:         trustedCfg,
		FixTests:       fixTests,
		FixExternal:    fixExternal,
		DryRun:         dryRun,
		Parser:         parser,
		ExpectedHashes: expectedHashes,
		AllowedFiles:   allowedFiles,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "loup check --fix: %v\n", err)
		return model.ExitRuntimeError, 0, nil
	}
	modeTag := "applied"
	if dryRun {
		modeTag = "dry-run"
	}
	fmt.Printf("loup check --fix (%s): %d edit(s) across %d file(s)", modeTag, res.AppliedEdits, len(res.AppliedFiles))
	if res.SkippedEdits > 0 {
		fmt.Printf(" (%d skipped)", res.SkippedEdits)
	}
	fmt.Println()
	appliedSet := make(map[string]bool, len(res.AppliedFiles))
	for _, f := range res.AppliedFiles {
		fmt.Printf("  - %s\n", f)
		appliedSet[filepath.ToSlash(f)] = true
	}
	for _, reason := range res.SkippedReason {
		fmt.Fprintf(os.Stderr, "  [skipped] %s\n", reason)
	}
	return model.ExitOK, res.AppliedEdits, appliedSet
}

func renderSARIF210Report(rep *verify.Report) error {
	return writeJSON(review.BuildSARIF210WithRaw(rep.Findings, resolveVersion(), rep.HeadRawByPath))
}

func renderGitHubReviewReport(rep *verify.Report) error {
	return renderGitHubReviewReportWithOpts(rep, "", nil)
}

func renderGitHubReviewReportWithOpts(rep *verify.Report, eventOverride string, pkt *review.Packet) error {
	return writeJSON(review.BuildGitHubInlineReviewWithOptions(rep.Findings, rep.Risk, rep.FilesChecked, rep.HeadRawByPath, rep.AddedLinesByPath, review.GitHubReviewOptions{
		EventOverride: eventOverride,
		Packet:        pkt,
	}))
}

func cmdRule(ctx context.Context, args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: loup check rule <test | backtest [--last N] [--pack <name>] [--rule <id>] | pack <list|show|eject>>")
		return model.ExitRuntimeError
	}
	if isHelpArg(args[0]) {
		fmt.Println("usage: loup check rule <test | backtest [--last N] [--pack <name>] [--rule <id>] | pack <list|show|eject>>")
		return model.ExitOK
	}
	switch args[0] {
	case "backtest":
		return cmdRuleBacktest(ctx, args[1:])
	case "pack":
		return cmdRulePack(ctx, args[1:])
	case "test":
		if len(args) > 1 && isHelpArg(args[1]) {
			fmt.Println("usage: loup check rule test")
			return model.ExitOK
		}
	default:
		fmt.Fprintln(os.Stderr, "usage: loup check rule <test | backtest [--last N] [--pack <name>] [--rule <id>] | pack <list|show|eject>>")
		return model.ExitRuntimeError
	}
	repo, _, err := openRepoAndConfig(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "loup check rule test: %v\n", err)
		return model.ExitRuntimeError
	}
	specs, err := rules.LoadDir(repo.TopLevel)
	if err != nil {
		fmt.Fprintf(os.Stderr, "loup check rule test: %v\n", err)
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

func cmdRulePack(ctx context.Context, args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: loup check rule pack <list | show <pack> | eject <pack> [--out <path>]>")
		return model.ExitRuntimeError
	}
	if isHelpArg(args[0]) {
		fmt.Println("usage: loup check rule pack <list | show <pack> | eject <pack> [--out <path>]>")
		return model.ExitOK
	}
	switch args[0] {
	case "list":
		if len(args) > 1 && isHelpArg(args[1]) {
			fmt.Println("usage: loup check rule pack list")
			return model.ExitOK
		}
		active := make(map[string]bool)
		if _, cfg, err := openRepoAndConfig(ctx); err == nil {
			for _, p := range cfg.Verify.Packs {
				active[strings.ToLower(strings.TrimSpace(p))] = true
			}
		}
		fmt.Println("=== LOUP ANTI-AI-SLOP PACKS ===")
		for _, pk := range rules.BuiltinPacks() {
			status := "inactive"
			if active[pk.Name] {
				status = "ACTIVE"
			}
			fmt.Printf("  %-18s [%-11s | %-8s | %d rule(s)] — %s\n", pk.Name, pk.Kind, status, len(pk.Rules), pk.Description)
		}
		return model.ExitOK

	case "show":
		if len(args) > 1 && isHelpArg(args[1]) {
			fmt.Println("usage: loup check rule pack show <pack>")
			return model.ExitOK
		}
		if len(args) < 2 {
			fmt.Fprintln(os.Stderr, "usage: loup check rule pack show <code-slop-strict>")
			return model.ExitRuntimeError
		}
		pk, ok := rules.GetPack(args[1])
		if !ok {
			fmt.Fprintf(os.Stderr, "loup check rule pack show: unknown pack %q\n", args[1])
			return model.ExitRuntimeError
		}
		fmt.Printf("=== PACK: %s (%s) ===\n%s\n", pk.Name, pk.Kind, pk.Description)
		if len(pk.Rules) == 0 {
			fmt.Println("  (built-in Go threshold preset — enable via `[verify] packs = [\"code-slop-strict\"]` in loup.toml)")
			return model.ExitOK
		}
		for _, r := range pk.Rules {
			fmt.Printf("  - %-26s kind=%-16s sev=%s — %s\n", r.ID, r.Kind, r.Severity, r.Description)
		}
		return model.ExitOK

	case "eject":
		if len(args) > 1 && isHelpArg(args[1]) {
			fmt.Println("usage: loup check rule pack eject <pack> [--out .loup/rules/<pack>.toml]")
			return model.ExitOK
		}
		if len(args) < 2 {
			fmt.Fprintln(os.Stderr, "usage: loup check rule pack eject <pack> [--out .loup/rules/<pack>.toml]")
			return model.ExitRuntimeError
		}
		packName := strings.ToLower(strings.TrimSpace(args[1]))
		fs := flag.NewFlagSet("check rule pack eject", flag.ContinueOnError)
		outPath := fs.String("out", "", "Output TOML file path (default: .loup/rules/<pack>.toml)")
		if code, ok := parseFlags(fs, args[2:]); !ok {
			return code
		}
		tomlStr, err := rules.EjectPackTOML(packName)
		if err != nil {
			fmt.Fprintf(os.Stderr, "loup check rule pack eject: %v\n", err)
			return model.ExitRuntimeError
		}
		repo, _, rErr := openRepoAndConfig(ctx)
		if rErr != nil {
			fmt.Fprintf(os.Stderr, "loup check rule pack eject: %v\n", rErr)
			return model.ExitRuntimeError
		}
		dst := strings.TrimSpace(*outPath)
		if dst == "" {
			dst = filepath.Join(repo.TopLevel, ".loup", "rules", packName+".toml")
		} else if !filepath.IsAbs(dst) {
			dst = filepath.Join(repo.TopLevel, filepath.FromSlash(dst))
		}
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			fmt.Fprintf(os.Stderr, "loup check rule pack eject: %v\n", err)
			return model.ExitRuntimeError
		}
		if err := os.WriteFile(dst, []byte(tomlStr), 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "loup check rule pack eject: %v\n", err)
			return model.ExitRuntimeError
		}
		fmt.Printf("loup check rule pack eject: wrote editable pack rules to %s\n", dst)
		return model.ExitOK

	default:
		fmt.Fprintln(os.Stderr, "usage: loup check rule pack <list | show <pack> | eject <pack> [--out <path>]>")
		return model.ExitRuntimeError
	}
}

func cmdRuleBacktest(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("check rule backtest", flag.ContinueOnError)
	lastN := fs.Int("last", 50, "Number of first-parent commits to replay")
	packFlag := fs.String("pack", "", "Backtest a built-in declarative pack")
	ruleFlag := fs.String("rule", "", "Filter backtest to a specific rule ID")
	if code, ok := parseFlags(fs, args); !ok {
		return code
	}
	repo, _, err := openRepoAndConfig(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "loup check rule backtest: %v\n", err)
		return model.ExitRuntimeError
	}
	var specs []model.RuleSpec
	if strings.TrimSpace(*packFlag) != "" {
		pk, ok := rules.GetPack(*packFlag)
		if !ok {
			fmt.Fprintf(os.Stderr, "loup check rule backtest: unknown pack %q\n", *packFlag)
			return model.ExitRuntimeError
		}
		if pk.Kind != "declarative" {
			fmt.Fprintf(os.Stderr, "loup check rule backtest: pack %q is a built-in Go threshold preset (no declarative rules to backtest)\n", pk.Name)
			return model.ExitRuntimeError
		}
		specs = pk.Rules
	} else {
		specs, err = rules.LoadDir(repo.TopLevel)
		if err != nil {
			fmt.Fprintf(os.Stderr, "loup check rule backtest: %v\n", err)
			return model.ExitRuntimeError
		}
	}
	if rf := strings.TrimSpace(*ruleFlag); rf != "" {
		var filtered []model.RuleSpec
		for _, s := range specs {
			if strings.EqualFold(s.ID, rf) {
				filtered = append(filtered, s)
			}
		}
		specs = filtered
	}
	if len(specs) == 0 {
		fmt.Println("loup check rule backtest: 0 matching rules to replay")
		return model.ExitOK
	}
	_, g, _ := indexRepo(ctx, repo, astcore.NewParserWithRepo(repo.TopLevel))
	results, err := verify.BacktestRules(ctx, repo, g, specs, *lastN)
	if err != nil {
		fmt.Fprintf(os.Stderr, "loup check rule backtest: %v\n", err)
		return model.ExitRuntimeError
	}
	for _, res := range results {
		rate := 0.0
		if res.CommitsChecked > 0 {
			rate = float64(res.Hits) / float64(res.CommitsChecked) * 100
		}
		verdict := "SAFE TO PROMOTE (<1% hit rate)"
		if rate >= 1.0 {
			verdict = "KEEP ADVISORY / TUNE SCOPE"
		}
		fmt.Printf("  %-32s hits=%d/%d (%.1f%%)  [%s]\n", res.RuleID, res.Hits, res.CommitsChecked, rate, verdict)
	}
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

func hasAnyExportedSym(ff *astcore.FileFacts) bool {
	if ff == nil {
		return false
	}
	for _, s := range ff.Symbols {
		if s.Exported {
			return true
		}
	}
	return false
}

func exportedSymbolsChanged(base, head *astcore.FileFacts) bool {
	baseExp := make(map[string]string)
	for _, s := range base.Symbols {
		if s.Exported {
			baseExp[s.Kind+":"+s.Name] = s.Signature
		}
	}
	headExp := make(map[string]string)
	for _, s := range head.Symbols {
		if s.Exported {
			headExp[s.Kind+":"+s.Name] = s.Signature
		}
	}
	if len(baseExp) != len(headExp) {
		return true
	}
	for k, v := range baseExp {
		if headExp[k] != v {
			return true
		}
	}
	return false
}

// buildAutofixExpectedHashes computes TOCTOU SHA-256 hashes from rep.HeadRawByPath and safely allows/hashes
// auxiliary env-template files targeted by built-in ENV_VAR_UNDOCUMENTED fixes via os.OpenRoot!
func buildAutofixExpectedHashes(repoRoot string, rep *verify.Report, allowed map[string]bool) map[string]string {
	expected := make(map[string]string, len(rep.HeadRawByPath)+2)
	for rel, raw := range rep.HeadRawByPath {
		if len(raw) > 0 {
			sum := sha256.Sum256(gitrepo.NormalizeLF(raw))
			expected[filepath.ToSlash(rel)] = hex.EncodeToString(sum[:])
		}
	}
	if root, err := os.OpenRoot(repoRoot); err == nil {
		defer root.Close()
		for _, f := range rep.Findings {
			if f.Fix == nil || f.External || f.RuleID != "ENV_VAR_UNDOCUMENTED" {
				continue
			}
			rel := gitrepo.ToRepoRel(repoRoot, f.Fix.File)
			if rel == "" {
				continue
			}
			base := strings.ToLower(filepath.Base(rel))
			if base != ".env.example" && base != ".env.template" && base != ".env.sample" {
				continue
			}
			allowed[rel] = true
			if _, ok := expected[rel]; !ok {
				if raw, rErr := root.ReadFile(filepath.FromSlash(rel)); rErr == nil && len(raw) > 0 {
					sum := sha256.Sum256(gitrepo.NormalizeLF(raw))
					expected[rel] = hex.EncodeToString(sum[:])
				}
			}
		}
	}
	return expected
}
