package main

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/seaG7/Loup/internal/astcore"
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
func runCheckAutoFix(repoRoot, headRef string, ciMode, fixTests, fixExternal, dryRun bool, parser astcore.Parser, changes []gitrepo.FileChange, rep *verify.Report) (int, int) {
	if ciMode || headRef != "" {
		fmt.Fprintln(os.Stderr, "loup check --fix: refused in --ci or commit-range mode (autofix operates strictly on local working tree)")
		return model.ExitRuntimeError, 0
	}
	if rep == nil {
		return model.ExitOK, 0
	}
	expectedHashes := make(map[string]string, len(rep.HeadRawByPath)+4)
	for p, raw := range rep.HeadRawByPath {
		sum := sha256.Sum256(gitrepo.NormalizeLF(raw))
		expectedHashes[filepath.ToSlash(p)] = hex.EncodeToString(sum[:])
	}
	// Seed ExpectedHashes for auxiliary target files (e.g. `.env.example` for ENV_VAR_UNDOCUMENTED) via os.OpenRoot!
	if root, rErr := os.OpenRoot(repoRoot); rErr == nil {
		defer root.Close()
		for _, f := range rep.Findings {
			if f.Fix == nil || f.Fix.File == "" {
				continue
			}
			rel := filepath.ToSlash(f.Fix.File)
			if _, ok := expectedHashes[rel]; !ok && filepath.IsLocal(filepath.FromSlash(rel)) {
				if raw, err := root.ReadFile(rel); err == nil {
					sum := sha256.Sum256(gitrepo.NormalizeLF(raw))
					expectedHashes[rel] = hex.EncodeToString(sum[:])
				}
			}
		}
	}
	allowedFiles := make(map[string]bool, len(changes))
	for _, ch := range changes {
		if ch.Kind != gitrepo.ChangeDeleted {
			allowedFiles[filepath.ToSlash(ch.Path)] = true
		}
	}
	res, err := verify.ApplyFixes(rep.Findings, verify.AutoFixOptions{
		RepoRoot:       repoRoot,
		FixTests:       fixTests,
		FixExternal:    fixExternal,
		DryRun:         dryRun,
		Parser:         parser,
		ExpectedHashes: expectedHashes,
		AllowedFiles:   allowedFiles,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "loup check --fix: %v\n", err)
		return model.ExitRuntimeError, 0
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
	for _, f := range res.AppliedFiles {
		fmt.Printf("  - %s\n", f)
	}
	for _, reason := range res.SkippedReason {
		fmt.Fprintf(os.Stderr, "  [skipped] %s\n", reason)
	}
	return model.ExitOK, res.AppliedEdits
}

func renderSARIF210Report(rep *verify.Report) error {
	return writeJSON(review.BuildSARIF210(rep.Findings, version))
}

func renderGitHubReviewReport(rep *verify.Report) error {
	return writeJSON(review.BuildGitHubInlineReviewScoped(rep.Findings, rep.Risk, rep.FilesChecked, rep.HeadRawByPath, rep.AddedLinesByPath))
}

func cmdRule(ctx context.Context, args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: loup rule <test | backtest [--last N]>")
		return model.ExitRuntimeError
	}
	if args[0] == "backtest" {
		return cmdTuneRule(ctx, args)
	}
	if args[0] != "test" {
		fmt.Fprintln(os.Stderr, "usage: loup rule <test | backtest [--last N]>")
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
