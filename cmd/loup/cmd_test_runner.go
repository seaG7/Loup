package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/digest"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
)

// cmdTest implements `loup test [--base <ref>] [--dry-run] [--allow-wrappers] [--budget N] [--no-record]`:
// computes diff-scoped paired tests via CSR symbol blast radius and runs each structured command directly
// via exec.CommandContext (zero shell string parsing!) with Loup wrap compression on PASS / Repair Brief on FAIL.
func cmdTest(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	baseFlag := fs.String("base", "", "Base git ref (default: working tree against HEAD or merge-base)")
	dryRun := fs.Bool("dry-run", false, "Print selected test files and commands without executing them")
	allowWrappers := fs.Bool("allow-wrappers", false, "Allow executing modified local repo wrappers (./gradlew, ./vendor/bin/phpunit)")
	budget := fs.Int("budget", 1500, "Max token budget for failure Repair Brief (~4 chars/token)")
	noRecord := fs.Bool("no-record", false, "Skip local runs.jsonl telemetry recording")
	args = reorderFlags(args, map[string]bool{"base": true, "budget": true})
	if err := fs.Parse(args); err != nil {
		return model.ExitRuntimeError
	}

	repo, cfg, err := openRepoAndConfig(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "loup test: %v\n", err)
		return model.ExitRuntimeError
	}
	changes, _, _, _, code := resolveDiffChanges(ctx, repo, cfg, *baseFlag, false)
	if code != -1 {
		return code
	}
	if len(changes) == 0 {
		fmt.Println("loup test: 0 changed files — nothing to test.")
		return model.ExitOK
	}

	parser := astcore.NewParserWithRepo(repo.TopLevel)
	files, g, workingFiles := indexRepo(ctx, repo, parser)
	changedPaths := make([]string, 0, len(changes))
	for _, ch := range changes {
		changedPaths = append(changedPaths, ch.Path)
	}
	impacted := append([]string{}, changedPaths...)
	if g != nil {
		impacted = append(impacted, g.BlastRadius(changedPaths, 2)...)
	}
	pairedTests := graph.FindPairedTests(g, files, workingFiles, impacted)
	specs := graph.InferTestCommandSpecs(repo.TopLevel, pairedTests)
	if len(specs) == 0 {
		fmt.Printf("loup test: no paired tests matched %d changed file(s).\n", len(changedPaths))
		return model.ExitOK
	}

	if *dryRun {
		fmt.Printf("loup test --dry-run (%d paired test file(s), %d command(s)):\n", len(pairedTests), len(specs))
		for _, spec := range specs {
			fmt.Printf("  $ %s\n", spec.ShellString())
		}
		return model.ExitOK
	}

	wrapBranch := "HEAD"
	if br := repo.CurrentBranch(ctx); br != "" {
		wrapBranch = br
	}
	cacheDir := repo.CacheDir()

	for _, spec := range specs {
		if spec.UsesLocalWrapper && !*allowWrappers {
			if !isLocalWrapperCleanAgainstHEAD(ctx, repo, spec.Bin) {
				fmt.Fprintf(os.Stderr, "loup test: refusing to execute modified/untracked local wrapper %q without --allow-wrappers\n", spec.Bin)
				return model.ExitRuntimeError
			}
		}

		cmdStr := spec.ShellString()
		fullArgs := append([]string{spec.Bin}, spec.Args...)
		_, cmdClass := digest.ClassifyCommand(fullArgs)

		start := time.Now()
		cmd := exec.CommandContext(ctx, spec.Bin, spec.Args...)
		cmd.Dir = repo.TopLevel
		cmd.Env = append(os.Environ(), "LOUP_IN_WRAP=1")
		var outBuf bytes.Buffer
		cmd.Stdout = &outBuf
		cmd.Stderr = &outBuf
		runErr := cmd.Run()
		elapsed := time.Since(start)

		raw := outBuf.Bytes()
		rawLines := bytes.Count(raw, []byte{'\n'})
		if len(raw) > 0 && raw[len(raw)-1] != '\n' {
			rawLines++
		}
		exitCode := 0
		if runErr != nil {
			var ee *exec.ExitError
			if errors.As(runErr, &ee) {
				exitCode = ee.ExitCode()
			} else {
				fmt.Fprintf(os.Stderr, "loup test: exec %s: %v\n", spec.Bin, runErr)
				return model.ExitRuntimeError
			}
		}

		if exitCode == 0 {
			_, _ = digest.RecordWrapOutcome(cacheDir, wrapBranch, cmdClass, "", true)
			stats := summarizeWrapPassDiagnostics(raw)
			rendered := fmt.Sprintf("loup test PASS: %s (%d raw lines%s, %s)\n", cmdStr, rawLines, stats, elapsed.Round(time.Millisecond))
			if !*noRecord {
				brief := &digest.Brief{RawLines: rawLines, FailureClasses: map[model.FailureClass]int{}}
				recordDigestEvent(ctx, "wrap", cmdClass, cmdStr, brief, len(raw), rendered, false, false)
			}
			fmt.Print(rendered)
			continue
		}

		logID := ""
		if cacheDir != "" && len(raw) > 0 {
			logID, _ = digest.SaveWrapLog(cacheDir, fullArgs, raw)
		}
		brief := digest.ParseRawLog(raw)
		if len(brief.Failures) == 0 {
			cleanRaw := digest.StripANSI(strings.TrimRight(string(raw), "\r\n"))
			lines := strings.Split(cleanRaw, "\n")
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
		brief.EnrichWithSourceSnippetsDirs(repo.TopLevel, repo.TopLevel)
		rendered := brief.FormatTextWithBudget(*budget)
		loopBroken := false
		if cacheDir != "" && len(brief.Failures) > 0 {
			primarySig := strings.TrimSpace(brief.Failures[0].Source + ":" + brief.Failures[0].Title)
			if brief.Failures[0].Source == "wrap-exit" && brief.Failures[0].Details != "" {
				if errLine := firstMeaningfulErrorLine(brief.Failures[0].Details); errLine != "" {
					primarySig += " | " + errLine
				}
			}
			loopBroken, _ = digest.RecordWrapOutcome(cacheDir, wrapBranch, cmdClass, primarySig, false)
			if loopBroken {
				rendered += "\n" + digest.WrapThrashDiagnostic + "\n"
				if pivot := buildStrike3PivotBrief(repo.TopLevel, cacheDir, brief); pivot != "" {
					rendered += pivot
				}
			}
		}
		if logID != "" {
			rendered += fmt.Sprintf("\n[full log saved locally: `loup wrap recall %s --lines 1:80` or `--grep <pattern>`]\n", logID)
		}
		if brief.RawLines < rawLines {
			brief.RawLines = rawLines
		}
		if !*noRecord {
			recordDigestEvent(ctx, "wrap", cmdClass, cmdStr, brief, len(raw), rendered, false, loopBroken)
		}
		fmt.Print(rendered)
		return exitCode
	}
	return model.ExitOK
}

// isLocalWrapperCleanAgainstHEAD returns true ONLY when the wrapper file is tracked and clean in git.
func isLocalWrapperCleanAgainstHEAD(ctx context.Context, repo *gitrepo.Repo, bin string) bool {
	if repo == nil {
		return false
	}
	rel := strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(bin)), "./")
	if rel == "" || strings.Contains(rel, "..") {
		return false
	}
	// Must exist in HEAD commit!
	if _, err := repo.ShowFile(ctx, "HEAD", rel); err != nil {
		return false
	}
	cmd := exec.CommandContext(ctx, "git", "-C", repo.TopLevel, "status", "--porcelain", "--", rel)
	out, err := cmd.Output()
	if err != nil {
		return false
	}
	return len(bytes.TrimSpace(out)) == 0
}
