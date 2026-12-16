package main

import (
	"cmp"
	"context"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
	"github.com/seaG7/Loup/internal/verify"
	"github.com/seaG7/Loup/internal/worktree"
)

// cmdWT orchestrates first-class parallel worktrees (`loup wt list|new|rm|prune|merge|claim|release`) in Layer 8
// so Layer-5 `internal/worktree` never imports sibling Layer-5 `internal/verify`!
func cmdWT(ctx context.Context, args []string) int {
	if len(args) == 0 {
		return cmdWTList(ctx, nil)
	}
	switch args[0] {
	case "list", "ls":
		return cmdWTList(ctx, args[1:])
	case "new", "add":
		return cmdWTNew(ctx, args[1:])
	case "rm", "remove":
		return cmdWTRemove(ctx, args[1:])
	case "prune":
		return cmdWTPrune(ctx, args[1:])
	case "merge":
		return cmdWTMerge(ctx, args[1:])
	case "claim":
		return cmdWTClaim(ctx, args[1:])
	case "release":
		return cmdWTRelease(ctx, args[1:])
	default:
		fmt.Fprintf(os.Stderr, "usage: loup wt <list|new|rm|prune|merge|claim|release>\n")
		return model.ExitRuntimeError
	}
}

func cmdWTList(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("wt list", flag.ContinueOnError)
	format := fs.String("format", "text", "Output format: text | json")
	noSemantic := fs.Bool("no-semantic", false, "Fast mode: skip graph semantic conflict scan")
	if err := fs.Parse(args); err != nil {
		return model.ExitRuntimeError
	}
	if err := validateFormat(*format, "text", "json"); err != nil {
		fmt.Fprintf(os.Stderr, "loup wt list: %v\n", err)
		return model.ExitRuntimeError
	}
	repo, cfg, err := openRepoAndConfig(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "loup wt list: %v\n", err)
		return model.ExitRuntimeError
	}
	defaultBranch := repo.ResolveDefaultBranch(ctx, "", cfg.Git.DefaultBranch)
	var g *graph.Graph
	if !*noSemantic {
		_, g, _ = indexRepo(ctx, repo, astcore.NewParserWithRepo(repo.TopLevel))
	}
	entries, err := worktree.ListStatus(ctx, repo, defaultBranch, g)
	if err != nil {
		fmt.Fprintf(os.Stderr, "loup wt list: %v\n", err)
		return model.ExitRuntimeError
	}
	leases := worktree.ListLeases(repo)
	if *format == "json" {
		if err := writeJSON(struct {
			Worktrees []worktree.StatusEntry `json:"worktrees"`
			Leases    []worktree.Lease       `json:"leases,omitempty"`
		}{Worktrees: entries, Leases: leases}); err != nil {
			return model.ExitRuntimeError
		}
		return model.ExitOK
	}
	fmt.Printf("=== LOUP WORKTREES (%d active, base=%s) ===\n", len(entries), defaultBranch)
	for _, e := range entries {
		curMark := " "
		if e.Current {
			curMark = "*"
		}
		conflict := "clean"
		if e.MergeConflict {
			conflict = fmt.Sprintf("CONFLICT(%d)", len(e.ConflictFiles))
		}
		overlap := ""
		if len(e.DirtyOverlap) > 0 {
			overlap = fmt.Sprintf(" dirty_overlap=%d", len(e.DirtyOverlap))
		}
		sem := ""
		if len(e.SemanticHits) > 0 {
			sem = fmt.Sprintf(" semantic=%d", len(e.SemanticHits))
		}
		fmt.Printf("%s %-24s %s  +%d/-%d  dirty=%-2d  merge=%-11s%s%s  (%s)\n",
			curMark, e.Branch, e.HEAD, e.Ahead, e.Behind, e.DirtyCount, conflict, overlap, sem, e.Path)
	}
	if len(leases) > 0 {
		fmt.Println("\nActive Soft Leases:")
		for _, l := range leases {
			fmt.Printf("  • %s: %s (expires %s)\n", l.Branch, strings.Join(l.Globs, ", "), l.ExpiresAt.Format(time.Kitchen))
		}
	}
	return model.ExitOK
}

func cmdWTNew(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("wt new", flag.ContinueOnError)
	baseFlag := fs.String("base", "", "Base git ref (defaults to HEAD)")
	pathFlag := fs.String("path", "", "Explicit target directory path for the new worktree")
	copyIgnored := fs.Bool("copy-ignored", false, "Copy confined ignored bootstrap files (.env*, <=1 MiB, 0o600)")
	execFlag := fs.String("exec", "", "Command to run inside new worktree via exec.Command (zero shell)")
	args = reorderFlags(args, map[string]bool{"base": true, "path": true, "exec": true})
	if err := fs.Parse(args); err != nil {
		return model.ExitRuntimeError
	}
	if fs.NArg() < 1 {
		fmt.Fprintln(os.Stderr, "usage: loup wt new <branch> [--base <ref>] [--path <dir>] [--copy-ignored] [--exec \"<cmd>\"]")
		return model.ExitRuntimeError
	}
	repo, _, err := openRepoAndConfig(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "loup wt new: %v\n", err)
		return model.ExitRuntimeError
	}
	var execArgs []string
	if strings.TrimSpace(*execFlag) != "" {
		var sErr error
		execArgs, sErr = splitExecArgs(*execFlag)
		if sErr != nil {
			fmt.Fprintf(os.Stderr, "loup wt new: invalid --exec: %v\n", sErr)
			return model.ExitRuntimeError
		}
	}
	wtPath, err := worktree.Create(ctx, repo, worktree.CreateOptions{
		Branch:      fs.Arg(0),
		BaseRef:     *baseFlag,
		Path:        *pathFlag,
		CopyIgnored: *copyIgnored,
		ExecArgs:    execArgs,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "loup wt new: %v\n", err)
		return model.ExitRuntimeError
	}
	copiedHooks := propagateLocalHooksToWorktree(ctx, repo, wtPath)
	if copiedHooks > 0 {
		fmt.Printf("loup wt new: created worktree %q -> %s (propagated %d local hook/config file(s))\n", fs.Arg(0), wtPath, copiedHooks)
	} else {
		fmt.Printf("loup wt new: created worktree %q -> %s\n", fs.Arg(0), wtPath)
	}
	return model.ExitOK
}

// propagateLocalHooksToWorktree safely copies untracked local Loup hook files (allowlisted, absent in dest,
// symlink-safe via os.OpenRoot, <=256 KiB, 0o600) AND `<srcCacheDir>/local.toml` into the new worktree.
func propagateLocalHooksToWorktree(ctx context.Context, srcRepo *gitrepo.Repo, dstPath string) int {
	if srcRepo == nil || dstPath == "" {
		return 0
	}
	const maxLocalHookBytes = 256 * 1024
	allowlist := []string{
		".claude/settings.local.json",
		".codex/hooks.json",
		".cursor/hooks.json",
		".opencode/plugins/loup-hook.js",
		".gemini/settings.json",
		".agents/hooks.json",
		".windsurf/hooks.json",
		".grok/hooks/loup.json",
	}
	srcRoot, err := os.OpenRoot(srcRepo.TopLevel)
	if err != nil {
		return 0
	}
	defer srcRoot.Close()
	dstRoot, err := os.OpenRoot(dstPath)
	if err != nil {
		return 0
	}
	defer dstRoot.Close()

	copied := 0
	for _, rel := range allowlist {
		// Copy ONLY if untracked in source repo (tracked files are already checked out by git worktree add!).
		if tracked, _ := srcRepo.ShowFile(ctx, "HEAD", rel); len(tracked) > 0 {
			continue
		}
		if _, existsDst := dstRoot.Stat(rel); existsDst == nil {
			continue
		}
		info, sErr := srcRoot.Stat(rel)
		if sErr != nil || info.IsDir() || info.Size() == 0 || info.Size() > maxLocalHookBytes {
			continue
		}
		raw, rErr := srcRoot.ReadFile(rel)
		if rErr != nil || len(raw) > maxLocalHookBytes {
			continue
		}
		if dir := filepath.Dir(rel); dir != "." && dir != "" {
			_ = os.MkdirAll(filepath.Join(dstPath, filepath.FromSlash(dir)), 0o755)
		}
		if wErr := dstRoot.WriteFile(rel, raw, 0o600); wErr == nil {
			copied++
		}
	}
	// Propagate `<srcCacheDir>/local.toml` into the new worktree's per-worktree cache dir if present.
	srcLocal := filepath.Join(srcRepo.CacheDir(), "local.toml")
	if info, err := os.Stat(srcLocal); err == nil && !info.IsDir() && info.Size() <= maxLocalHookBytes {
		if dstRepo, _, oErr := gitrepo.OpenFast(ctx, dstPath); oErr == nil && dstRepo != nil && dstRepo.CacheDir() != srcRepo.CacheDir() {
			dstLocal := filepath.Join(dstRepo.CacheDir(), "local.toml")
			if _, exists := os.Stat(dstLocal); os.IsNotExist(exists) {
				if raw, rErr := os.ReadFile(srcLocal); rErr == nil {
					_ = os.MkdirAll(dstRepo.CacheDir(), 0o755)
					if os.WriteFile(dstLocal, raw, 0o600) == nil {
						copied++
					}
				}
			}
		}
	}
	return copied
}

func cmdWTMerge(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("wt merge", flag.ContinueOnError)
	noVerify := fs.Bool("no-verify", false, "Skip loup check integrity gate before merging")
	keepFlag := fs.Bool("keep", false, "Keep sibling worktree and branch after merge")
	baseFlag := fs.String("base", "", "Target branch to merge into (defaults to current branch)")
	args = reorderFlags(args, map[string]bool{"base": true})
	if err := fs.Parse(args); err != nil {
		return model.ExitRuntimeError
	}
	if fs.NArg() < 1 {
		fmt.Fprintln(os.Stderr, "usage: loup wt merge <branch> [--no-verify] [--keep]")
		return model.ExitRuntimeError
	}
	branch := strings.TrimSpace(fs.Arg(0))
	if branch == "" || strings.HasPrefix(branch, "-") {
		fmt.Fprintf(os.Stderr, "loup wt merge: invalid branch name %q\n", branch)
		return model.ExitRuntimeError
	}

	repo, cfg, err := openRepoAndConfig(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "loup wt merge: %v\n", err)
		return model.ExitRuntimeError
	}
	curBranch := repo.CurrentBranch(ctx)
	targetRef := cmp.Or(strings.TrimSpace(*baseFlag), curBranch)
	if targetRef == "" || strings.HasPrefix(targetRef, "-") {
		fmt.Fprintf(os.Stderr, "loup wt merge: invalid target branch %q\n", targetRef)
		return model.ExitRuntimeError
	}
	if strings.TrimSpace(*baseFlag) != "" && curBranch != "" && targetRef != curBranch {
		fmt.Fprintf(os.Stderr, "loup wt merge: current branch is %q, not --base %q — run `git checkout %s` first\n", curBranch, targetRef, targetRef)
		return model.ExitRuntimeError
	}

	// 1. Refuse merge if target branch has 3-way conflicts against `branch`!
	if conflict, cFiles := worktree.ProbeMergeConflict(ctx, repo.TopLevel, targetRef, branch); conflict {
		fmt.Fprintf(os.Stderr, "loup wt merge [BLOCK]: merge conflict detected between %s and %s (%s)\n",
			targetRef, branch, strings.Join(cFiles, ", "))
		return model.ExitBlocker
	}

	// 2. Run Layer-8 integrity gate (`verify.Run`) on `targetRef..branch` unless `--no-verify`!
	if !*noVerify {
		changes, dErr := repo.DiffRange(ctx, targetRef, branch)
		if dErr != nil {
			fmt.Fprintf(os.Stderr, "loup wt merge: diff %s..%s failed: %v\n", targetRef, branch, dErr)
			return model.ExitRuntimeError
		}
		if len(changes) > 0 {
			trustedCfg := verify.LoadTrustedPolicyConfig(ctx, repo, targetRef, cfg)
			parser := verify.LoadTrustedParser(ctx, repo, targetRef, astcore.NewParserWithRepo(repo.TopLevel))
			files, g, workingFiles := indexRepo(ctx, repo, parser)
			// Overlay `branch`'s changed files onto the targetRef graph so boundary/cycle/orphan checks
			// inspect the ACTUAL branch code against targetRef's trusted policy and rules!
			if g != nil {
				var headSpecs []string
				var deletedPaths []string
				for _, ch := range changes {
					if ch.Kind == gitrepo.ChangeDeleted {
						deletedPaths = append(deletedPaths, ch.Path)
						continue
					}
					if _, ok := parser.Supports(ch.Path); ok {
						headSpecs = append(headSpecs, branch+":"+filepath.ToSlash(ch.Path))
					}
				}
				var parsedHead []*astcore.FileFacts
				if len(headSpecs) > 0 {
					if blobs, bErr := repo.BatchShowFiles(ctx, headSpecs); bErr == nil {
						for _, ch := range changes {
							if ch.Kind == gitrepo.ChangeDeleted {
								continue
							}
							if raw, ok := blobs[branch+":"+filepath.ToSlash(ch.Path)]; ok {
								if hf, pErr := parser.ParseFile(ch.Path, raw); pErr == nil && hf != nil {
									parsedHead = append(parsedHead, hf)
								}
							}
						}
					}
				}
				if len(parsedHead) > 0 || len(deletedPaths) > 0 {
					g = graph.NewHistoricalOverlayBuilder(repo.TopLevel, g, parser).OverlayWithDeletes(parsedHead, deletedPaths)
				}
			}
			rep, vErr := verify.Run(ctx, repo, parser, changes, verify.Options{
				BaseRef:             targetRef,
				HeadRef:             branch,
				Config:              trustedCfg,
				Graph:               g,
				RepoFiles:           files,
				WorkingFiles:        workingFiles,
				TrustedPolicyLoaded: true,
				TrustedParserLoaded: true,
			})
			if vErr != nil {
				fmt.Fprintf(os.Stderr, "loup wt merge: verify failed: %v\n", vErr)
				return model.ExitRuntimeError
			}
			if rep.BlockerCount > 0 {
				fmt.Fprintf(os.Stderr, "loup wt merge [BLOCK]: %d blocker finding(s) in %s..%s (run `loup check %s..%s` for details)\n",
					rep.BlockerCount, targetRef, branch, targetRef, branch)
				return model.ExitBlocker
			}
		}
	}

	// 3. Merge branch into current worktree cleanly
	mCmd := exec.CommandContext(ctx, "git", "-C", repo.TopLevel, "merge", "--no-edit", "--", branch)
	if out, err := mCmd.CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "loup wt merge: git merge failed: %v\n%s\n", err, strings.TrimSpace(string(out)))
		return model.ExitRuntimeError
	}

	// 4. Clean up sibling worktree + merged branch unless `--keep`
	if !*keepFlag {
		if wts, wErr := repo.ListWorktrees(ctx); wErr == nil {
			for _, wt := range wts {
				if wt.Branch == branch && !sameWorktreePath(wt.Path, repo.TopLevel) {
					_ = exec.CommandContext(ctx, "git", "-C", repo.TopLevel, "worktree", "remove", "--", wt.Path).Run()
				}
			}
		}
		_ = exec.CommandContext(ctx, "git", "-C", repo.TopLevel, "branch", "-d", "--", branch).Run()
	}
	fmt.Printf("loup wt merge: merged %q into %q cleanly\n", branch, targetRef)
	return model.ExitOK
}

// splitExecArgs tokenizes a `--exec` command string supporting single/double quotes and backslash escapes
// without invoking any shell.
func splitExecArgs(s string) ([]string, error) {
	var args []string
	var cur strings.Builder
	inQuote := byte(0)
	hasTok := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inQuote != 0 {
			if c == '\\' && inQuote == '"' && i+1 < len(s) {
				i++
				cur.WriteByte(s[i])
				continue
			}
			if c == inQuote {
				inQuote = 0
				continue
			}
			cur.WriteByte(c)
			continue
		}
		switch c {
		case ' ', '\t', '\n', '\r':
			if hasTok {
				args = append(args, cur.String())
				cur.Reset()
				hasTok = false
			}
		case '\'', '"':
			inQuote = c
			hasTok = true
		case '\\':
			if i+1 < len(s) {
				i++
				cur.WriteByte(s[i])
				hasTok = true
			}
		default:
			cur.WriteByte(c)
			hasTok = true
		}
	}
	if inQuote != 0 {
		return nil, fmt.Errorf("unclosed %c quote", inQuote)
	}
	if hasTok {
		args = append(args, cur.String())
	}
	return args, nil
}

func sameWorktreePath(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	if ia, errA := os.Stat(a); errA == nil {
		if ib, errB := os.Stat(b); errB == nil && os.SameFile(ia, ib) {
			return true
		}
	}
	ca, cb := filepath.Clean(a), filepath.Clean(b)
	if ea, err := filepath.EvalSymlinks(ca); err == nil {
		ca = ea
	}
	if eb, err := filepath.EvalSymlinks(cb); err == nil {
		cb = eb
	}
	if runtime.GOOS == "windows" {
		return strings.EqualFold(ca, cb)
	}
	return ca == cb
}

func cmdWTRemove(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("wt rm", flag.ContinueOnError)
	force := fs.Bool("force", false, "Force removal even with uncommitted edits")
	delBranch := fs.Bool("delete-branch", false, "Also delete the worktree branch")
	args = reorderFlags(args, nil)
	if err := fs.Parse(args); err != nil {
		return model.ExitRuntimeError
	}
	if fs.NArg() < 1 {
		fmt.Fprintln(os.Stderr, "usage: loup wt rm <branch|path> [--force] [--delete-branch]")
		return model.ExitRuntimeError
	}
	repo, _, err := openRepoAndConfig(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "loup wt rm: %v\n", err)
		return model.ExitRuntimeError
	}
	removedPath, err := worktree.Remove(ctx, repo, fs.Arg(0), *force, *delBranch)
	if err != nil {
		fmt.Fprintf(os.Stderr, "loup wt rm: %v\n", err)
		return model.ExitRuntimeError
	}
	fmt.Printf("loup wt rm: removed worktree %s\n", removedPath)
	return model.ExitOK
}

func cmdWTPrune(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("wt prune", flag.ContinueOnError)
	if err := fs.Parse(args); err != nil {
		return model.ExitRuntimeError
	}
	repo, _, err := openRepoAndConfig(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "loup wt prune: %v\n", err)
		return model.ExitRuntimeError
	}
	pruned, err := worktree.Prune(ctx, repo)
	if err != nil {
		fmt.Fprintf(os.Stderr, "loup wt prune: %v\n", err)
		return model.ExitRuntimeError
	}
	if len(pruned) == 0 {
		fmt.Println("loup wt prune: nothing to prune")
		return model.ExitOK
	}
	for _, line := range pruned {
		fmt.Printf("loup wt prune: %s\n", line)
	}
	return model.ExitOK
}

func cmdWTClaim(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("wt claim", flag.ContinueOnError)
	ttlMins := fs.Int("ttl", 120, "Soft lease TTL in minutes (default 120)")
	args = reorderFlags(args, map[string]bool{"ttl": true})
	if err := fs.Parse(args); err != nil {
		return model.ExitRuntimeError
	}
	if fs.NArg() == 0 {
		fmt.Fprintln(os.Stderr, "usage: loup wt claim [--ttl 120] <path|glob> [path2...]")
		return model.ExitRuntimeError
	}
	repo, _, err := openRepoAndConfig(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "loup wt claim: %v\n", err)
		return model.ExitRuntimeError
	}
	if err := worktree.Claim(repo, repo.CurrentBranch(ctx), fs.Args(), time.Duration(*ttlMins)*time.Minute); err != nil {
		fmt.Fprintf(os.Stderr, "loup wt claim: %v\n", err)
		return model.ExitRuntimeError
	}
	fmt.Printf("loup wt claim: leased %s for %d min\n", strings.Join(fs.Args(), ", "), *ttlMins)
	return model.ExitOK
}

func cmdWTRelease(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("wt release", flag.ContinueOnError)
	if err := fs.Parse(args); err != nil {
		return model.ExitRuntimeError
	}
	repo, _, err := openRepoAndConfig(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "loup wt release: %v\n", err)
		return model.ExitRuntimeError
	}
	if err := worktree.Release(repo, fs.Args()); err != nil {
		fmt.Fprintf(os.Stderr, "loup wt release: %v\n", err)
		return model.ExitRuntimeError
	}
	fmt.Println("loup wt release: released worktree soft lease(s)")
	return model.ExitOK
}
