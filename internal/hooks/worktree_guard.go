package hooks

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/graph"
)

const (
	worktreeCacheFile = "worktree-cache.json"
	worktreeCacheTTL  = 30 * time.Second
)

type siblingWorktreeDirty struct {
	Path       string   `json:"path"`
	Branch     string   `json:"branch"`
	DirtyFiles []string `json:"dirty_files"`
}

type worktreeGuardCache struct {
	UpdatedAt time.Time              `json:"updated_at"`
	Siblings  []siblingWorktreeDirty `json:"siblings"`
}

// checkSiblingWorktreeCollision runs a strictly read-only <0.2ms lease + cached sibling check
// for dirty file overlap across parallel git worktrees during PreToolUse Edit/Write/apply_patch.
// ZERO `git.exe` spawns, ZERO `os.ReadDir`, ZERO disk writes on the PreToolUse hot path (North Star §3).
func checkSiblingWorktreeCollision(_ context.Context, repo *gitrepo.Repo, relPath string) string {
	if repo == nil || relPath == "" {
		return ""
	}
	normRel := filepath.ToSlash(relPath)
	// 1. <0.1ms soft-lease check against `<git-common-dir>/loup/leases.json` (`loup wt claim`)
	if leaseWarn := checkWorktreeLease(repo, normRel); leaseWarn != "" {
		return leaseWarn
	}
	siblings := loadSiblingWorktreeDirtyReadOnly(repo)
	if len(siblings) == 0 {
		return ""
	}
	for _, s := range siblings {
		for _, df := range s.DirtyFiles {
			if df == normRel {
				br := s.Branch
				if br == "" {
					br = "detached"
				}
				return fmt.Sprintf("loup worktree notice: `%s` is currently modified in sibling worktree %q (branch `%s`) — coordinate edits to avoid merge conflicts.", normRel, filepath.Base(s.Path), br)
			}
		}
	}
	return ""
}

func checkWorktreeLease(repo *gitrepo.Repo, normRel string) string {
	shared := repo.SharedCacheDir()
	if shared == "" {
		return ""
	}
	raw, err := os.ReadFile(filepath.Join(shared, "leases.json"))
	if err != nil {
		return ""
	}
	var leases []struct {
		Worktree  string    `json:"worktree"`
		Branch    string    `json:"branch"`
		Globs     []string  `json:"globs"`
		ExpiresAt time.Time `json:"expires_at"`
	}
	if json.Unmarshal(raw, &leases) != nil {
		return ""
	}
	now := time.Now().UTC()
	for _, l := range leases {
		if !l.ExpiresAt.IsZero() && now.After(l.ExpiresAt) {
			continue
		}
		if sameWorktreeDir(l.Worktree, repo.TopLevel) {
			continue
		}
		for _, g := range l.Globs {
			ng := strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(g)), "./")
			if ng == "" {
				continue
			}
			if graph.MatchGlobPath(ng, normRel) || normRel == ng || strings.HasPrefix(normRel, strings.TrimSuffix(ng, "/")+"/") {
				return fmt.Sprintf("loup worktree lease notice: `%s` is soft-claimed by worktree %q (branch `%s`) — coordinate or release lease first.", normRel, filepath.Base(l.Worktree), l.Branch)
			}
		}
	}
	return ""
}

func sameWorktreeDir(a, b string) bool {
	if ia, ea := os.Stat(a); ea == nil {
		if ib, eb := os.Stat(b); eb == nil {
			return os.SameFile(ia, ib)
		}
	}
	ra, _ := filepath.EvalSymlinks(a)
	rb, _ := filepath.EvalSymlinks(b)
	if ra == "" {
		ra = filepath.Clean(a)
	}
	if rb == "" {
		rb = filepath.Clean(b)
	}
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		return strings.EqualFold(ra, rb)
	}
	return ra == rb
}

// loadSiblingWorktreeDirtyReadOnly reads the pre-warmed `worktree-cache.json` strictly read-only
// (0 git spawns, 0 os.ReadDir, 0 disk writes) for the PreToolUse hot path.
func loadSiblingWorktreeDirtyReadOnly(repo *gitrepo.Repo) []siblingWorktreeDirty {
	if repo == nil || repo.CacheDir() == "" {
		return nil
	}
	raw, err := os.ReadFile(filepath.Join(repo.CacheDir(), worktreeCacheFile))
	if err != nil {
		return nil
	}
	var c worktreeGuardCache
	if json.Unmarshal(raw, &c) != nil || time.Since(c.UpdatedAt) > worktreeCacheTTL {
		return nil
	}
	return c.Siblings
}

// WarmSiblingWorktreeCache refreshes `worktree-cache.json` off the PreToolUse hot path (e.g. `loup wt`/`check`).
func WarmSiblingWorktreeCache(ctx context.Context, repo *gitrepo.Repo) {
	if repo == nil {
		return
	}
	_ = loadSiblingWorktreeDirty(ctx, repo)
}

func loadSiblingWorktreeDirty(ctx context.Context, repo *gitrepo.Repo) []siblingWorktreeDirty {
	// 0.1ms zero-fork short-circuit for single-worktree repos!
	if repo.CommonDir != "" && filepath.Clean(repo.GitDir) == filepath.Clean(repo.CommonDir) {
		entries, err := os.ReadDir(filepath.Join(repo.CommonDir, "worktrees"))
		if err != nil || len(entries) == 0 {
			return nil
		}
	}
	now := time.Now().UTC()
	cachePath := ""
	if repo.CacheDir() != "" {
		cachePath = filepath.Join(repo.CacheDir(), worktreeCacheFile)
		if raw, err := os.ReadFile(cachePath); err == nil {
			var c worktreeGuardCache
			if json.Unmarshal(raw, &c) == nil && now.Sub(c.UpdatedAt) <= worktreeCacheTTL {
				return c.Siblings
			}
		}
	}

	tctx, cancel := context.WithTimeout(ctx, 150*time.Millisecond)
	defer cancel()

	cmd := exec.CommandContext(tctx, "git", "-C", repo.TopLevel, "worktree", "list", "--porcelain")
	out, err := cmd.Output()
	if err != nil {
		return nil
	}

	curTop, _ := filepath.EvalSymlinks(repo.TopLevel)
	if curTop == "" {
		curTop = filepath.Clean(repo.TopLevel)
	}

	type wtEntry struct {
		path   string
		branch string
		bare   bool
	}
	var others []wtEntry
	var cur wtEntry
	flush := func() {
		if cur.path != "" && !cur.bare {
			resolved, _ := filepath.EvalSymlinks(cur.path)
			if resolved == "" {
				resolved = filepath.Clean(cur.path)
			}
			if !sameWorktreeDir(resolved, curTop) {
				others = append(others, cur)
			}
		}
		cur = wtEntry{}
	}
	for line := range strings.SplitSeq(strings.ReplaceAll(string(out), "\r\n", "\n"), "\n") {
		t := strings.TrimSpace(line)
		if t == "" {
			flush()
			continue
		}
		if p, ok := strings.CutPrefix(t, "worktree "); ok {
			cur.path = strings.TrimSpace(p)
		} else if b, ok := strings.CutPrefix(t, "branch "); ok {
			cur.branch = strings.TrimPrefix(strings.TrimSpace(b), "refs/heads/")
		} else if t == "bare" {
			cur.bare = true
		}
	}
	flush()

	var siblings []siblingWorktreeDirty
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, min(4, max(1, len(others))))
	timedOut := false
	for _, wt := range others {
		if tctx.Err() != nil {
			timedOut = true
			break
		}
		wg.Add(1)
		go func(wt wtEntry) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-tctx.Done():
				mu.Lock()
				timedOut = true
				mu.Unlock()
				return
			}
			stCmd := exec.CommandContext(tctx, "git", "-C", wt.path, "status", "--porcelain", "-z", "--untracked-files=normal")
			stOut, sErr := stCmd.Output()
			if sErr != nil {
				if tctx.Err() != nil {
					mu.Lock()
					timedOut = true
					mu.Unlock()
				}
				return
			}
			if len(stOut) == 0 {
				return
			}
			var dirty []string
			recs := bytes.Split(stOut, []byte{0})
			for i := 0; i < len(recs); i++ {
				rec := recs[i]
				if len(rec) < 4 {
					continue
				}
				x, y := rec[0], rec[1]
				p := filepath.ToSlash(strings.TrimSpace(string(rec[3:])))
				if p != "" {
					dirty = append(dirty, p)
				}
				// `git status --porcelain -z` emits a paired raw old-path record (NO 3-byte XY prefix!) after renames/copies!
				if (x == 'R' || x == 'C' || y == 'R' || y == 'C') && i+1 < len(recs) {
					i++
					if oldP := filepath.ToSlash(strings.TrimSpace(string(recs[i]))); oldP != "" {
						dirty = append(dirty, oldP)
					}
				}
			}
			if len(dirty) > 0 {
				mu.Lock()
				siblings = append(siblings, siblingWorktreeDirty{
					Path:       wt.path,
					Branch:     wt.branch,
					DirtyFiles: dirty,
				})
				mu.Unlock()
			}
		}(wt)
	}
	wg.Wait()

	// Never cache partial/timed-out sibling scans — otherwise stale empty cache hides collisions for 30s!
	if cachePath != "" && !timedOut && tctx.Err() == nil {
		if err := os.MkdirAll(filepath.Dir(cachePath), 0o755); err == nil {
			if encoded, mErr := json.Marshal(worktreeGuardCache{UpdatedAt: now, Siblings: siblings}); mErr == nil {
				writeHookTempAtomic(cachePath, encoded)
			}
		}
	}
	return siblings
}

func writeHookTempAtomic(path string, data []byte) {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, "loup-hook-*.tmp")
	if err != nil {
		return
	}
	tmp := f.Name()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return
	}
	_ = f.Close()
	for range 5 {
		if err := os.Rename(tmp, path); err == nil {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	_ = os.Remove(tmp)
}
