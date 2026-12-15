package worktree

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/seaG7/Loup/internal/gitrepo"
)

const (
	leasesFileName  = "leases.json"
	leasesLockName  = "leases.lock"
	leaseLockStale  = 5 * time.Second
	defaultLeaseTTL = 2 * time.Hour
)

// Lease records a soft claim over path/glob patterns by a worktree in `<git-common-dir>/loup/leases.json`.
type Lease struct {
	Worktree  string    `json:"worktree"`
	Branch    string    `json:"branch"`
	Globs     []string  `json:"globs"`
	ClaimedAt time.Time `json:"claimed_at"`
	ExpiresAt time.Time `json:"expires_at"`
}

// withLeasesLock serializes read-modify-write mutations on `<shared>/leases.json` via an atomic
// O_CREATE|O_EXCL lockfile with stale-lock recovery so parallel worktrees never clobber each other's leases.
func withLeasesLock(sharedDir string, fn func() error) error {
	if err := os.MkdirAll(sharedDir, 0o755); err != nil {
		return err
	}
	lockPath := filepath.Join(sharedDir, leasesLockName)
	acquired := false
	for range 25 {
		f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			_ = f.Close()
			acquired = true
			break
		}
		if info, sErr := os.Stat(lockPath); sErr == nil && time.Since(info.ModTime()) > leaseLockStale {
			_ = os.Remove(lockPath)
			continue
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !acquired {
		return fmt.Errorf("worktree leases lock busy (%s); retry", lockPath)
	}
	defer func() { _ = os.Remove(lockPath) }()
	return fn()
}

func dropLeasesForWorktree(repo *gitrepo.Repo, wtPath string) error {
	if repo == nil || repo.SharedCacheDir() == "" {
		return nil
	}
	shared := repo.SharedCacheDir()
	return withLeasesLock(shared, func() error {
		existing := ListLeases(repo)
		var kept []Lease
		changed := false
		for _, l := range existing {
			if sameDir(l.Worktree, wtPath) {
				changed = true
				continue
			}
			kept = append(kept, l)
		}
		if !changed {
			return nil
		}
		return writeLeasesAtomic(filepath.Join(shared, leasesFileName), kept)
	})
}

// Claim records a soft lease for the current worktree in `<git-common-dir>/loup/leases.json` (TTL default 2h).
func Claim(repo *gitrepo.Repo, branch string, globs []string, ttl time.Duration) error {
	if repo == nil || len(globs) == 0 {
		return errors.New("at least one path or glob pattern is required for claim")
	}
	if ttl <= 0 {
		ttl = defaultLeaseTTL
	}
	shared := repo.SharedCacheDir()
	cleanGlobs := make([]string, 0, len(globs))
	for _, g := range globs {
		if ng := strings.TrimSpace(filepath.ToSlash(g)); ng != "" {
			cleanGlobs = append(cleanGlobs, ng)
		}
	}
	return withLeasesLock(shared, func() error {
		now := time.Now().UTC()
		existing := ListLeases(repo)
		updated := false
		for i := range existing {
			if sameDir(existing[i].Worktree, repo.TopLevel) {
				existing[i].Branch = cmp.Or(branch, existing[i].Branch)
				existing[i].Globs = append(existing[i].Globs, cleanGlobs...)
				slices.Sort(existing[i].Globs)
				existing[i].Globs = slices.Compact(existing[i].Globs)
				existing[i].ExpiresAt = now.Add(ttl)
				updated = true
				break
			}
		}
		if !updated {
			existing = append(existing, Lease{
				Worktree:  filepath.Clean(repo.TopLevel),
				Branch:    cmp.Or(branch, "HEAD"),
				Globs:     cleanGlobs,
				ClaimedAt: now,
				ExpiresAt: now.Add(ttl),
			})
		}
		return writeLeasesAtomic(filepath.Join(shared, leasesFileName), existing)
	})
}

// Release removes the current worktree's matching (or all, if globs empty) soft leases.
func Release(repo *gitrepo.Repo, globs []string) error {
	if repo == nil {
		return errors.New("nil repository")
	}
	shared := repo.SharedCacheDir()
	dropSet := make(map[string]bool, len(globs))
	for _, g := range globs {
		dropSet[strings.TrimSpace(filepath.ToSlash(g))] = true
	}
	return withLeasesLock(shared, func() error {
		existing := ListLeases(repo)
		var kept []Lease
		for _, l := range existing {
			if !sameDir(l.Worktree, repo.TopLevel) {
				kept = append(kept, l)
				continue
			}
			if len(dropSet) == 0 {
				continue // release all leases for this worktree
			}
			var rem []string
			for _, g := range l.Globs {
				if !dropSet[g] {
					rem = append(rem, g)
				}
			}
			if len(rem) > 0 {
				l.Globs = rem
				kept = append(kept, l)
			}
		}
		return writeLeasesAtomic(filepath.Join(shared, leasesFileName), kept)
	})
}

// ListLeases returns all active (non-expired) soft leases from `<git-common-dir>/loup/leases.json`.
func ListLeases(repo *gitrepo.Repo) []Lease {
	if repo == nil || repo.SharedCacheDir() == "" {
		return nil
	}
	raw, err := os.ReadFile(filepath.Join(repo.SharedCacheDir(), leasesFileName))
	if err != nil {
		return nil
	}
	var all []Lease
	if json.Unmarshal(raw, &all) != nil {
		return nil
	}
	now := time.Now().UTC()
	var active []Lease
	for _, l := range all {
		if l.ExpiresAt.IsZero() || l.ExpiresAt.After(now) {
			active = append(active, l)
		}
	}
	return active
}

func writeLeasesAtomic(path string, leases []Lease) error {
	if leases == nil {
		leases = []Lease{}
	}
	raw, err := json.MarshalIndent(leases, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), "leases-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(append(raw, '\n')); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	for range 5 {
		if err := os.Rename(tmpName, path); err == nil {
			return nil
		}
		time.Sleep(10 * time.Millisecond)
	}
	_ = os.Remove(tmpName)
	return fmt.Errorf("atomic rename failed for %s", path)
}
