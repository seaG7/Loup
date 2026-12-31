package main

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/seaG7/Loup/internal/model"
)

const (
	maxSessionStateBytes = 256 * 1024 // 256 KiB cap on session-state.jsonl reads
	maxSessionEntryRunes = 160
	sessionStateFileName = "session-state.jsonl"
	sessionStateLockName = "session-state.lock"
)

func withSessionStateLock(stateDir string, fn func() error) error {
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return err
	}
	return model.WithFileLock(filepath.Join(stateDir, sessionStateLockName), 5*time.Second, 40, 25*time.Millisecond, fn)
}

// appendBoundedSessionHandoff serializes ephemeral handoff writes under cross-process file locking
// and bounds session-state.jsonl to the last 50 entries.
func appendBoundedSessionHandoff(stateDir, branch, note string) error {
	return appendBoundedSessionHandoffWithWorktree(stateDir, branch, "", note)
}

// appendBoundedSessionHandoffWithWorktree records branch + worktree metadata into shared
// `<sharedRunsDir>/session-state.jsonl` under cross-process `model.WithFileLock` with durable `f.Sync()`.
func appendBoundedSessionHandoffWithWorktree(stateDir, branch, worktreeName, note string) error {
	return withSessionStateLock(stateDir, func() error {
		statePath := filepath.Join(stateDir, sessionStateFileName)
		var lines []string
		if raw, err := readBoundedFile(statePath, maxSessionStateBytes); err == nil {
			for line := range strings.SplitSeq(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
				if t := strings.TrimSpace(line); t != "" {
					lines = append(lines, t)
				}
			}
		}
		rec := map[string]string{
			"ts":     time.Now().UTC().Format(time.RFC3339),
			"branch": branch,
			"kind":   "handoff",
			"text":   sanitizeSessionHandoffText(note),
		}
		if wt := strings.TrimSpace(worktreeName); wt != "" {
			rec["worktree"] = wt
		}
		entry, err := json.Marshal(rec)
		if err != nil {
			return err
		}
		lines = append(lines, string(entry))
		const maxHandoffEntries = 50
		if len(lines) > maxHandoffEntries {
			lines = lines[len(lines)-maxHandoffEntries:]
		}
		payload := strings.Join(lines, "\n") + "\n"
		return atomicWriteDurable(statePath, []byte(payload), 0o600)
	})
}

// clearSessionHandoff removes saved handoff notes for `branch` (or all notes when branch == "")
// from `<stateDir>/session-state.jsonl` under cross-process file lock and returns the removed count.
func clearSessionHandoff(stateDir, branch string) (int, error) {
	if stateDir == "" {
		return 0, nil
	}
	removed := 0
	err := withSessionStateLock(stateDir, func() error {
		statePath := filepath.Join(stateDir, sessionStateFileName)
		raw, err := readBoundedFile(statePath, maxSessionStateBytes)
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		var kept []string
		for line := range strings.SplitSeq(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
			t := strings.TrimSpace(line)
			if t == "" {
				continue
			}
			var rec struct {
				Branch string `json:"branch"`
			}
			if json.Unmarshal([]byte(t), &rec) == nil && (branch == "" || rec.Branch == "" || rec.Branch == branch) {
				removed++
				continue
			}
			kept = append(kept, t)
		}
		if removed == 0 {
			return nil
		}
		if len(kept) == 0 {
			_ = os.Remove(statePath)
			return nil
		}
		payload := strings.Join(kept, "\n") + "\n"
		return atomicWriteDurable(statePath, []byte(payload), 0o600)
	})
	return removed, err
}

// atomicWriteDurable writes + fsyncs + closes + renames so user-authored handoff ledgers are crash-safe.
func atomicWriteDurable(dstPath string, payload []byte, perm os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(dstPath), filepath.Base(dstPath)+".*.tmp")
	if err != nil {
		return err
	}
	tmpPath := f.Name()
	_ = f.Chmod(perm)
	if _, err := f.Write(payload); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := model.RenameWithRetry(tmpPath, dstPath); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}

// readRecentSessionHandoffWithFallback returns fresh (< maxAge) handoff notes for `branch`
// from shared stateDir (falling back to localCacheDir), used for automatic <=120-tok SessionStart handoff.
func readRecentSessionHandoffWithFallback(sharedDir, localCacheDir, branch string, maxAge time.Duration, limit int) []string {
	if out := readRecentSessionHandoff(sharedDir, branch, maxAge, limit); len(out) > 0 {
		return out
	}
	if localCacheDir != "" && localCacheDir != sharedDir {
		return readRecentSessionHandoff(localCacheDir, branch, maxAge, limit)
	}
	return nil
}

func readRecentSessionHandoff(stateDir, branch string, maxAge time.Duration, limit int) []string {
	if stateDir == "" || limit <= 0 {
		return nil
	}
	raw, err := readBoundedFile(filepath.Join(stateDir, sessionStateFileName), maxSessionStateBytes)
	if err != nil || len(raw) == 0 {
		return nil
	}
	cutoff := time.Now().UTC().Add(-maxAge)
	var all []string
	for line := range strings.SplitSeq(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
		t := strings.TrimSpace(line)
		if t == "" {
			continue
		}
		var rec struct {
			TS     string `json:"ts"`
			Branch string `json:"branch"`
			Text   string `json:"text"`
		}
		if json.Unmarshal([]byte(t), &rec) != nil {
			continue
		}
		if branch != "" && rec.Branch != "" && rec.Branch != branch {
			continue
		}
		if maxAge > 0 {
			if rec.TS == "" {
				continue
			}
			ts, pErr := time.Parse(time.RFC3339, rec.TS)
			if pErr != nil || ts.Before(cutoff) {
				continue
			}
		}
		if clean := sanitizeSessionHandoffText(rec.Text); clean != "" {
			all = append(all, clean)
		}
	}
	if len(all) > limit {
		all = all[len(all)-limit:]
	}
	return all
}

// readBoundedSessionHandoffWithFallback reads from `sharedDir` first, falling back to legacy
// per-worktree `localCacheDir` when `sharedDir` has no session-state.jsonl yet.
func readBoundedSessionHandoffWithFallback(sharedDir, localCacheDir, branch string, limit int) []string {
	if out := readBoundedSessionHandoff(sharedDir, branch, limit); len(out) > 0 {
		return out
	}
	if localCacheDir != "" && localCacheDir != sharedDir {
		return readBoundedSessionHandoff(localCacheDir, branch, limit)
	}
	return nil
}

// readBoundedSessionHandoff reads the latest `limit` sanitized ephemeral handoff notes from `<stateDir>/session-state.jsonl`
// matching `branch` (capped at 256 KiB, stripping control/bidi/prompt delimiters to prevent prompt injection!).
func readBoundedSessionHandoff(stateDir, branch string, limit int) []string {
	if stateDir == "" || limit <= 0 {
		return nil
	}
	raw, err := readBoundedFile(filepath.Join(stateDir, sessionStateFileName), maxSessionStateBytes)
	if err != nil || len(raw) == 0 {
		return nil
	}
	var all []string
	for line := range strings.SplitSeq(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
		t := strings.TrimSpace(line)
		if t == "" {
			continue
		}
		var rec struct {
			Branch string `json:"branch"`
			Text   string `json:"text"`
		}
		if json.Unmarshal([]byte(t), &rec) != nil {
			continue
		}
		if branch != "" && rec.Branch != "" && rec.Branch != branch {
			continue
		}
		if clean := sanitizeSessionHandoffText(rec.Text); clean != "" {
			all = append(all, clean)
		}
	}
	if len(all) > limit {
		all = all[len(all)-limit:]
	}
	return all
}

func readBoundedFile(path string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, maxBytes))
}

func sanitizeSessionHandoffText(s string) string {
	var b strings.Builder
	b.Grow(min(len(s), maxSessionEntryRunes))
	runes := 0
	for _, r := range s {
		if r == '\n' || r == '\r' || r == '\t' {
			b.WriteByte(' ')
			continue
		}
		if r < 0x20 || r == 0x7f || (r >= 0x200B && r <= 0x200F) ||
			(r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) ||
			r == 0xFEFF || (r >= 0xE0000 && r <= 0xE007F) {
			continue
		}
		// Strip `<`, `>` and neutralize `[`, `]` so handoff text can never inject XML/prompt tags!
		switch r {
		case '<', '>':
			continue
		case '[':
			b.WriteRune('(')
		case ']':
			b.WriteRune(')')
		default:
			b.WriteRune(r)
		}
		runes++
		if runes >= maxSessionEntryRunes {
			break
		}
	}
	return strings.Join(strings.Fields(b.String()), " ")
}
