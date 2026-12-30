package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	maxSessionStateBytes = 256 * 1024 // 256 KiB cap on session-state.jsonl reads
	maxSessionEntryRunes = 160
)

var mcpHandoffMu sync.Mutex

// appendBoundedSessionHandoff serializes ephemeral handoff writes and bounds session-state.jsonl to the last 50 entries.
func appendBoundedSessionHandoff(cacheDir, branch, note string) error {
	mcpHandoffMu.Lock()
	defer mcpHandoffMu.Unlock()

	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		return err
	}
	statePath := filepath.Join(cacheDir, "session-state.jsonl")
	var lines []string
	if raw, err := readBoundedFile(statePath, maxSessionStateBytes); err == nil {
		for line := range strings.SplitSeq(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
			if t := strings.TrimSpace(line); t != "" {
				lines = append(lines, t)
			}
		}
	}
	entry, err := json.Marshal(map[string]string{
		"ts":     time.Now().UTC().Format(time.RFC3339),
		"branch": branch,
		"kind":   "handoff",
		"text":   sanitizeSessionHandoffText(note),
	})
	if err != nil {
		return err
	}
	lines = append(lines, string(entry))
	const maxHandoffEntries = 50
	if len(lines) > maxHandoffEntries {
		lines = lines[len(lines)-maxHandoffEntries:]
	}
	payload := strings.Join(lines, "\n") + "\n"
	return atomicWriteWithRetry(statePath, []byte(payload), 0o600)
}

// clearSessionHandoff removes saved handoff notes for `branch` (or all notes when branch == "")
// from `<cacheDir>/session-state.jsonl` and returns the number of removed entries.
func clearSessionHandoff(cacheDir, branch string) (int, error) {
	mcpHandoffMu.Lock()
	defer mcpHandoffMu.Unlock()

	if cacheDir == "" {
		return 0, nil
	}
	statePath := filepath.Join(cacheDir, "session-state.jsonl")
	raw, err := readBoundedFile(statePath, maxSessionStateBytes)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, err
	}
	var kept []string
	removed := 0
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
		return 0, nil
	}
	if len(kept) == 0 {
		_ = os.Remove(statePath)
		return removed, nil
	}
	payload := strings.Join(kept, "\n") + "\n"
	return removed, atomicWriteWithRetry(statePath, []byte(payload), 0o600)
}

func atomicWriteWithRetry(dstPath string, payload []byte, perm os.FileMode) error {
	tmpPath := fmt.Sprintf("%s.tmp.%d", dstPath, time.Now().UnixNano())
	if err := os.WriteFile(tmpPath, payload, perm); err != nil {
		return err
	}
	var renameErr error
	for attempt := range 5 {
		renameErr = os.Rename(tmpPath, dstPath)
		if renameErr == nil {
			return nil
		}
		time.Sleep(time.Duration(10*(attempt+1)) * time.Millisecond)
	}
	_ = os.Remove(tmpPath)
	return renameErr
}

// readBoundedSessionHandoff reads the latest `limit` sanitized ephemeral handoff notes from `<cacheDir>/session-state.jsonl`
// matching `branch` (capped at 256 KiB, stripping control/bidi/prompt delimiters to prevent prompt injection!).
func readBoundedSessionHandoff(cacheDir, branch string, limit int) []string {
	if cacheDir == "" || limit <= 0 {
		return nil
	}
	raw, err := readBoundedFile(filepath.Join(cacheDir, "session-state.jsonl"), maxSessionStateBytes)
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
		if r < 0x20 || r == 0x7f || (r >= 0x200B && r <= 0x200F) ||
			(r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) ||
			r == 0xFEFF || (r >= 0xE0000 && r <= 0xE007F) {
			continue
		}
		// Strip bracket/angle prompt delimiters so untrusted handoff text cannot forge system tags!
		if r == '[' || r == ']' || r == '<' || r == '>' {
			continue
		}
		b.WriteRune(r)
		runes++
		if runes >= maxSessionEntryRunes {
			break
		}
	}
	return strings.Join(strings.Fields(b.String()), " ")
}
