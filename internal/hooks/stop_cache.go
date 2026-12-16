package hooks

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/gitrepo"
)

type stopCleanCacheEntry struct {
	Fingerprint string    `json:"fingerprint"`
	VerifiedAt  time.Time `json:"verified_at"`
}

// ComputeStopCleanFingerprint builds a deterministic content-and-policy fingerprint over HEAD,
// trusted policy config, and all dirty working-tree files so repeat Stop hooks (or a Stop
// right after `loup check` PASS) return in <2ms while invalidating immediately on any edit.
func ComputeStopCleanFingerprint(repo *gitrepo.Repo, headSHA string, cfg config.Config, changes []gitrepo.FileChange) string {
	if repo == nil || headSHA == "" {
		return ""
	}
	h := sha256.New()
	h.Write([]byte("v1|"))
	h.Write([]byte(headSHA))
	h.Write([]byte("|"))
	if cfgJSON, err := json.Marshal(cfg); err == nil {
		h.Write(cfgJSON)
	}
	h.Write([]byte("|"))

	sorted := slices.Clone(changes)
	slices.SortFunc(sorted, func(a, b gitrepo.FileChange) int {
		return cmp.Compare(a.Path, b.Path)
	})
	for _, ch := range sorted {
		rel := filepath.ToSlash(ch.Path)
		h.Write([]byte(rel))
		h.Write([]byte{0})
		h.Write([]byte(ch.Kind))
		h.Write([]byte{0})
		if ch.Kind == gitrepo.ChangeDeleted {
			continue
		}
		if raw, err := repo.ReadWorkingFile(rel); err == nil {
			sum := sha256.Sum256(raw)
			h.Write(sum[:])
		} else {
			return ""
		}
	}
	return hex.EncodeToString(h.Sum(nil))[:24]
}

func stopCleanCachePath(cacheDir, headSHA string) string {
	key := headSHA
	if len(key) > 12 {
		key = key[:12]
	}
	if key == "" {
		key = "nohead"
	}
	return filepath.Join(cacheDir, "stop-clean-"+key+".json")
}

// IsStopCleanCached reports whether the exact (HEAD, policy, dirty working tree) fingerprint
// was already verified with 0 blockers within the last 30 minutes.
func IsStopCleanCached(cacheDir, headSHA, fingerprint string) bool {
	if cacheDir == "" || headSHA == "" || fingerprint == "" {
		return false
	}
	raw, err := os.ReadFile(stopCleanCachePath(cacheDir, headSHA))
	if err != nil {
		return false
	}
	var ent stopCleanCacheEntry
	if json.Unmarshal(raw, &ent) != nil {
		return false
	}
	return ent.Fingerprint == fingerprint && time.Since(ent.VerifiedAt) <= 30*time.Minute
}

// SaveStopCleanCached records a clean working-tree verification fingerprint for fast repeat Stop hooks.
func SaveStopCleanCached(cacheDir, headSHA, fingerprint string) {
	if cacheDir == "" || headSHA == "" || fingerprint == "" {
		return
	}
	_ = os.MkdirAll(cacheDir, 0o700)
	raw, err := json.Marshal(stopCleanCacheEntry{
		Fingerprint: fingerprint,
		VerifiedAt:  time.Now().UTC(),
	})
	if err != nil {
		return
	}
	writeHookFilePrivateAtomic(stopCleanCachePath(cacheDir, headSHA), raw)
}

// MarkFilesHookSeen stamps session JIT seen-markers for relPaths (used by `loup ctx` and
// `HandleSessionStart` so the immediate next Edit does not duplicate already-delivered context).
func MarkFilesHookSeen(cacheDir, sessKey string, relPaths []string) {
	if cacheDir == "" || len(relPaths) == 0 {
		return
	}
	now := time.Now()
	sHash := shortSHA256(cmp.Or(strings.TrimSpace(sessKey), "default"))[:12]
	for _, rel := range relPaths {
		rel = strings.TrimPrefix(filepath.ToSlash(rel), "./")
		if rel == "" {
			continue
		}
		fHash := shortSHA256(rel)[:12]
		markerPath := filepath.Join(cacheDir, fmt.Sprintf("hook-seen-%s-%s.mark", sHash, fHash))
		markHookSeenMarker(cacheDir, markerPath, now)
	}
}

// RecordSessionEditedPaths appends edited relative file paths to a per-session marker file
// so HandleSubagentStop checks only files actually touched by that subagent session.
func RecordSessionEditedPaths(cacheDir, sessionID string, relPaths []string) {
	if cacheDir == "" || strings.TrimSpace(sessionID) == "" || len(relPaths) == 0 {
		return
	}
	_ = os.MkdirAll(cacheDir, 0o700)
	p := filepath.Join(cacheDir, "session-edits-"+sessionHashKey(sessionID)+".txt")
	existing := LoadSessionEditedPaths(cacheDir, sessionID)
	changed := false
	for _, rel := range relPaths {
		norm := strings.TrimPrefix(filepath.ToSlash(rel), "./")
		if norm != "" && !existing[norm] {
			existing[norm] = true
			changed = true
		}
	}
	if !changed {
		return
	}
	out := make([]string, 0, len(existing))
	for k := range existing {
		out = append(out, k)
	}
	slices.Sort(out)
	writeHookFilePrivateAtomic(p, []byte(strings.Join(out, "\n")+"\n"))
}

// LoadSessionEditedPaths returns the set of repo-relative paths edited by sessionID.
func LoadSessionEditedPaths(cacheDir, sessionID string) map[string]bool {
	out := make(map[string]bool)
	if cacheDir == "" || strings.TrimSpace(sessionID) == "" {
		return out
	}
	p := filepath.Join(cacheDir, "session-edits-"+sessionHashKey(sessionID)+".txt")
	raw, err := os.ReadFile(p)
	if err != nil {
		return out
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if t := strings.TrimSpace(line); t != "" {
			out[t] = true
		}
	}
	return out
}

// buildBlockerSnippet returns a compact 1–3 line source snippet centered on lineNum via confined os.OpenRoot,
// letting agents fix Stop/PostToolUse blockers in 1 edit without an extra Read round-trip.
func buildBlockerSnippet(repo *gitrepo.Repo, relPath string, lineNum int) string {
	if repo == nil || relPath == "" || lineNum <= 0 {
		return ""
	}
	raw, err := repo.ReadWorkingFile(relPath)
	if err != nil || len(raw) == 0 || len(raw) > 512*1024 {
		return ""
	}
	lines := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
	if lineNum > len(lines) {
		return ""
	}
	start := max(1, lineNum-1)
	end := min(len(lines), lineNum+1)
	var b strings.Builder
	for ln := start; ln <= end; ln++ {
		text := strings.TrimRight(lines[ln-1], " \t\r")
		if len(text) > 100 {
			text = text[:97] + "..."
		}
		mark := " "
		if ln == lineNum {
			mark = ">"
		}
		fmt.Fprintf(&b, "\n    %s %d: %s", mark, ln, text)
	}
	return b.String()
}

// buildLargeFileReadSymbolMap emits a compact once-per-session AST symbol map when an agent issues
// an unbounded full-file Read (no offset/limit) on a cached large source file (>=400 LOC).
func buildLargeFileReadSymbolMap(repo *gitrepo.Repo, ev Event, relPath string) string {
	if repo == nil || repo.CacheDir() == "" || relPath == "" {
		return ""
	}
	// Only trigger when Read has NO offset and NO limit (unbounded full-file read).
	if ev.ToolInput != nil {
		for _, k := range []string{"offset", "limit", "start_line", "end_line", "StartLine", "EndLine"} {
			if v, ok := ev.ToolInput[k]; ok && v != nil {
				switch n := v.(type) {
				case float64:
					if n > 0 {
						return ""
					}
				case int:
					if n > 0 {
						return ""
					}
				case string:
					if strings.TrimSpace(n) != "" {
						return ""
					}
				}
			}
		}
	}
	sessKey := resolveHookSessionKey(repo, ev)
	markerPath := filepath.Join(repo.CacheDir(), fmt.Sprintf("hook-readmap-%s-%s.mark", shortSHA256(sessKey)[:12], shortSHA256(relPath)[:12]))
	if st, err := os.Stat(markerPath); err == nil && time.Since(st.ModTime()) < 2*time.Hour {
		return ""
	}
	cachedFiles := loadBoundedPostFacts(repo, astcore.NewParser(), "")
	var target *astcore.FileFacts
	for _, f := range cachedFiles {
		if f != nil && filepath.ToSlash(f.Path) == filepath.ToSlash(relPath) {
			target = f
			break
		}
	}
	markHookSeenMarker(repo.CacheDir(), markerPath, time.Now())
	if target == nil || target.LineCount < 400 || len(target.Symbols) < 4 {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "loup symbol map for `%s` (%d LOC — use `loup ctx %s#<Symbol>` or `offset`/`limit` for surgical follow-ups):\n", relPath, target.LineCount, relPath)
	count := 0
	for _, s := range target.Symbols {
		if s.Name == "" || s.StartLine <= 0 {
			continue
		}
		if count >= 24 || b.Len() >= 520 {
			fmt.Fprintf(&b, "  ...(+%d more symbols)", len(target.Symbols)-count)
			break
		}
		if s.EndLine > s.StartLine {
			fmt.Fprintf(&b, "  %s %s (L%d-L%d)\n", s.Kind, s.Name, s.StartLine, s.EndLine)
		} else {
			fmt.Fprintf(&b, "  %s %s (L%d)\n", s.Kind, s.Name, s.StartLine)
		}
		count++
	}
	if count == 0 {
		return ""
	}
	return strings.TrimSpace(b.String())
}
