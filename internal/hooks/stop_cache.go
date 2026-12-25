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

	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/gitrepo"
)

const (
	stopCleanCacheFileName = "stop-clean.json"
	cachePruneStampFile    = "cache-prune.stamp"
	maxSessionEditsBytes   = 64 * 1024
	maxStopFingerprintRead = 4 * 1024 * 1024 // 4 MiB cap so huge untracked binaries never stall 250ms Stop
)

type stopCleanCacheEntry struct {
	HeadSHA     string    `json:"head_sha"`
	Fingerprint string    `json:"fingerprint"`
	VerifiedAt  time.Time `json:"verified_at"`
}

// ComputeStopCleanFingerprint builds a deterministic content-and-policy fingerprint over HEAD,
// trusted policy fields (excluding UX-only local.toml overrides so `loup check` and `loup hook stop`
// share cache hits!), and all dirty working-tree files so repeat Stop hooks return in <2ms.
func ComputeStopCleanFingerprint(repo *gitrepo.Repo, headSHA string, cfg config.Config, changes []gitrepo.FileChange) string {
	if repo == nil || headSHA == "" {
		return ""
	}
	type stopPolicyKey struct {
		Offline bool                       `json:"offline"`
		Git     config.GitConfig           `json:"git"`
		Verify  config.VerifyConfig        `json:"verify"`
		Scopes  map[string]config.ScopeConfig `json:"scopes,omitempty"`
	}
	h := sha256.New()
	h.Write([]byte("v3|"))
	h.Write([]byte(headSHA))
	h.Write([]byte("|"))
	if cfgJSON, err := json.Marshal(stopPolicyKey{
		Offline: cfg.Offline,
		Git:     cfg.Git,
		Verify:  cfg.Verify,
		Scopes:  cfg.Scopes,
	}); err == nil {
		h.Write(cfgJSON)
	}
	// Include baseline file content hash so changing `.loup/baseline.json` invalidates stop-clean.json!
	blPath := cmp.Or(strings.TrimSpace(cfg.Verify.BaselinePath), ".loup/baseline.json")
	if blRaw, bErr := repo.ReadWorkingFile(blPath); bErr == nil && len(blRaw) > 0 {
		blSum := sha256.Sum256(blRaw)
		h.Write([]byte("|bl:"))
		h.Write(blSum[:])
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
		h.Write([]byte(filepath.ToSlash(ch.OldPath)))
		h.Write([]byte{0})
		h.Write([]byte(ch.Kind))
		h.Write([]byte{0})
		if ch.Kind == gitrepo.ChangeDeleted {
			continue
		}
		fullPath := filepath.Join(repo.TopLevel, filepath.FromSlash(rel))
		if info, sErr := os.Lstat(fullPath); sErr == nil && info.Size() > maxStopFingerprintRead {
			fmt.Fprintf(h, "big:%d:%d", info.Size(), info.ModTime().UnixNano())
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

func stopCleanCachePath(cacheDir string) string {
	return filepath.Join(cacheDir, stopCleanCacheFileName)
}

// IsStopCleanCached reports whether the exact (HEAD, policy, dirty working tree) fingerprint
// was already verified with 0 blockers within the last 30 minutes.
func IsStopCleanCached(cacheDir, headSHA, fingerprint string) bool {
	if cacheDir == "" || headSHA == "" || fingerprint == "" {
		return false
	}
	raw, err := os.ReadFile(stopCleanCachePath(cacheDir))
	if err != nil {
		return false
	}
	var ent stopCleanCacheEntry
	if json.Unmarshal(raw, &ent) != nil {
		return false
	}
	return ent.HeadSHA == headSHA && ent.Fingerprint == fingerprint && time.Since(ent.VerifiedAt) <= 30*time.Minute
}

// SaveStopCleanCached records a clean working-tree verification fingerprint in a single overwritten
// `stop-clean.json` file (preventing `stop-clean-<sha>.json` accumulation across commits).
func SaveStopCleanCached(cacheDir, headSHA, fingerprint string) {
	if cacheDir == "" || headSHA == "" || fingerprint == "" {
		return
	}
	_ = os.MkdirAll(cacheDir, 0o700)
	raw, err := json.Marshal(stopCleanCacheEntry{
		HeadSHA:     headSHA,
		Fingerprint: fingerprint,
		VerifiedAt:  time.Now().UTC(),
	})
	if err != nil {
		return
	}
	writeHookFilePrivateAtomic(stopCleanCachePath(cacheDir), raw)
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

// RecordSessionEditedPaths appends edited relative file paths lock-free via O_APPEND
// so concurrent Windows subagents never race on CreateTemp+Rename (`Access Denied`).
// Deduplication happens on read in LoadSessionEditedPaths.
func RecordSessionEditedPaths(cacheDir, sessionID string, relPaths []string) {
	if cacheDir == "" || strings.TrimSpace(sessionID) == "" || len(relPaths) == 0 {
		return
	}
	_ = os.MkdirAll(cacheDir, 0o700)
	p := filepath.Join(cacheDir, "session-edits-"+sessionHashKey(sessionID)+".txt")
	if info, err := os.Stat(p); err == nil && info.Size() >= maxSessionEditsBytes {
		now := time.Now()
		_ = os.Chtimes(p, now, now)
		return
	}
	// Best-effort deduplication: skip appending paths already recorded so long sessions stay <2 KiB!
	existing := LoadSessionEditedPaths(cacheDir, sessionID)
	var b strings.Builder
	for _, rel := range relPaths {
		if norm := strings.TrimPrefix(filepath.ToSlash(rel), "./"); norm != "" && !existing[norm] {
			existing[norm] = true
			b.WriteString(norm)
			b.WriteByte('\n')
		}
	}
	if b.Len() == 0 {
		now := time.Now()
		_ = os.Chtimes(p, now, now)
		return
	}
	f, err := os.OpenFile(p, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	_, _ = f.WriteString(b.String())
	_ = f.Close()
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
			text = truncateHookUTF8(text, 97) + "..."
		}
		mark := " "
		if ln == lineNum {
			mark = ">"
		}
		fmt.Fprintf(&b, "\n    %s %d: %s", mark, ln, text)
	}
	return b.String()
}

// MarkFilesCtxSeen writes short-TTL (10m) repo-scoped markers when `loup ctx` delivers context
// for files so the immediate next PreToolUse Edit skips duplicate JIT injection regardless of session ID.
func MarkFilesCtxSeen(cacheDir string, relPaths []string) {
	if cacheDir == "" || len(relPaths) == 0 {
		return
	}
	now := time.Now()
	for _, rel := range relPaths {
		rel = strings.TrimPrefix(filepath.ToSlash(filepath.Clean(rel)), "./")
		if rel == "" || rel == "." {
			continue
		}
		fHash := shortSHA256(rel)[:12]
		markerPath := filepath.Join(cacheDir, fmt.Sprintf("hook-ctx-seen-%s.mark", fHash))
		markHookSeenMarker(cacheDir, markerPath, now)
	}
}

// IsFileCtxRecentlySeen reports whether `loup ctx` already delivered invariants/context for relPath within 10m.
func IsFileCtxRecentlySeen(cacheDir, relPath string) bool {
	if cacheDir == "" || relPath == "" {
		return false
	}
	rel := strings.TrimPrefix(filepath.ToSlash(filepath.Clean(relPath)), "./")
	markerPath := filepath.Join(cacheDir, fmt.Sprintf("hook-ctx-seen-%s.mark", shortSHA256(rel)[:12]))
	st, err := os.Stat(markerPath)
	return err == nil && time.Since(st.ModTime()) < 10*time.Minute
}

// PruneCacheDir lazily cleans legacy SHA-keyed files and >24h ephemeral hook markers under `.git/loup/`
// at most once per 24 hours. Strictly called off-hot-path (check/stats/ctx/init), NEVER on PreToolUse!
func PruneCacheDir(cacheDir, _ string) {
	if cacheDir == "" {
		return
	}
	stampPath := filepath.Join(cacheDir, cachePruneStampFile)
	now := time.Now()
	if st, err := os.Stat(stampPath); err == nil && now.Sub(st.ModTime()) < 24*time.Hour {
		return
	}
	entries, err := os.ReadDir(cacheDir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		full := filepath.Join(cacheDir, name)
		switch {
		case name == "read-symmap.json":
			_ = os.Remove(full)
		case strings.HasPrefix(name, "stop-clean-") && strings.HasSuffix(name, ".json"):
			_ = os.Remove(full)
		case strings.HasPrefix(name, "design-profile-") && strings.HasSuffix(name, ".json"):
			_ = os.Remove(full)
		case strings.HasPrefix(name, "filters-head-") && strings.HasSuffix(name, ".cache"):
			_ = os.Remove(full)
		case strings.HasPrefix(name, "head-config-") && strings.HasSuffix(name, ".json"):
			_ = os.Remove(full)
		case strings.HasPrefix(name, "hook-seen-"),
			strings.HasPrefix(name, "hook-ctx-seen-"),
			strings.HasPrefix(name, "hook-readmap-"),
			strings.HasPrefix(name, "hook-sig-"),
			strings.HasPrefix(name, "hook-loop-"),
			strings.HasPrefix(name, "hook-jit-count-"),
			strings.HasPrefix(name, "pre-active-"),
			strings.HasPrefix(name, "turn-clean-"),
			strings.HasPrefix(name, "session-edits-"),
			strings.HasPrefix(name, "compact-"),
			strings.HasSuffix(name, ".tmp"):
			if info, iErr := e.Info(); iErr == nil && now.Sub(info.ModTime()) > 24*time.Hour {
				_ = os.Remove(full)
			}
		}
	}
	// Prune stale >24h HEAD blob cache files (never cleaned in minimal profile without PostToolUse!).
	blobDir := filepath.Join(cacheDir, "head-blobs")
	if bEntries, bErr := os.ReadDir(blobDir); bErr == nil {
		for _, be := range bEntries {
			if be.IsDir() {
				continue
			}
			if info, iErr := be.Info(); iErr == nil && now.Sub(info.ModTime()) > 24*time.Hour {
				_ = os.Remove(filepath.Join(blobDir, be.Name()))
			}
		}
	}
	_ = os.WriteFile(stampPath, []byte(now.UTC().Format(time.RFC3339)+"\n"), 0o600)
}
