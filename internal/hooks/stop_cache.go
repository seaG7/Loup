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
	"github.com/seaG7/Loup/internal/verify"
)

const (
	stopCleanCacheFileName = "stop-clean.json"
	cachePruneStampFile    = "cache-prune.stamp"
	maxSessionEditsBytes   = 64 * 1024
	maxStopFingerprintRead = 4 * 1024 * 1024 // 4 MiB cap so huge untracked binaries never stall 250ms Stop
)

type stopCleanCacheEntry struct {
	HeadSHA          string               `json:"head_sha"`
	Fingerprint      string               `json:"fingerprint"`
	VerifiedAt       time.Time            `json:"verified_at"`
	IndexMtimeNs     int64                `json:"index_mtime_ns,omitzero"`
	SessionHash      string               `json:"session_hash,omitzero"`
	ChangesTruncated bool                 `json:"changes_truncated,omitzero"`
	Changes          []gitrepo.FileChange `json:"changes,omitzero"`
}

// ComputeStopCleanFingerprint builds a deterministic content-and-policy fingerprint over HEAD,
// trusted policy fields, and all dirty working-tree files so repeat Stop hooks return in <2ms.
func ComputeStopCleanFingerprint(repo *gitrepo.Repo, headSHA string, cfg config.Config, changes []gitrepo.FileChange) string {
	fp, _ := ComputeStopCleanFingerprintWithRaw(repo, headSHA, cfg, changes)
	return fp
}

// ComputeStopCleanFingerprintWithRaw reads non-binary dirty working-tree files ONCE via a single
// shared os.OpenRoot handle and returns both the clean fingerprint and the pre-read file map for RunStopDiffOnly.
func ComputeStopCleanFingerprintWithRaw(repo *gitrepo.Repo, headSHA string, cfg config.Config, changes []gitrepo.FileChange) (string, map[string][]byte) {
	if repo == nil || headSHA == "" {
		return "", nil
	}
	type stopPolicyKey struct {
		Offline bool                          `json:"offline"`
		Git     config.GitConfig              `json:"git"`
		Verify  config.VerifyConfig           `json:"verify"`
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
	blPath := filepath.ToSlash(cmp.Or(strings.TrimSpace(cfg.Verify.BaselinePath), ".loup/baseline.json"))

	sorted := slices.Clone(changes)
	slices.SortFunc(sorted, func(a, b gitrepo.FileChange) int {
		return cmp.Compare(a.Path, b.Path)
	})
	readRels := make([]string, 0, len(sorted)+1)
	readRels = append(readRels, blPath)
	for _, ch := range sorted {
		if ch.Kind == gitrepo.ChangeDeleted || isStopBinaryOrAssetPath(ch.Path) {
			continue
		}
		readRels = append(readRels, filepath.ToSlash(ch.Path))
	}
	rawByPath := repo.ReadWorkingFiles(readRels, maxStopFingerprintRead)

	if blRaw := rawByPath[blPath]; len(blRaw) > 0 {
		blSum := sha256.Sum256(blRaw)
		h.Write([]byte("|bl:"))
		h.Write(blSum[:])
	}
	h.Write([]byte("|"))

	for _, ch := range sorted {
		rel := filepath.ToSlash(ch.Path)
		h.Write([]byte(rel))
		h.Write([]byte{0})
		h.Write([]byte(filepath.ToSlash(ch.OldPath)))
		h.Write([]byte{0})
		h.Write([]byte(ch.Kind))
		h.Write([]byte{0})
		if ch.Kind == gitrepo.ChangeDeleted {
			// Verify the deleted file is STILL absent on disk so re-creating a deleted file
			// with secrets or anti-cheat waivers can NEVER hit a cached clean fingerprint!
			if _, lErr := os.Lstat(filepath.Join(repo.TopLevel, filepath.FromSlash(rel))); !os.IsNotExist(lErr) {
				return "", rawByPath
			}
			continue
		}
		if raw, ok := rawByPath[rel]; ok {
			sum := sha256.Sum256(raw)
			h.Write(sum[:])
			continue
		}
		fullPath := filepath.Join(repo.TopLevel, filepath.FromSlash(rel))
		if info, sErr := os.Lstat(fullPath); sErr == nil && info.Mode().IsRegular() {
			if isStopBinaryOrAssetPath(rel) || info.Size() > maxStopFingerprintRead {
				fmt.Fprintf(h, "big:%d:%d", info.Size(), info.ModTime().UnixNano())
				continue
			}
		}
		return "", rawByPath
	}
	return hex.EncodeToString(h.Sum(nil))[:24], rawByPath
}

func isStopBinaryOrAssetPath(rel string) bool {
	switch strings.ToLower(filepath.Ext(rel)) {
	// NOTE: `.svg` is plain XML text scanned for secrets/Trojan-Source in RunStopDiffOnly — NEVER skip it here!
	case ".meta", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".tga", ".psd", ".ico",
		".wav", ".mp3", ".ogg", ".flac", ".mp4", ".webm", ".mov",
		".fbx", ".obj", ".blend", ".glb", ".gltf", ".vox", ".mesh", ".anim", ".controller",
		".prefab", ".unity", ".asset", ".mat", ".physicmaterial", ".lighting", ".cubemap",
		".ttf", ".otf", ".woff", ".woff2", ".pdf", ".zip", ".gz", ".zst", ".tar", ".7z",
		".dll", ".so", ".dylib", ".exe", ".pdb", ".wasm", ".bin", ".dat", ".scip":
		return true
	}
	return false
}

func stopCleanCachePath(cacheDir string) string {
	return filepath.Join(cacheDir, stopCleanCacheFileName)
}

func stopCleanCachePathForSession(cacheDir, sessionID string) string {
	if strings.TrimSpace(sessionID) != "" {
		return filepath.Join(cacheDir, "stop-clean-"+sessionHashKey(sessionID)+".json")
	}
	return stopCleanCachePath(cacheDir)
}

// IsStopCleanCached reports whether the exact (HEAD, policy, dirty working tree) fingerprint
// was already verified with 0 blockers within the last 30 minutes.
func IsStopCleanCached(cacheDir, headSHA, fingerprint string) bool {
	return IsStopCleanCachedForSession(cacheDir, headSHA, fingerprint, "")
}

// IsStopCleanCachedForSession checks the per-session stop-clean cache (falling back to global stop-clean.json).
func IsStopCleanCachedForSession(cacheDir, headSHA, fingerprint, sessionID string) bool {
	if cacheDir == "" || headSHA == "" || fingerprint == "" {
		return false
	}
	paths := []string{stopCleanCachePathForSession(cacheDir, sessionID)}
	if strings.TrimSpace(sessionID) != "" {
		paths = append(paths, stopCleanCachePath(cacheDir))
	}
	for _, p := range paths {
		raw, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		var ent stopCleanCacheEntry
		if json.Unmarshal(raw, &ent) == nil &&
			ent.HeadSHA == headSHA && ent.Fingerprint == fingerprint && time.Since(ent.VerifiedAt) <= 30*time.Minute {
			return true
		}
	}
	return false
}

// SaveStopCleanCached records a clean working-tree verification fingerprint in a single overwritten
// `stop-clean.json` file (preventing `stop-clean-<sha>.json` accumulation across commits).
func SaveStopCleanCached(cacheDir, headSHA, fingerprint string) {
	SaveStopCleanCachedWithMeta(nil, cacheDir, headSHA, fingerprint, nil, "")
}

// SaveStopCleanCachedWithMeta also stores the verified FileChange set, session hash, and `.git/index` mtime so
// subsequent Stop hooks in the same session with no Bash/subagent mutations skip `git.exe status` in <2ms!
func SaveStopCleanCachedWithMeta(repo *gitrepo.Repo, cacheDir, headSHA, fingerprint string, changes []gitrepo.FileChange, sessionID string) {
	if cacheDir == "" || headSHA == "" || fingerprint == "" {
		return
	}
	_ = os.MkdirAll(cacheDir, 0o700)
	var idxMtime int64
	if repo != nil && repo.GitDir != "" {
		if st, err := os.Stat(filepath.Join(repo.GitDir, "index")); err == nil {
			idxMtime = st.ModTime().UnixNano()
		}
	}
	sessHash := ""
	if strings.TrimSpace(sessionID) != "" {
		sessHash = sessionHashKey(sessionID)
	}
	truncated := len(changes) > 64
	var slimChanges []gitrepo.FileChange
	if !truncated {
		slimChanges = make([]gitrepo.FileChange, 0, len(changes))
		for _, ch := range changes {
			slimChanges = append(slimChanges, gitrepo.FileChange{
				Path:    filepath.ToSlash(ch.Path),
				OldPath: filepath.ToSlash(ch.OldPath),
				Kind:    ch.Kind,
			})
		}
	}
	raw, err := json.Marshal(stopCleanCacheEntry{
		HeadSHA:          headSHA,
		Fingerprint:      fingerprint,
		VerifiedAt:       time.Now().UTC(),
		IndexMtimeNs:     idxMtime,
		SessionHash:      sessHash,
		ChangesTruncated: truncated,
		Changes:          slimChanges,
	})
	if err != nil {
		return
	}
	writeHookFilePrivateAtomic(stopCleanCachePathForSession(cacheDir, sessionID), raw)
}

const stopCleanNoGitBurstTTL = 25 * time.Second

// TryStopCleanFastNoGit verifies a repeat clean Stop hook in <2ms with ZERO `git.exe` spawns as a
// short-window burst optimization (TTL <= 25s, avoiding broken NTFS parent-dir mtime checks; external
// edits are caught on the next Stop after TTL and on `pre-commit` / `loup check`):
//  1. Per-session `stop-clean-<sessHash>.json` matches HEAD + SessionHash + `!ChangesTruncated` + `.git/index` mtime + TTL <= 25s,
//  2. If `session-edits-<hash>.txt` exists, it has NO `*bash*` mutations and every edited path is in `ent.Changes`
//     (for clean read-only sessions with `len(ent.Changes) == 0`, missing `session-edits` is valid and expected!),
//  3. NO sibling `session-edits-*.txt` (e.g. a subagent!) was modified since `ent.VerifiedAt - 2s`,
//  4. Re-hashing `ent.Changes` in pure Go (including `os.IsNotExist` check for `ChangeDeleted`) reproduces `ent.Fingerprint`.
func TryStopCleanFastNoGit(repo *gitrepo.Repo, headSHA string, cfg config.Config, sessionID string) bool {
	if repo == nil || headSHA == "" || strings.TrimSpace(sessionID) == "" || repo.CacheDir() == "" || repo.GitDir == "" {
		return false
	}
	raw, err := os.ReadFile(stopCleanCachePathForSession(repo.CacheDir(), sessionID))
	if err != nil {
		return false
	}
	sessHash := sessionHashKey(sessionID)
	var ent stopCleanCacheEntry
	if json.Unmarshal(raw, &ent) != nil ||
		ent.HeadSHA != headSHA ||
		ent.Fingerprint == "" ||
		ent.IndexMtimeNs == 0 ||
		ent.ChangesTruncated ||
		ent.SessionHash == "" ||
		ent.SessionHash != sessHash ||
		time.Since(ent.VerifiedAt) > stopCleanNoGitBurstTTL {
		return false
	}
	st, err := os.Stat(filepath.Join(repo.GitDir, "index"))
	if err != nil || st.ModTime().UnixNano() != ent.IndexMtimeNs {
		return false
	}
	myFileName := "session-edits-" + sessHash + ".txt"
	// Reject if ANY sibling session-edits file (e.g. spawned subagent!) was touched around or after ent.VerifiedAt!
	if entries, rErr := os.ReadDir(repo.CacheDir()); rErr == nil {
		cutoff := ent.VerifiedAt.Add(-2 * time.Second)
		for _, e := range entries {
			if e.IsDir() || e.Name() == myFileName || !strings.HasPrefix(e.Name(), "session-edits-") || !strings.HasSuffix(e.Name(), ".txt") {
				continue
			}
			if info, iErr := e.Info(); iErr == nil && !info.ModTime().Before(cutoff) {
				return false
			}
		}
	}
	if _, statErr := os.Stat(filepath.Join(repo.CacheDir(), myFileName)); statErr != nil {
		// Clean read-only session (`len(ent.Changes) == 0`) with no edits yet is valid; dirty cached session requires session-edits!
		if len(ent.Changes) > 0 {
			return false
		}
	} else {
		edited := LoadSessionEditedPaths(repo.CacheDir(), sessionID)
		if edited["*bash*"] {
			return false
		}
		if len(edited) > 0 {
			known := make(map[string]bool, len(ent.Changes))
			for _, ch := range ent.Changes {
				known[filepath.ToSlash(ch.Path)] = true
			}
			for p := range edited {
				if !known[p] {
					return false
				}
			}
		}
	}
	fp := ComputeStopCleanFingerprint(repo, headSHA, cfg, ent.Changes)
	return fp != "" && fp == ent.Fingerprint
}

// IsPolicyOrHookRelPath checks a resolved repo-relative path against ALL authoritative policy,
// hook config, and custom baseline targets (zero drift with `verify.IsPolicyFileWithConfig`).
func IsPolicyOrHookRelPath(rel, customBaseline string) bool {
	var cfg config.Config
	cfg.Verify.BaselinePath = customBaseline
	return IsPolicyOrHookRelPathWithConfig(rel, cfg)
}

// IsPolicyOrHookRelPathWithConfig checks a resolved repo-relative path against the unified
// verify.IsPolicyFileWithConfig predicate (including `.gitleaksignore`, `.trivyignore`,
// custom `verify.baseline_path`, and `verify.protected_configs`).
func IsPolicyOrHookRelPathWithConfig(rel string, cfg config.Config) bool {
	if rel == "" {
		return false
	}
	return verify.IsAgentHookConfigFile(rel) || verify.IsPolicyFileWithConfig(rel, cfg)
}

// MayTouchPolicyPath returns true if any raw unresolved file path might target a Loup policy, rule,
// CI workflow, hook config, or baseline file (fallback guard when symlink/repo-rel resolution fails).
func MayTouchPolicyPath(paths []string) bool {
	for _, raw := range paths {
		norm := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(raw), `\`, "/"))
		base := filepath.Base(norm)
		if base == "loup.toml" || base == ".gitignore" || base == ".gitattributes" ||
			base == "baseline.json" || base == "sgconfig.yml" || base == "sgconfig.yaml" ||
			base == ".gitlab-ci.loup.yml" || base == ".gitleaksignore" || base == ".trivyignore" ||
			strings.Contains(norm, "/.loup/") || strings.HasPrefix(norm, ".loup/") ||
			strings.Contains(norm, "/.claude/") || strings.HasPrefix(norm, ".claude/") ||
			strings.Contains(norm, "/.codex/") || strings.HasPrefix(norm, ".codex/") ||
			strings.Contains(norm, "/.cursor/") || strings.HasPrefix(norm, ".cursor/") ||
			strings.Contains(norm, "/.agents/") || strings.HasPrefix(norm, ".agents/") ||
			strings.Contains(norm, "/.github/workflows/") || strings.HasPrefix(norm, ".github/workflows/") ||
			strings.Contains(norm, "/.gemini/") || strings.HasPrefix(norm, ".gemini/") ||
			strings.Contains(norm, "/.git/hooks/") || strings.HasPrefix(norm, ".git/hooks/") ||
			strings.Contains(norm, "/.windsurf/") || strings.HasPrefix(norm, ".windsurf/") ||
			strings.Contains(norm, "/.grok/") || strings.HasPrefix(norm, ".grok/") ||
			strings.Contains(norm, "/.opencode/") || strings.HasPrefix(norm, ".opencode/") {
			return true
		}
	}
	return false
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

// RecordSessionEditedPaths appends edited relative file paths STRICTLY via lock-free O_APPEND
// (ZERO os.Rename / compaction on the PreToolUse hot path, eliminating 275ms Windows retry spikes!).
// Compaction runs lazily off-hot-path via CompactSessionEdits in Stop / PruneCacheDir.
func RecordSessionEditedPaths(cacheDir, sessionID string, relPaths []string) {
	if cacheDir == "" || strings.TrimSpace(sessionID) == "" || len(relPaths) == 0 {
		return
	}
	_ = os.MkdirAll(cacheDir, 0o700)
	p := filepath.Join(cacheDir, "session-edits-"+sessionHashKey(sessionID)+".txt")
	info, statErr := os.Stat(p)
	existing := LoadSessionEditedPaths(cacheDir, sessionID)
	if existing["*bash*"] {
		if statErr == nil && time.Since(info.ModTime()) > 2*time.Minute {
			now := time.Now()
			_ = os.Chtimes(p, now, now)
		}
		return
	}
	var toAppend []string
	for _, rel := range relPaths {
		norm := strings.TrimPrefix(filepath.ToSlash(rel), "./")
		if norm == "" {
			continue
		}
		if !existing[norm] {
			existing[norm] = true
			toAppend = append(toAppend, norm)
		}
	}
	if len(existing) > 256 || (statErr == nil && info.Size() >= maxSessionEditsBytes) {
		toAppend = []string{"*bash*"}
	}
	if len(toAppend) == 0 {
		if statErr == nil && time.Since(info.ModTime()) > 2*time.Minute {
			now := time.Now()
			_ = os.Chtimes(p, now, now)
		}
		return
	}
	f, err := os.OpenFile(p, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	_, _ = f.WriteString(strings.Join(toAppend, "\n") + "\n")
	_ = f.Close()
}

// CompactSessionEdits lazily compacts oversized `session-edits-<hash>.txt` files off the PreToolUse hot path.
func CompactSessionEdits(cacheDir, sessionID string) {
	if cacheDir == "" || strings.TrimSpace(sessionID) == "" {
		return
	}
	p := filepath.Join(cacheDir, "session-edits-"+sessionHashKey(sessionID)+".txt")
	info, err := os.Stat(p)
	if err != nil || info.Size() <= 8*1024 {
		return
	}
	existing := LoadSessionEditedPaths(cacheDir, sessionID)
	if existing["*bash*"] || len(existing) > 256 || info.Size() >= maxSessionEditsBytes {
		writeHookFilePrivateAtomic(p, []byte("*bash*\n"))
		return
	}
	uniq := make([]string, 0, len(existing))
	for k := range existing {
		uniq = append(uniq, k)
	}
	slices.Sort(uniq)
	writeHookFilePrivateAtomic(p, []byte(strings.Join(uniq, "\n")+"\n"))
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
func PruneCacheDir(cacheDir, headSHA string) {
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
			if info, iErr := e.Info(); iErr == nil && now.Sub(info.ModTime()) > 24*time.Hour {
				_ = os.Remove(full)
			}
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
	// Prune stale >24h or mismatched-HEAD blob cache files under `head-blobs/`.
	blobDir := filepath.Join(cacheDir, "head-blobs")
	keepPrefix := ""
	if len(headSHA) >= 12 {
		keepPrefix = headSHA[:12] + "-"
	}
	if bEntries, bErr := os.ReadDir(blobDir); bErr == nil {
		for _, be := range bEntries {
			if be.IsDir() {
				continue
			}
			staleSHA := keepPrefix != "" && !strings.HasPrefix(be.Name(), keepPrefix)
			if staleSHA {
				_ = os.Remove(filepath.Join(blobDir, be.Name()))
				continue
			}
			if info, iErr := be.Info(); iErr == nil && now.Sub(info.ModTime()) > 24*time.Hour {
				_ = os.Remove(filepath.Join(blobDir, be.Name()))
			}
		}
	}
	// Prune stale >7d wrap-logs under `wrap-logs/` so compressed recall logs never grow unbounded.
	wrapLogDir := filepath.Join(cacheDir, "wrap-logs")
	if wEntries, wErr := os.ReadDir(wrapLogDir); wErr == nil {
		for _, we := range wEntries {
			if we.IsDir() {
				continue
			}
			if info, iErr := we.Info(); iErr == nil && now.Sub(info.ModTime()) > 7*24*time.Hour {
				_ = os.Remove(filepath.Join(wrapLogDir, we.Name()))
			}
		}
	}
	_ = os.WriteFile(stampPath, []byte(now.UTC().Format(time.RFC3339)+"\n"), 0o600)
}
