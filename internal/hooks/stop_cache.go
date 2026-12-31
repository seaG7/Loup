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
	PolicyHash       string               `json:"policy_hash,omitzero"`
	Fingerprint      string               `json:"fingerprint"`
	VerifiedAt       time.Time            `json:"verified_at"`
	IndexMtimeNs     int64                `json:"index_mtime_ns,omitzero"`
	IndexSize        int64                `json:"index_size,omitzero"`
	SessionHash      string               `json:"session_hash,omitzero"`
	SessionMutSeq    int64                `json:"session_mut_seq,omitzero"`
	ChangesTruncated bool                 `json:"changes_truncated,omitzero"`
	Changes          []gitrepo.FileChange `json:"changes,omitzero"`
	FileCleanHashes  map[string]string    `json:"file_clean_hashes,omitzero"`
	FileStatSig      map[string]string    `json:"file_stat_sig,omitzero"`
	DirMtimes        map[string]int64     `json:"dir_mtimes,omitzero"`
}

// ComputeStopCleanFingerprint builds a deterministic content-and-policy fingerprint over HEAD,
// trusted policy fields, and all dirty working-tree files so repeat Stop hooks return in <2ms.
func ComputeStopCleanFingerprint(repo *gitrepo.Repo, headSHA string, cfg config.Config, changes []gitrepo.FileChange) string {
	fp, _, _, _ := ComputeStopCleanFingerprintWithDetails(repo, headSHA, cfg, changes)
	return fp
}

// ComputeStopCleanFingerprintWithRaw reads non-binary dirty working-tree files ONCE via a single
// shared os.OpenRoot handle and returns both the clean fingerprint and the pre-read file map for RunStopDiffOnly.
func ComputeStopCleanFingerprintWithRaw(repo *gitrepo.Repo, headSHA string, cfg config.Config, changes []gitrepo.FileChange) (string, map[string][]byte) {
	fp, _, _, rawByPath := ComputeStopCleanFingerprintWithDetails(repo, headSHA, cfg, changes)
	return fp, rawByPath
}

// ComputeStopCleanFingerprintWithDetails computes the whole-tree clean fingerprint, the policy+baseline hash,
// per-file `(Kind|OldPath|sha256)` hashes for safe incremental Stop verification, and the pre-read file map.
func ComputeStopCleanFingerprintWithDetails(repo *gitrepo.Repo, headSHA string, cfg config.Config, changes []gitrepo.FileChange) (string, string, map[string]string, map[string][]byte) {
	if repo == nil || headSHA == "" {
		return "", "", nil, nil
	}
	type stopPolicyKey struct {
		Offline bool                          `json:"offline"`
		Git     config.GitConfig              `json:"git"`
		Verify  config.VerifyConfig           `json:"verify"`
		Scopes  map[string]config.ScopeConfig `json:"scopes,omitempty"`
	}
	ph := sha256.New()
	ph.Write([]byte("v4|"))
	ph.Write([]byte(headSHA))
	ph.Write([]byte("|"))
	if cfgJSON, err := json.Marshal(stopPolicyKey{
		Offline: cfg.Offline,
		Git:     cfg.Git,
		Verify:  cfg.Verify,
		Scopes:  cfg.Scopes,
	}); err == nil {
		ph.Write(cfgJSON)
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
		ph.Write([]byte("|bl:"))
		ph.Write(blSum[:])
	}
	policyHash := hex.EncodeToString(ph.Sum(nil))[:24]

	h := sha256.New()
	h.Write([]byte(policyHash))
	h.Write([]byte("|"))

	var fileHashes map[string]string
	if len(sorted) <= 512 {
		fileHashes = make(map[string]string, len(sorted))
	}

	for _, ch := range sorted {
		rel := filepath.ToSlash(ch.Path)
		oldRel := filepath.ToSlash(ch.OldPath)
		h.Write([]byte(rel))
		h.Write([]byte{0})
		h.Write([]byte(oldRel))
		h.Write([]byte{0})
		h.Write([]byte(ch.Kind))
		h.Write([]byte{0})
		if ch.Kind == gitrepo.ChangeDeleted {
			// Verify the deleted file is STILL absent on disk so re-creating a deleted file
			// with secrets or anti-cheat waivers can NEVER hit a cached clean fingerprint!
			if _, lErr := os.Lstat(filepath.Join(repo.TopLevel, filepath.FromSlash(rel))); !os.IsNotExist(lErr) {
				return "", policyHash, nil, rawByPath
			}
			if fileHashes != nil {
				fileHashes[rel] = string(ch.Kind) + "|" + oldRel + "|deleted"
			}
			continue
		}
		if raw, ok := rawByPath[rel]; ok {
			sum := sha256.Sum256(raw)
			h.Write(sum[:])
			if fileHashes != nil {
				fileHashes[rel] = string(ch.Kind) + "|" + oldRel + "|" + hex.EncodeToString(sum[:12])
			}
			continue
		}
		fullPath := filepath.Join(repo.TopLevel, filepath.FromSlash(rel))
		if info, sErr := os.Lstat(fullPath); sErr == nil && info.Mode().IsRegular() {
			if isStopBinaryOrAssetPath(rel) || info.Size() > maxStopFingerprintRead {
				sig := fmt.Sprintf("big:%d:%d", info.Size(), info.ModTime().UnixNano())
				h.Write([]byte(sig))
				if fileHashes != nil {
					fileHashes[rel] = string(ch.Kind) + "|" + oldRel + "|" + sig
				}
				continue
			}
		}
		return "", policyHash, nil, rawByPath
	}
	return hex.EncodeToString(h.Sum(nil))[:24], policyHash, fileHashes, rawByPath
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

// IsStopCleanEntryFresh reports whether the per-session stop-clean cache already records the exact
// (headSHA, fingerprint, sessionMutSeq, DirMtimes) within maxAge, letting Stop skip redundant NTFS atomic rewrites.
func IsStopCleanEntryFresh(repo *gitrepo.Repo, cacheDir, headSHA, fingerprint, sessionID string, maxAge time.Duration) bool {
	if cacheDir == "" || headSHA == "" || fingerprint == "" || maxAge <= 0 {
		return false
	}
	p := stopCleanCachePathForSession(cacheDir, sessionID)
	raw, err := os.ReadFile(p)
	if err != nil {
		return false
	}
	var ent stopCleanCacheEntry
	if json.Unmarshal(raw, &ent) != nil {
		return false
	}
	if ent.HeadSHA != headSHA || ent.Fingerprint != fingerprint || time.Since(ent.VerifiedAt) > maxAge {
		return false
	}
	if strings.TrimSpace(sessionID) != "" {
		if ent.SessionHash != sessionHashKey(sessionID) {
			return false
		}
		if ent.SessionMutSeq != ReadSessionMutationSeq(cacheDir, sessionID) {
			return false
		}
	}
	// If any monitored directory mtime changed (e.g. temp file created & deleted), refresh stop-clean.json
	// so TryStopCleanFastNoGit immediately resumes hitting on the next turn!
	if repo != nil && repo.TopLevel != "" && len(ent.DirMtimes) > 0 {
		root, rErr := os.OpenRoot(repo.TopLevel)
		if rErr != nil {
			return false
		}
		defer root.Close()
		for dir, wantMtime := range ent.DirMtimes {
			if dst, dErr := root.Stat(filepath.FromSlash(dir)); dErr != nil || dst.ModTime().UnixNano() != wantMtime {
				return false
			}
		}
	}
	return true
}

// SaveStopCleanCached records a clean working-tree verification fingerprint in a single overwritten
// `stop-clean.json` file (preventing `stop-clean-<sha>.json` accumulation across commits).
func SaveStopCleanCached(cacheDir, headSHA, fingerprint string) {
	SaveStopCleanCachedWithMeta(nil, cacheDir, headSHA, fingerprint, nil, "")
}

// SaveStopCleanCachedWithMeta also stores the verified FileChange set, session hash, and `.git/index` mtime so
// subsequent Stop hooks in the same session with no Bash/subagent mutations skip `git.exe status` in <2ms!
func SaveStopCleanCachedWithMeta(repo *gitrepo.Repo, cacheDir, headSHA, fingerprint string, changes []gitrepo.FileChange, sessionID string) {
	SaveStopCleanCachedWithDetails(repo, cacheDir, headSHA, "", fingerprint, changes, nil, sessionID)
}

// SaveStopCleanCachedWithDetails persists both whole-tree metadata and per-file `(Kind|OldPath|sha256)` hashes
// so 1-file edits on large dirty trees only re-verify the newly changed file(s) instead of all dirty files.
func SaveStopCleanCachedWithDetails(repo *gitrepo.Repo, cacheDir, headSHA, policyHash, fingerprint string, changes []gitrepo.FileChange, fileHashes map[string]string, sessionID string) {
	if cacheDir == "" || headSHA == "" || fingerprint == "" {
		return
	}
	_ = os.MkdirAll(cacheDir, 0o700)
	var idxMtime, idxSize int64
	if repo != nil && repo.GitDir != "" {
		if st, err := os.Stat(filepath.Join(repo.GitDir, "index")); err == nil {
			idxMtime = st.ModTime().UnixNano()
			idxSize = st.Size()
		}
	}
	sessHash := ""
	var mutSeq int64
	if strings.TrimSpace(sessionID) != "" {
		sessHash = sessionHashKey(sessionID)
		mutSeq = ReadSessionMutationSeq(cacheDir, sessionID)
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
	var savedFileHashes map[string]string
	if len(fileHashes) > 0 && len(fileHashes) <= 512 {
		savedFileHashes = fileHashes
	}
	var fileStatSig map[string]string
	var dirMtimes map[string]int64
	if repo != nil && repo.TopLevel != "" && !truncated {
		if root, rErr := os.OpenRoot(repo.TopLevel); rErr == nil {
			dirMtimes = make(map[string]int64, min(len(changes)+1, 64))
			if st, sErr := root.Stat("."); sErr == nil {
				dirMtimes["."] = st.ModTime().UnixNano()
			}
			if len(changes) > 0 {
				fileStatSig = make(map[string]string, len(changes))
				for _, ch := range changes {
					rel := filepath.ToSlash(ch.Path)
					if ch.Kind == gitrepo.ChangeDeleted {
						fileStatSig[rel] = "deleted"
					} else if info, lErr := root.Lstat(filepath.FromSlash(rel)); lErr == nil && info.Mode().IsRegular() {
						fileStatSig[rel] = fmt.Sprintf("%d:%d", info.Size(), info.ModTime().UnixNano())
					}
					if len(dirMtimes) < 64 {
						dir := filepath.ToSlash(filepath.Dir(filepath.FromSlash(rel)))
						if dir != "" && dir != "." {
							if _, exists := dirMtimes[dir]; !exists {
								if dst, dErr := root.Stat(filepath.FromSlash(dir)); dErr == nil {
									dirMtimes[dir] = dst.ModTime().UnixNano()
								}
							}
						}
					}
				}
			}
			_ = root.Close()
		}
	}
	raw, err := json.Marshal(stopCleanCacheEntry{
		HeadSHA:          headSHA,
		PolicyHash:       policyHash,
		Fingerprint:      fingerprint,
		VerifiedAt:       time.Now().UTC(),
		IndexMtimeNs:     idxMtime,
		IndexSize:        idxSize,
		SessionHash:      sessHash,
		SessionMutSeq:    mutSeq,
		ChangesTruncated: truncated,
		Changes:          slimChanges,
		FileCleanHashes:  savedFileHashes,
		FileStatSig:      fileStatSig,
		DirMtimes:        dirMtimes,
	})
	if err != nil {
		return
	}
	writeHookFilePrivateAtomic(stopCleanCachePathForSession(cacheDir, sessionID), raw)
}

// LoadStopIncrementalSkipSet returns a fail-closed map of already-verified unchanged dirty files that
// RunStopDiffOnly can safely skip on an incremental Stop turn (e.g. 1 file edited out of 40 dirty files).
// Fail-closed guarantees:
//  1. HeadSHA + PolicyHash (incl. baseline.json) must match exactly within 30m.
//  2. Monotonic-superset guard: if ANY previously dirty file was reverted/removed since the cached Stop,
//     returns nil (full re-verify) so reverting a companion `.proto`/test/prod file can never bypass checks.
//  3. Cross-file test guard: if ANY test file changed or any file in a test file's dir changed, all dirty
//     test/helper files in that scope are re-verified rather than skipped.
func LoadStopIncrementalSkipSet(cacheDir, headSHA, policyHash, sessionID string, changes []gitrepo.FileChange, fileHashes map[string]string) map[string]bool {
	if cacheDir == "" || headSHA == "" || policyHash == "" || len(fileHashes) == 0 || len(changes) <= 1 {
		return nil
	}
	paths := []string{stopCleanCachePathForSession(cacheDir, sessionID)}
	if strings.TrimSpace(sessionID) != "" {
		paths = append(paths, stopCleanCachePath(cacheDir))
	}
	var ent stopCleanCacheEntry
	loaded := false
	for _, p := range paths {
		raw, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		var cand stopCleanCacheEntry
		if json.Unmarshal(raw, &cand) == nil &&
			cand.HeadSHA == headSHA &&
			cand.PolicyHash == policyHash &&
			len(cand.FileCleanHashes) > 0 &&
			time.Since(cand.VerifiedAt) <= 30*time.Minute {
			ent = cand
			loaded = true
			break
		}
	}
	if !loaded {
		return nil
	}
	// Monotonic-superset guard: every previously cached dirty file must still exist in `changes`.
	curSet := make(map[string]bool, len(changes))
	for _, ch := range changes {
		rel := filepath.ToSlash(ch.Path)
		curSet[rel] = true
	}
	for prevPath := range ent.FileCleanHashes {
		if !curSet[prevPath] {
			return nil
		}
	}
	// RunStopDiffOnly reloads cached lightweight FileFacts from <SharedCacheDir>/oid-cache/
	// for skipped AST files whenever any dirty test is present, preserving full cross-file
	// CheckASTIntegrity accuracy with 0 re-parsing of unchanged files!
	skip := make(map[string]bool, len(ent.FileCleanHashes))
	for _, ch := range changes {
		rel := filepath.ToSlash(ch.Path)
		prevHash, ok := ent.FileCleanHashes[rel]
		if !ok || prevHash == "" || prevHash != fileHashes[rel] {
			continue
		}
		skip[rel] = true
	}
	if len(skip) == 0 {
		return nil
	}
	return skip
}

const stopCleanNoGitBurstTTL = 3 * time.Minute

// computeStopPolicyHashOnly computes the policy+baseline hash without reading working-tree dirty files.
func computeStopPolicyHashOnly(repo *gitrepo.Repo, headSHA string, cfg config.Config) string {
	if repo == nil || headSHA == "" {
		return ""
	}
	type stopPolicyKey struct {
		Offline bool                          `json:"offline"`
		Git     config.GitConfig              `json:"git"`
		Verify  config.VerifyConfig           `json:"verify"`
		Scopes  map[string]config.ScopeConfig `json:"scopes,omitempty"`
	}
	ph := sha256.New()
	ph.Write([]byte("v4|"))
	ph.Write([]byte(headSHA))
	ph.Write([]byte("|"))
	if cfgJSON, err := json.Marshal(stopPolicyKey{
		Offline: cfg.Offline,
		Git:     cfg.Git,
		Verify:  cfg.Verify,
		Scopes:  cfg.Scopes,
	}); err == nil {
		ph.Write(cfgJSON)
	}
	blPath := filepath.ToSlash(cmp.Or(strings.TrimSpace(cfg.Verify.BaselinePath), ".loup/baseline.json"))
	if blRaw, err := repo.ReadWorkingFile(blPath); err == nil && len(blRaw) > 0 {
		blSum := sha256.Sum256(blRaw)
		ph.Write([]byte("|bl:"))
		ph.Write(blSum[:])
	}
	return hex.EncodeToString(ph.Sum(nil))[:24]
}

// TryStopCleanFastNoGit verifies a repeat clean Stop hook in <2ms with ZERO `git.exe` spawns as a
// short-window burst optimization (TTL <= 3m):
//  1. Per-session `stop-clean-<sessHash>.json` matches HEAD + SessionHash + `!ChangesTruncated` + `.git/index` mtime & size + TTL <= 3m,
//  2. Lock-free monotonic `session-mut-<sessHash>.seq` equals `ent.SessionMutSeq` (meaning ZERO edits and ZERO
//     non-readonly Bash commands ran since `ent.VerifiedAt`, even if `*bash*` ran in an earlier turn!),
//  3. NO recent background shell command (`bg-bash-<sessHash>.mark` within 3m) and NO sibling session mutations
//     (`session-edits-*.txt` / `session-mut-*.seq`) since `ent.VerifiedAt - 2s`,
//  4. Parent directory mtimes (`DirMtimes`) match so external file creations/deletions bust immediately,
//  5. Stat-fast check `(size, mtimeNs)` outside the 1.5s racy-FS window (with policy+baseline hash match),
//     falling back to exact SHA-256 re-hashing of `ent.Changes` on any stat mismatch or racy window.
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
	if err != nil || st.ModTime().UnixNano() != ent.IndexMtimeNs || (ent.IndexSize > 0 && st.Size() != ent.IndexSize) {
		return false
	}
	if hasRecentSessionBgBash(repo.CacheDir(), sessionID, stopCleanNoGitBurstTTL) {
		return false
	}
	if ReadSessionMutationSeq(repo.CacheDir(), sessionID) != ent.SessionMutSeq {
		return false
	}
	myEditName := "session-edits-" + sessHash + ".txt"
	mySeqName := "session-mut-" + sessHash + ".seq"
	myBgName := "bg-bash-" + sessHash + ".mark"
	// Reject if ANY sibling session (e.g. spawned subagent!) mutated files or launched bg bash around/after ent.VerifiedAt!
	if entries, rErr := os.ReadDir(repo.CacheDir()); rErr == nil {
		cutoff := ent.VerifiedAt.Add(-2 * time.Second)
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			n := e.Name()
			if n == myEditName || n == mySeqName || n == myBgName {
				continue
			}
			isSiblingEdit := strings.HasPrefix(n, "session-edits-") && strings.HasSuffix(n, ".txt")
			isSiblingMut := strings.HasPrefix(n, "session-mut-") && strings.HasSuffix(n, ".seq")
			isSiblingBg := strings.HasPrefix(n, "bg-bash-") && strings.HasSuffix(n, ".mark")
			if !isSiblingEdit && !isSiblingMut && !isSiblingBg {
				continue
			}
			if info, iErr := e.Info(); iErr == nil {
				if isSiblingBg && time.Since(info.ModTime()) <= stopCleanNoGitBurstTTL {
					return false
				}
				if !info.ModTime().Before(cutoff) {
					return false
				}
			}
		}
	}
	// Validate parent directory mtimes AND try 0-read (size, mtime) fast path outside 1.5s racy-FS window.
	if len(ent.DirMtimes) > 0 && repo.TopLevel != "" {
		root, rErr := os.OpenRoot(repo.TopLevel)
		if rErr != nil {
			return false
		}
		dirOK := true
		for dir, wantMtime := range ent.DirMtimes {
			dst, dErr := root.Stat(filepath.FromSlash(dir))
			if dErr != nil || dst.ModTime().UnixNano() != wantMtime {
				dirOK = false
				break
			}
		}
		if !dirOK {
			_ = root.Close()
			return false
		}
		// Stat-fast check: if policy+baseline hash matches and every dirty file matches its recorded
		// (size, mtimeNs) AND is outside the 1.5s racy-FS window, skip reading/hashing file contents!
		if ent.PolicyHash != "" && len(ent.FileStatSig) == len(ent.Changes) && computeStopPolicyHashOnly(repo, headSHA, cfg) == ent.PolicyHash {
			now := time.Now()
			allStatMatch := true
			for _, ch := range ent.Changes {
				rel := filepath.ToSlash(ch.Path)
				wantSig := ent.FileStatSig[rel]
				if wantSig == "" {
					allStatMatch = false
					break
				}
				if ch.Kind == gitrepo.ChangeDeleted {
					if _, lErr := root.Lstat(filepath.FromSlash(rel)); !os.IsNotExist(lErr) {
						allStatMatch = false
						break
					}
					continue
				}
				info, lErr := root.Lstat(filepath.FromSlash(rel))
				if lErr != nil || !info.Mode().IsRegular() {
					allStatMatch = false
					break
				}
				gotSig := fmt.Sprintf("%d:%d", info.Size(), info.ModTime().UnixNano())
				if gotSig != wantSig || now.Sub(info.ModTime()) < 1500*time.Millisecond {
					allStatMatch = false
					break
				}
			}
			_ = root.Close()
			if allStatMatch {
				return true
			}
		} else {
			_ = root.Close()
		}
	}
	fp := ComputeStopCleanFingerprint(repo, headSHA, cfg, ent.Changes)
	return fp != "" && fp == ent.Fingerprint
}

// BumpSessionMutationSeq atomically appends 1 byte to `session-mut-<hash>.seq` via lock-free O_APPEND
// so its file size acts as a strictly monotonic, NTFS-tick-independent mutation counter (<0.1ms).
func BumpSessionMutationSeq(cacheDir, sessionID string) {
	if cacheDir == "" || strings.TrimSpace(sessionID) == "" {
		return
	}
	p := filepath.Join(cacheDir, "session-mut-"+sessionHashKey(sessionID)+".seq")
	f, err := os.OpenFile(p, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		if os.IsNotExist(err) {
			_ = os.MkdirAll(cacheDir, 0o700)
			f, err = os.OpenFile(p, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		}
		if err != nil {
			return
		}
	}
	_, _ = f.Write([]byte{'\n'})
	_ = f.Close()
}

// ReadSessionMutationSeq returns the monotonic mutation counter for a session (0 if none yet).
func ReadSessionMutationSeq(cacheDir, sessionID string) int64 {
	if cacheDir == "" || strings.TrimSpace(sessionID) == "" {
		return 0
	}
	p := filepath.Join(cacheDir, "session-mut-"+sessionHashKey(sessionID)+".seq")
	st, err := os.Stat(p)
	if err != nil {
		return 0
	}
	return st.Size()
}

// MarkSessionBgBash stamps a marker when an async background Bash command starts so TryStopCleanFastNoGit
// stays disabled while background output may still be mutating the working tree.
func MarkSessionBgBash(cacheDir, sessionID string) {
	if cacheDir == "" || strings.TrimSpace(sessionID) == "" {
		return
	}
	_ = os.MkdirAll(cacheDir, 0o700)
	p := filepath.Join(cacheDir, "bg-bash-"+sessionHashKey(sessionID)+".mark")
	_ = os.WriteFile(p, []byte("1"), 0o600)
}

func hasRecentSessionBgBash(cacheDir, sessionID string, ttl time.Duration) bool {
	if cacheDir == "" || strings.TrimSpace(sessionID) == "" {
		return false
	}
	p := filepath.Join(cacheDir, "bg-bash-"+sessionHashKey(sessionID)+".mark")
	st, err := os.Stat(p)
	if err != nil {
		return false
	}
	return time.Since(st.ModTime()) <= ttl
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

// RecordSessionEditedPaths appends edited relative file paths STRICTLY via a single lock-free O_APPEND
// (ZERO ReadFile, ZERO Stat, ZERO MkdirAll on steady state, ZERO os.Rename on the PreToolUse hot path!).
// Deduplication and size compaction run lazily off-hot-path via CompactSessionEdits in Stop / PruneCacheDir.
func RecordSessionEditedPaths(cacheDir, sessionID string, relPaths []string) {
	if cacheDir == "" || strings.TrimSpace(sessionID) == "" || len(relPaths) == 0 {
		return
	}
	BumpSessionMutationSeq(cacheDir, sessionID)
	var toAppend []string
	for _, rel := range relPaths {
		norm := strings.TrimPrefix(filepath.ToSlash(rel), "./")
		if norm != "" {
			toAppend = append(toAppend, norm)
		}
	}
	if len(toAppend) == 0 {
		return
	}
	if len(toAppend) > 256 {
		toAppend = []string{"*bash*"}
	}
	p := filepath.Join(cacheDir, "session-edits-"+sessionHashKey(sessionID)+".txt")
	f, err := os.OpenFile(p, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		if os.IsNotExist(err) {
			_ = os.MkdirAll(cacheDir, 0o700)
			f, err = os.OpenFile(p, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		}
		if err != nil {
			return
		}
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
// Fails closed to `*bash*` if the file exceeds 256 unique paths or maxSessionEditsBytes.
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
	if len(raw) >= maxSessionEditsBytes {
		return map[string]bool{"*bash*": true}
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if t := strings.TrimSpace(line); t != "" {
			out[t] = true
			if t == "*bash*" || len(out) > 256 {
				return map[string]bool{"*bash*": true}
			}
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
			if info, iErr := e.Info(); iErr == nil && now.Sub(info.ModTime()) > 4*time.Hour {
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
			strings.HasPrefix(name, "session-mut-"),
			strings.HasPrefix(name, "bg-bash-"),
			strings.HasPrefix(name, "compact-"),
			strings.HasSuffix(name, ".tmp"):
			if info, iErr := e.Info(); iErr == nil && now.Sub(info.ModTime()) > 4*time.Hour {
				_ = os.Remove(full)
			}
		}
	}
	// Prune stale >7d content-addressed lightweight FileFacts under `oid-cache/` (never by headSHA!).
	PruneSharedOIDCache(cacheDir)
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

// PruneSharedOIDCache deletes >7d content-addressed lightweight FileFacts under `<sharedCacheDir>/oid-cache/`
// (never keyed or pruned by headSHA, safe across linked git worktrees!).
func PruneSharedOIDCache(sharedCacheDir string) {
	if sharedCacheDir == "" {
		return
	}
	oidDir := filepath.Join(sharedCacheDir, "oid-cache")
	now := time.Now()
	if entries, err := os.ReadDir(oidDir); err == nil {
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			if info, iErr := e.Info(); iErr == nil && now.Sub(info.ModTime()) > 7*24*time.Hour {
				_ = os.Remove(filepath.Join(oidDir, e.Name()))
			}
		}
	}
}
