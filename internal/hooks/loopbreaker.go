package hooks

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/docindex"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/model"
)

// loup:invariant: Loop-breaker must never flip PreToolUse, Tier-A HardBlocker, Tier-B NoInlineWaiver, or Core Integrity blocks to allowed.
const (
	hookLoopTTL      = 2 * time.Hour
	hookLoopLimit    = 3
	headJitCacheFile = "kb-cache.json"
	headJitSchemaVer = 3
)

type hookLoopEntry struct {
	Target      string    `json:"target"`
	RuleID      string    `json:"rule_id"`
	ContentHash string    `json:"content_hash"`
	Count       int       `json:"count"`
	UpdatedAt   time.Time `json:"updated_at"`
}

type hookLoopState struct {
	Entries map[string]hookLoopEntry `json:"entries"`
}

// isMidEditDeferredRule returns true for cross-file or incomplete-edit findings that should NOT
// interrupt an agent mid-file in PostToolUse (they are still enforced at `loup hook stop` / `loup check` / `loup ci`).
func isMidEditDeferredRule(ruleID string) bool {
	switch ruleID {
	case "TEST_DELETED", "ASSERTION_WEAKENED", "EARLY_RETURN_BEFORE_ASSERT",
		"NEW_TEST_ZERO_ASSERTIONS", "NEW_TEST_NO_SUT_CALL", "SUT_MOCKED",
		"GENERATED_FILE_HAND_EDIT", "HARDCODED_HOME_PATH":
		return true
	}
	return false
}

// applyHookLoopBreaker records consecutive identical hook blocks for a session keyed stably on
// (session, target, sorted_rule_ids) and appends `[ESCALATE TO USER]` guidance at strike >= 3
// (setting LoopBroken=true for runs.jsonl telemetry).
// SECURITY (P0-1): NEVER flips PreToolUse, PostToolUse, or Stop blocks from exit 2 to exit 0!
func applyHookLoopBreaker(cacheDir, sessionKey, target string, dec Decision) Decision {
	return applyHookLoopBreakerWithHash(cacheDir, sessionKey, target, "", dec)
}

// applyHookLoopBreakerWithHash tracks consecutive identical (rule_id, file) blocks with optional offending-line
// content hash so genuine edits to offending lines reset the strike counter while unchanged retries trigger
// `[ESCALATE TO USER]` on strike >= 3 (strictly preserving Blocked=true / exit 2!).
func applyHookLoopBreakerWithHash(cacheDir, sessionKey, target, contentHash string, dec Decision) Decision {
	if !dec.Blocked || cacheDir == "" || len(dec.RuleIDs) == 0 {
		return dec
	}
	sortedIDs := slices.Clone(dec.RuleIDs)
	slices.Sort(sortedIDs)
	sortedIDs = slices.Compact(sortedIDs)
	ruleKey := strings.Join(sortedIDs, ",")
	count := recordHookLoopBlock(cacheDir, sessionKey, target, ruleKey, contentHash, time.Now().UTC())
	dec.LoopCount = count
	if count >= hookLoopLimit {
		dec.LoopBroken = true
		dec.Message += fmt.Sprintf("\n[ESCALATE TO USER] Loop breaker (%d/%d repeated unchanged blocks on %s): stop retrying and ask the user for guidance or an explicit decision.", count, hookLoopLimit, ruleKey)
	}
	return dec
}

func recordHookLoopBlock(cacheDir, sessionKey, target, ruleKey, contentHash string, now time.Time) int {
	if cacheDir == "" {
		return 1
	}
	sessHash := shortSHA256(sessionKey)[:12]
	path := filepath.Join(cacheDir, "hook-loop-"+sessHash+".json")
	state := hookLoopState{Entries: make(map[string]hookLoopEntry)}
	if raw, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(raw, &state)
		if state.Entries == nil {
			state.Entries = make(map[string]hookLoopEntry)
		}
	}
	for k, e := range state.Entries {
		if now.Sub(e.UpdatedAt) > hookLoopTTL {
			delete(state.Entries, k)
		}
	}
	key := shortSHA256(target + "\x00" + ruleKey)
	prev := state.Entries[key]
	sameContent := contentHash == "" || prev.ContentHash == "" || prev.ContentHash == contentHash
	if prev.RuleID == ruleKey && sameContent && now.Sub(prev.UpdatedAt) <= hookLoopTTL {
		prev.Count++
	} else {
		prev = hookLoopEntry{
			Target:      target,
			RuleID:      ruleKey,
			ContentHash: contentHash,
			Count:       1,
		}
	}
	if contentHash != "" {
		prev.ContentHash = contentHash
	}
	prev.UpdatedAt = now
	state.Entries[key] = prev

	if err := os.MkdirAll(cacheDir, 0o755); err == nil {
		if encoded, mErr := json.Marshal(state); mErr == nil {
			writeHookFileAtomic(path, encoded)
		}
	}
	return prev.Count
}

func writeHookFileAtomic(path string, data []byte) {
	tmp := fmt.Sprintf("%s.%d.tmp", path, os.Getpid())
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return
	}
	for range 5 {
		if err := os.Rename(tmp, path); err == nil {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	_ = os.Remove(tmp)
}

type headMemoryEntry struct {
	Scope string `json:"scope"`
	Text  string `json:"text"`
}

type headJITCache struct {
	SchemaVersion int                 `json:"schema_version"`
	HeadSHA       string              `json:"head_sha"`
	KBDirsKey     string              `json:"kb_dirs_key"`
	Notes         []model.KBNote      `json:"notes"`
	Rules         []model.RuleSpec    `json:"rules"`
	Memory        []headMemoryEntry   `json:"memory,omitempty"`
	Invariants    map[string][]string `json:"invariants,omitempty"`
}

// loadHeadJITCacheReadOnly reads committed HEAD KB notes, custom rules, memory, and code invariants strictly
// from the pre-warmed `<git-dir>/loup/kb-cache.json` with ZERO `git.exe` spawns and ZERO writes.
// On cache miss or stale headSHA it returns nil so PreToolUse stays <1ms silent.
func loadHeadJITCacheReadOnly(repo *gitrepo.Repo, headSHA string, kbDirs []string) ([]model.KBNote, []model.RuleSpec, []headMemoryEntry, map[string][]string) {
	if repo == nil || repo.CacheDir() == "" {
		return nil, nil, nil, nil
	}
	if headSHA == "" {
		if _, fastSHA, fErr := gitrepo.OpenFast(context.Background(), repo.TopLevel); fErr == nil && fastSHA != "" {
			headSHA = fastSHA
		}
	}
	if headSHA == "" {
		return nil, nil, nil, nil
	}
	sortedDirs := slices.Clone(kbDirs)
	slices.Sort(sortedDirs)
	dirsKey := strings.Join(sortedDirs, "\x00")

	cachePath := filepath.Join(repo.CacheDir(), headJitCacheFile)
	raw, err := os.ReadFile(cachePath)
	if err != nil {
		return nil, nil, nil, nil
	}
	var c headJITCache
	if json.Unmarshal(raw, &c) == nil && c.SchemaVersion == headJitSchemaVer && c.HeadSHA == headSHA && c.KBDirsKey == dirsKey {
		return c.Notes, c.Rules, c.Memory, c.Invariants
	}
	return nil, nil, nil, nil
}

// IsHeadJITCacheStale reports whether `<cacheDir>/kb-cache.json` is missing or stale for headSHA.
func IsHeadJITCacheStale(cacheDir, headSHA string, kbDirs []string) bool {
	if cacheDir == "" || headSHA == "" {
		return false
	}
	raw, err := os.ReadFile(filepath.Join(cacheDir, headJitCacheFile))
	if err != nil {
		return true
	}
	sortedDirs := slices.Clone(kbDirs)
	slices.Sort(sortedDirs)
	dirsKey := strings.Join(sortedDirs, "\x00")
	var c headJITCache
	return json.Unmarshal(raw, &c) != nil || c.SchemaVersion != headJitSchemaVer || c.HeadSHA != headSHA || c.KBDirsKey != dirsKey
}

// WarmHeadJITCache pre-warms `<git-dir>/loup/kb-cache.json` strictly from committed HEAD off the hot path
// (called by indexRepo / check / init so PreToolUse hits disk in <0.5ms with zero git subprocesses).
func WarmHeadJITCache(ctx context.Context, repo *gitrepo.Repo, headSHA string, kbDirs []string) {
	_, _, _, _ = loadHeadJITCache(ctx, repo, headSHA, kbDirs, nil)
}

// WarmHeadJITCacheWithFiles pre-warms `<git-dir>/loup/kb-cache.json` using indexed FileFacts to pinpoint
// files containing `// loup:invariant:` comments while still loading their bytes strictly from committed HEAD.
func WarmHeadJITCacheWithFiles(ctx context.Context, repo *gitrepo.Repo, headSHA string, kbDirs []string, files []*astcore.FileFacts) {
	_, _, _, _ = loadHeadJITCache(ctx, repo, headSHA, kbDirs, files)
}

// loadHeadJITCache loads (and warms) committed HEAD KB notes, custom rules, memory, and code invariants in `<git-dir>/loup/kb-cache.json`.
func loadHeadJITCache(ctx context.Context, repo *gitrepo.Repo, headSHA string, kbDirs []string, indexedFiles []*astcore.FileFacts) ([]model.KBNote, []model.RuleSpec, []headMemoryEntry, map[string][]string) {
	if repo == nil {
		return nil, nil, nil, nil
	}
	if headSHA == "" {
		if _, fastSHA, fErr := gitrepo.OpenFast(ctx, repo.TopLevel); fErr == nil && fastSHA != "" {
			headSHA = fastSHA
		} else {
			headSHA, _ = repo.HeadSHA(ctx)
		}
	}
	sortedDirs := slices.Clone(kbDirs)
	slices.Sort(sortedDirs)
	dirsKey := strings.Join(sortedDirs, "\x00")

	cachePath := ""
	if repo.CacheDir() != "" && headSHA != "" {
		cachePath = filepath.Join(repo.CacheDir(), headJitCacheFile)
		if raw, err := os.ReadFile(cachePath); err == nil {
			var c headJITCache
			if json.Unmarshal(raw, &c) == nil && c.SchemaVersion == headJitSchemaVer && c.HeadSHA == headSHA && c.KBDirsKey == dirsKey {
				return c.Notes, c.Rules, c.Memory, c.Invariants
			}
		}
	}

	var notes []model.KBNote
	var headFiles []string
	if hfList, err := repo.ListTreeFiles(ctx, "HEAD", ""); err == nil {
		headFiles = hfList
		var kbCandidates []string
		for _, hf := range headFiles {
			if strings.HasSuffix(strings.ToLower(hf), ".md") && docindex.IsKBPath(hf, kbDirs) {
				kbCandidates = append(kbCandidates, hf)
				if len(kbCandidates) >= maxJITDocFiles {
					break
				}
			}
		}
		if len(kbCandidates) > 0 {
			specs := make([]string, len(kbCandidates))
			for i, hf := range kbCandidates {
				specs[i] = "HEAD:" + hf
			}
			blobs, bErr := repo.BatchShowFiles(ctx, specs)
			for _, hf := range kbCandidates {
				var raw []byte
				if bErr == nil && blobs != nil {
					raw = blobs["HEAD:"+hf]
				} else {
					raw, _ = repo.ShowFile(ctx, "HEAD", hf)
				}
				if len(raw) == 0 || len(raw) > maxJITDocBytes || hasUnsafePromptRunes(raw) {
					continue
				}
				if note, isKB := docindex.ParseKBNote(hf, raw, kbDirs); isKB {
					notes = append(notes, note)
				}
			}
		}
	}

	if ctx.Err() != nil {
		return nil, nil, nil, nil
	}
	headInvs := collectHeadCodeInvariants(ctx, repo, headFiles, indexedFiles)
	if ctx.Err() != nil {
		return nil, nil, nil, nil
	}

	headRules := loadHeadRules(ctx, repo)
	var allHeadRecs []model.MemoryRecord
	if memJSONL, mErr := repo.ShowFile(ctx, "HEAD", docindex.MemoryJSONLRelPath); mErr == nil && len(memJSONL) > 0 && len(memJSONL) <= maxJITDocBytes && !hasUnsafePromptRunes(memJSONL) {
		allHeadRecs = append(allHeadRecs, docindex.ParseMemoryJSONL(memJSONL)...)
	}
	if memRaw, mErr := repo.ShowFile(ctx, "HEAD", docindex.MemoryMDRelPath); mErr == nil && len(memRaw) > 0 && len(memRaw) <= maxJITDocBytes && !hasUnsafePromptRunes(memRaw) {
		allHeadRecs = append(allHeadRecs, docindex.ParseMemoryMD(memRaw)...)
	}
	var headMem []headMemoryEntry
	for _, r := range docindex.SortMemoriesBySpecificity(docindex.DeduplicateActiveMemories(allHeadRecs)) {
		headMem = append(headMem, headMemoryEntry{Scope: r.Scope, Text: r.Text})
	}
	// Never persist partial/empty kb-cache.json if ctx expired midway (prevents commit-long JIT blackout!).
	if cachePath != "" && ctx.Err() == nil {
		if err := os.MkdirAll(filepath.Dir(cachePath), 0o755); err == nil {
			if encoded, mErr := json.Marshal(headJITCache{
				SchemaVersion: headJitSchemaVer,
				HeadSHA:       headSHA,
				KBDirsKey:     dirsKey,
				Notes:         notes,
				Rules:         headRules,
				Memory:        headMem,
				Invariants:    headInvs,
			}); mErr == nil {
				writeHookFileAtomic(cachePath, encoded)
			}
		}
	}
	return notes, headRules, headMem, headInvs
}

// collectHeadCodeInvariants extracts committed HEAD `// loup:invariant:` comments into kb-cache.json
// off the hot path so PreToolUse delivers HEAD-trusted code invariants with 0 git.exe spawns.
func collectHeadCodeInvariants(ctx context.Context, repo *gitrepo.Repo, headFiles []string, indexedFiles []*astcore.FileFacts) map[string][]string {
	if repo == nil {
		return nil
	}
	var candPaths []string
	if len(indexedFiles) > 0 {
		for _, f := range indexedFiles {
			if f != nil && len(f.Invariants) > 0 {
				candPaths = append(candPaths, filepath.ToSlash(f.Path))
				if len(candPaths) >= maxJITDocFiles {
					break
				}
			}
		}
	} else {
		for _, hf := range headFiles {
			if len(candPaths) >= maxJITDocFiles {
				break
			}
			ext := strings.ToLower(filepath.Ext(hf))
			switch ext {
			case ".go", ".ts", ".tsx", ".js", ".jsx", ".py", ".rs", ".cs", ".java", ".kt", ".c", ".cpp", ".h", ".sql":
				candPaths = append(candPaths, filepath.ToSlash(hf))
			}
		}
	}
	if len(candPaths) == 0 {
		return nil
	}
	specs := make([]string, len(candPaths))
	for i, p := range candPaths {
		specs[i] = "HEAD:" + p
	}
	blobs, err := repo.BatchShowFiles(ctx, specs)
	if err != nil || len(blobs) == 0 {
		return nil
	}
	out := make(map[string][]string)
	for _, p := range candPaths {
		raw := blobs["HEAD:"+p]
		if len(raw) == 0 || len(raw) > maxJITDocBytes || hasUnsafePromptRunes(raw) {
			continue
		}
		var invs []string
		for _, inv := range astcore.ExtractInvariantsRaw(p, raw) {
			if len(invs) >= 3 {
				break
			}
			if txt := firstMeaningfulLines(inv.Text, 160); txt != "" {
				invs = append(invs, txt)
			}
		}
		if len(invs) > 0 {
			out[p] = invs
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func toRepoRel(repoRoot, rawPath string) string {
	return gitrepo.ToRepoRel(repoRoot, rawPath)
}

func extractInstallPkgNames(ecosystem, rawArgs string) []string {
	var out []string
	skipNext := false
	for tok := range strings.FieldsSeq(rawArgs) {
		if skipNext {
			skipNext = false
			continue
		}
		if strings.HasPrefix(tok, "-") {
			if tok == "-r" || tok == "-c" || tok == "-e" || tok == "--registry" || tok == "--index-url" {
				skipNext = true
			}
			continue
		}
		tok = strings.Trim(tok, `"'`)
		if tok == "" || strings.HasPrefix(tok, ".") || strings.HasPrefix(tok, "/") || strings.Contains(tok, "://") {
			continue
		}
		switch ecosystem {
		case "npm":
			if idx := strings.LastIndexByte(tok, '@'); idx > 0 {
				tok = tok[:idx]
			}
		case "go":
			if mod, _, ok := strings.Cut(tok, "@"); ok {
				tok = mod
			}
		case "pypi", "crates":
			for _, sep := range []string{"==", ">=", "<=", "~=", "!=", ">", "<", "@", "["} {
				if before, _, ok := strings.Cut(tok, sep); ok {
					tok = before
				}
			}
		}
		tok = cmp.Or(strings.TrimSpace(tok), "")
		if tok != "" {
			out = append(out, tok)
		}
	}
	return out
}
