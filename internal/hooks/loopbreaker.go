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

	"github.com/seaG7/Loup/internal/docindex"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/model"
)

// loup:invariant: Loop-breaker must never flip PreToolUse, Tier-A HardBlocker, Tier-B NoInlineWaiver, or Core Integrity blocks to allowed.
const (
	hookLoopTTL      = 2 * time.Hour
	hookLoopLimit    = 3
	headJitCacheFile = "kb-cache.json"
	headJitSchemaVer = 2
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
// (session, target, sorted_rule_ids) — independent of shifting line numbers — and appends human
// escalation guidance at strike >= 3 (setting LoopBroken=true for runs.jsonl telemetry).
// SECURITY (P0-1): NEVER flips PreToolUse, Tier-A HardBlocker, Tier-B NoInlineWaiver, or Core Integrity blocks to Blocked=false!
func applyHookLoopBreaker(cacheDir, sessionKey, target string, dec Decision) Decision {
	if !dec.Blocked || cacheDir == "" || len(dec.RuleIDs) == 0 {
		return dec
	}
	sortedIDs := slices.Clone(dec.RuleIDs)
	slices.Sort(sortedIDs)
	sortedIDs = slices.Compact(sortedIDs)
	ruleKey := strings.Join(sortedIDs, ",")
	count := recordHookLoopBlock(cacheDir, sessionKey, target, ruleKey, time.Now().UTC())
	dec.LoopCount = count
	if count >= hookLoopLimit {
		dec.LoopBroken = true
		dec.Message += fmt.Sprintf("\nLoop breaker (%d/%d repeated blocks on %s): pause and ask the user for guidance or a scoped fix instead of retrying the same edit.", count, hookLoopLimit, sortedIDs[0])
	}
	return dec
}

func recordHookLoopBlock(cacheDir, sessionKey, target, ruleKey string, now time.Time) int {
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
	if prev.RuleID == ruleKey && now.Sub(prev.UpdatedAt) <= hookLoopTTL {
		prev.Count++
	} else {
		prev = hookLoopEntry{
			Target: target,
			RuleID: ruleKey,
			Count:  1,
		}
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
	SchemaVersion int               `json:"schema_version"`
	HeadSHA       string            `json:"head_sha"`
	KBDirsKey     string            `json:"kb_dirs_key"`
	Notes         []model.KBNote    `json:"notes"`
	Rules         []model.RuleSpec  `json:"rules"`
	Memory        []headMemoryEntry `json:"memory,omitempty"`
}

// loadHeadJITCache loads committed HEAD KB notes, custom rules, and `.loup/memory.md` using a HEAD-SHA-keyed cache
// in `<git-dir>/loup/kb-cache.json` (STRICTLY HEAD-trusted — zero dirty working-tree prompt injection!).
func loadHeadJITCache(ctx context.Context, repo *gitrepo.Repo, kbDirs []string) ([]model.KBNote, []model.RuleSpec, []headMemoryEntry) {
	if repo == nil {
		return nil, nil, nil
	}
	headSHA := ""
	if _, fastSHA, fErr := gitrepo.OpenFast(ctx, repo.TopLevel); fErr == nil && fastSHA != "" {
		headSHA = fastSHA
	} else {
		headSHA, _ = repo.HeadSHA(ctx)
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
				return c.Notes, c.Rules, c.Memory
			}
		}
	}

	var notes []model.KBNote
	if headFiles, err := repo.ListTreeFiles(ctx, "HEAD", ""); err == nil {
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
	if cachePath != "" {
		if err := os.MkdirAll(filepath.Dir(cachePath), 0o755); err == nil {
			if encoded, mErr := json.Marshal(headJITCache{
				SchemaVersion: headJitSchemaVer,
				HeadSHA:       headSHA,
				KBDirsKey:     dirsKey,
				Notes:         notes,
				Rules:         headRules,
				Memory:        headMem,
			}); mErr == nil {
				writeHookFileAtomic(cachePath, encoded)
			}
		}
	}
	return notes, headRules, headMem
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
