package hooks

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/docindex"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/model"
	"github.com/seaG7/Loup/internal/rules"
)

// loup:invariant: Loop-breaker must never flip PreToolUse, Tier-A HardBlocker, Tier-B NoInlineWaiver, or Core Integrity blocks to allowed.
const (
	hookLoopTTL      = 2 * time.Hour
	hookLoopLimit    = 3
	headJitCacheFile = "kb-cache.json"
	headJitSchemaVer = 4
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

// ResetHookLoopBreaker appends a reset record to the session's append-only loop-breaker log
// when a Post/Stop check passes with 0 blockers so subsequent unrelated failures start at strike 1.
func ResetHookLoopBreaker(cacheDir, sessionKey string) {
	if cacheDir == "" || strings.TrimSpace(sessionKey) == "" {
		return
	}
	sessHash := shortSHA256(sessionKey)[:12]
	path := filepath.Join(cacheDir, "hook-loop-"+sessHash+".log")
	if _, err := os.Stat(path); err != nil {
		return // No loop-breaker log exists yet -> 0 disk writes on clean steady state!
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	_, _ = fmt.Fprintf(f, "RESET\t%d\n", time.Now().UTC().Unix())
	_ = f.Close()
}

func recordHookLoopBlock(cacheDir, sessionKey, target, ruleKey, contentHash string, now time.Time) int {
	if cacheDir == "" {
		return 1
	}
	sessHash := shortSHA256(sessionKey)[:12]
	path := filepath.Join(cacheDir, "hook-loop-"+sessHash+".log")
	key := shortSHA256(target + "\x00" + ruleKey)
	cutoff := now.Add(-hookLoopTTL).Unix()

	// Append-only lock-free log: read existing lines to compute current consecutive strike count!
	count := 1
	if raw, err := os.ReadFile(path); err == nil {
		var prevHash string
		prevCount := 0
		for line := range strings.SplitSeq(string(raw), "\n") {
			t := strings.TrimRight(line, "\r")
			if strings.TrimSpace(t) == "" {
				continue
			}
			parts := strings.Split(t, "\t")
			if parts[0] == "RESET" {
				if len(parts) >= 2 {
					if ts, pErr := strconv.ParseInt(parts[1], 10, 64); pErr == nil && ts >= cutoff {
						prevCount = 0
						prevHash = ""
					}
				}
				continue
			}
			if len(parts) < 3 || parts[0] != "BLK" {
				continue
			}
			ts, pErr := strconv.ParseInt(parts[1], 10, 64)
			if pErr != nil || ts < cutoff {
				continue
			}
			if parts[2] != key {
				continue
			}
			lineHash := ""
			if len(parts) >= 4 {
				lineHash = parts[3]
			}
			same := lineHash == "" || prevHash == "" || lineHash == prevHash
			if prevCount == 0 {
				prevCount = 1
				prevHash = lineHash
			} else if same {
				prevCount++
				if lineHash != "" {
					prevHash = lineHash
				}
			} else {
				prevCount = 1
				prevHash = lineHash
			}
		}
		if prevCount > 0 && (contentHash == "" || prevHash == "" || prevHash == contentHash) {
			count = prevCount + 1
		}
	}

	if err := os.MkdirAll(cacheDir, 0o700); err == nil {
		if f, oErr := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); oErr == nil {
			_, _ = fmt.Fprintf(f, "BLK\t%d\t%s\t%s\n", now.Unix(), key, contentHash)
			_ = f.Close()
		}
	}
	return count
}

func writeHookFileAtomic(path string, data []byte) {
	f, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".*.tmp")
	if err != nil {
		return
	}
	tmp := f.Name()
	if _, wErr := f.Write(data); wErr != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return
	}
	if cErr := f.Close(); cErr != nil {
		_ = os.Remove(tmp)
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
	SchemaVersion      int                 `json:"schema_version"`
	HeadSHA            string              `json:"head_sha"`
	KBDirsKey          string              `json:"kb_dirs_key"`
	SavedAt            time.Time           `json:"saved_at,omitzero"`
	InvariantsComplete bool                `json:"invariants_complete"`
	Notes              []model.KBNote      `json:"notes"`
	Rules              []model.RuleSpec    `json:"rules"`
	Memory             []headMemoryEntry   `json:"memory,omitempty"`
	Invariants         map[string][]string `json:"invariants,omitempty"`
}

const headJitCrossCommitTTL = 24 * time.Hour

// loadHeadJITCacheReadOnly reads committed HEAD KB notes, custom rules, memory, and code invariants strictly
// from the pre-warmed `<git-dir>/loup/kb-cache.json` with ZERO `git.exe` spawns and ZERO writes.
// Returns (notes, rules, memory, invariants, cacheLoaded) so callers never stamp `hook-seen-*.mark`
// on a cold/missing cache!
func loadHeadJITCacheReadOnly(repo *gitrepo.Repo, headSHA string, kbDirs []string) ([]model.KBNote, []model.RuleSpec, []headMemoryEntry, map[string][]string, bool) {
	if repo == nil || repo.CacheDir() == "" {
		return nil, nil, nil, nil, false
	}
	if headSHA == "" {
		if _, fastSHA, fErr := gitrepo.OpenFast(context.Background(), repo.TopLevel); fErr == nil && fastSHA != "" {
			headSHA = fastSHA
		}
	}
	if headSHA == "" {
		return nil, nil, nil, nil, false
	}
	sortedDirs := slices.Clone(kbDirs)
	slices.Sort(sortedDirs)
	dirsKey := strings.Join(sortedDirs, "\x00")

	cachePath := filepath.Join(repo.CacheDir(), headJitCacheFile)
	raw, err := os.ReadFile(cachePath)
	if err != nil {
		return nil, nil, nil, nil, false
	}
	var c headJITCache
	if json.Unmarshal(raw, &c) == nil && c.SchemaVersion == headJitSchemaVer && c.KBDirsKey == dirsKey && c.HeadSHA != "" {
		if c.HeadSHA == headSHA || (!c.SavedAt.IsZero() && time.Since(c.SavedAt) <= headJitCrossCommitTTL) {
			return c.Notes, c.Rules, c.Memory, c.Invariants, true
		}
	}
	return nil, nil, nil, nil, false
}

// IsHeadJITCacheStale reports whether `<cacheDir>/kb-cache.json` is missing or stale for headSHA.
func IsHeadJITCacheStale(cacheDir, headSHA string, kbDirs []string) bool {
	return isHeadJITCacheStale(cacheDir, headSHA, kbDirs, false)
}

// IsHeadJITCacheStaleFull reports whether `<cacheDir>/kb-cache.json` is missing, stale, or only light-warmed
// (missing full code-invariant coverage) so off-hot-path `indexRepo` upgrades light Stop caches.
func IsHeadJITCacheStaleFull(cacheDir, headSHA string, kbDirs []string) bool {
	return isHeadJITCacheStale(cacheDir, headSHA, kbDirs, true)
}

func isHeadJITCacheStale(cacheDir, headSHA string, kbDirs []string, requireCompleteInvariants bool) bool {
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
	if json.Unmarshal(raw, &c) != nil || c.SchemaVersion != headJitSchemaVer || c.HeadSHA != headSHA || c.KBDirsKey != dirsKey {
		return true
	}
	if requireCompleteInvariants && !c.InvariantsComplete {
		return true
	}
	return false
}

// WarmHeadJITCache pre-warms `<git-dir>/loup/kb-cache.json` strictly from committed HEAD off the hot path
// (called by indexRepo / check / init so PreToolUse hits disk in <0.5ms with zero git subprocesses).
func WarmHeadJITCache(ctx context.Context, repo *gitrepo.Repo, headSHA string, kbDirs []string) {
	_, _, _, _ = loadHeadJITCache(ctx, repo, headSHA, kbDirs, nil, true)
}

// WarmHeadJITCacheLight pre-warms `<git-dir>/loup/kb-cache.json` strictly for KB notes, `.loup/rules/*.toml`,
// and `.loup/memory.{jsonl,md}` in at most 1 ListTreeFiles + 1 BatchShowFiles (NEVER scanning 200 arbitrary
// source files on interactive Stop hooks). Preserves previously cached code invariants if present.
func WarmHeadJITCacheLight(ctx context.Context, repo *gitrepo.Repo, headSHA string, kbDirs []string) {
	_, _, _, _ = loadHeadJITCache(ctx, repo, headSHA, kbDirs, nil, false)
}

// WarmHeadJITCacheWithFiles pre-warms `<git-dir>/loup/kb-cache.json` using indexed FileFacts to pinpoint
// files containing `// loup:invariant:` comments while still loading their bytes strictly from committed HEAD.
func WarmHeadJITCacheWithFiles(ctx context.Context, repo *gitrepo.Repo, headSHA string, kbDirs []string, files []*astcore.FileFacts) {
	_, _, _, _ = loadHeadJITCache(ctx, repo, headSHA, kbDirs, files, false)
}

// loadHeadJITCache loads (and warms) committed HEAD KB notes, custom rules, memory, and code invariants in `<git-dir>/loup/kb-cache.json`
// using at most 1 `ListTreeFiles("HEAD", "")` + 1 `BatchShowFiles` call!
func loadHeadJITCache(ctx context.Context, repo *gitrepo.Repo, headSHA string, kbDirs []string, indexedFiles []*astcore.FileFacts, scanBlindInvariants bool) ([]model.KBNote, []model.RuleSpec, []headMemoryEntry, map[string][]string) {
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
	wantCompleteInvariants := len(indexedFiles) > 0 || scanBlindInvariants
	var prevInvPaths []string
	if repo.CacheDir() != "" && headSHA != "" {
		cachePath = filepath.Join(repo.CacheDir(), headJitCacheFile)
		if raw, err := os.ReadFile(cachePath); err == nil {
			var c headJITCache
			if json.Unmarshal(raw, &c) == nil && c.SchemaVersion == headJitSchemaVer {
				if c.HeadSHA == headSHA && c.KBDirsKey == dirsKey && (!wantCompleteInvariants || c.InvariantsComplete) {
					return c.Notes, c.Rules, c.Memory, c.Invariants
				}
				for p := range c.Invariants {
					prevInvPaths = append(prevInvPaths, filepath.ToSlash(p))
				}
				slices.Sort(prevInvPaths)
			}
		}
	}

	// Pathspec-scoped tree listing in light mode OR whenever indexedFiles is already supplied
	// (avoids enumerating 100k+ tracked files via `git ls-tree -r HEAD ""`!).
	var headFiles []string
	scopedOnly := !wantCompleteInvariants || len(indexedFiles) > 0
	if scopedOnly {
		seenHF := make(map[string]bool)
		prefixes := []string{".loup", ".claude/rules", ".cursor/rules", ".opencode/rules", ".agents/rules"}
		effectiveKBDirs := kbDirs
		if len(effectiveKBDirs) == 0 {
			effectiveKBDirs = docindex.DefaultKBDirs
		}
		for _, kd := range effectiveKBDirs {
			if clean := strings.Trim(strings.TrimSpace(filepath.ToSlash(kd)), "/"); clean != "" {
				prefixes = append(prefixes, clean)
			}
		}
		for _, pref := range prefixes {
			if ctx.Err() != nil {
				return nil, nil, nil, nil
			}
			if list, lErr := repo.ListTreeFiles(ctx, "HEAD", pref); lErr == nil {
				for _, hf := range list {
					if !seenHF[hf] {
						seenHF[hf] = true
						headFiles = append(headFiles, hf)
					}
				}
			}
		}
	} else {
		var err error
		headFiles, err = repo.ListTreeFiles(ctx, "HEAD", "")
		if err != nil || ctx.Err() != nil {
			return nil, nil, nil, nil
		}
	}

	rulesPrefix := rules.RulesDir + "/"
	var kbCandidates, ruleCandidates, invCandidates []string
	hasMemJSONL, hasMemMD := false, false
	headSet := make(map[string]bool, len(headFiles))
	for _, hf := range headFiles {
		norm := filepath.ToSlash(hf)
		headSet[norm] = true
		low := strings.ToLower(norm)
		if len(kbCandidates) < maxJITDocFiles && (strings.HasSuffix(low, ".md") || strings.HasSuffix(low, ".mdc")) && docindex.IsKBPath(norm, kbDirs) {
			kbCandidates = append(kbCandidates, norm)
		}
		if strings.HasPrefix(norm, rulesPrefix) && strings.HasSuffix(low, ".toml") {
			ruleCandidates = append(ruleCandidates, norm)
		}
		if norm == docindex.MemoryJSONLRelPath {
			hasMemJSONL = true
		} else if norm == docindex.MemoryMDRelPath {
			hasMemMD = true
		}
	}

	if len(indexedFiles) > 0 {
		for _, f := range indexedFiles {
			if f != nil && len(f.Invariants) > 0 {
				p := filepath.ToSlash(f.Path)
				// When scopedOnly is true, BatchShowFiles safely ignores untracked/deleted files at HEAD.
				if scopedOnly || headSet[p] {
					invCandidates = append(invCandidates, p)
					if len(invCandidates) >= maxJITDocFiles {
						break
					}
				}
			}
		}
	} else if scanBlindInvariants {
		for _, hf := range headFiles {
			if len(invCandidates) >= maxJITDocFiles {
				break
			}
			ext := strings.ToLower(filepath.Ext(hf))
			switch ext {
			case ".go", ".ts", ".tsx", ".js", ".jsx", ".py", ".rs", ".cs", ".java", ".kt", ".c", ".cpp", ".h", ".sql":
				invCandidates = append(invCandidates, filepath.ToSlash(hf))
			}
		}
	} else if len(prevInvPaths) > 0 {
		// Light Stop refresh: re-verify only previously known invariant files strictly from current HEAD
		// inside the SAME single BatchShowFiles call (do NOT filter through pathspec-scoped headSet,
		// because headSet only covers .loup/kbDirs in light mode; BatchShowFiles skips deleted files cleanly!).
		for _, p := range prevInvPaths {
			if !wantCompleteInvariants || headSet[p] {
				invCandidates = append(invCandidates, p)
				if len(invCandidates) >= maxJITDocFiles {
					break
				}
			}
		}
	}

	// Single consolidated BatchShowFiles call for ALL KB notes, rules, memory, and code invariants!
	specSet := make(map[string]bool, len(kbCandidates)+len(ruleCandidates)+len(invCandidates)+2)
	specs := make([]string, 0, len(kbCandidates)+len(ruleCandidates)+len(invCandidates)+2)
	addSpec := func(rel string) {
		spec := "HEAD:" + rel
		if !specSet[spec] {
			specSet[spec] = true
			specs = append(specs, spec)
		}
	}
	for _, p := range kbCandidates {
		addSpec(p)
	}
	for _, p := range ruleCandidates {
		addSpec(p)
	}
	for _, p := range invCandidates {
		addSpec(p)
	}
	if hasMemJSONL {
		addSpec(docindex.MemoryJSONLRelPath)
	}
	if hasMemMD {
		addSpec(docindex.MemoryMDRelPath)
	}

	var blobs map[string][]byte
	if len(specs) > 0 {
		var bErr error
		blobs, bErr = repo.BatchShowFiles(ctx, specs)
		if bErr != nil || ctx.Err() != nil {
			return nil, nil, nil, nil
		}
	}

	var notes []model.KBNote
	for _, hf := range kbCandidates {
		raw := blobs["HEAD:"+hf]
		if len(raw) == 0 || len(raw) > maxJITDocBytes || hasUnsafePromptRunes(raw) {
			continue
		}
		if note, isKB := docindex.ParseKBNote(hf, raw, kbDirs); isKB {
			notes = append(notes, note)
		}
	}

	var headRules []model.RuleSpec
	for _, rel := range ruleCandidates {
		raw := blobs["HEAD:"+rel]
		if len(raw) == 0 || hasUnsafePromptRunes(raw) {
			continue
		}
		if parsed, pErr := rules.ParseBytes(rel, raw); pErr == nil {
			headRules = append(headRules, parsed...)
		}
	}

	var allHeadRecs []model.MemoryRecord
	if hasMemJSONL {
		if memJSONL := blobs["HEAD:"+docindex.MemoryJSONLRelPath]; len(memJSONL) > 0 && len(memJSONL) <= maxJITDocBytes && !hasUnsafePromptRunes(memJSONL) {
			allHeadRecs = append(allHeadRecs, docindex.ParseMemoryJSONL(memJSONL)...)
		}
	}
	if hasMemMD {
		if memRaw := blobs["HEAD:"+docindex.MemoryMDRelPath]; len(memRaw) > 0 && len(memRaw) <= maxJITDocBytes && !hasUnsafePromptRunes(memRaw) {
			allHeadRecs = append(allHeadRecs, docindex.ParseMemoryMD(memRaw)...)
		}
	}
	var headMem []headMemoryEntry
	for _, r := range docindex.SortMemoriesBySpecificity(docindex.DeduplicateActiveMemories(allHeadRecs)) {
		headMem = append(headMem, headMemoryEntry{Scope: r.Scope, Text: r.Text})
	}

	var headInvs map[string][]string
	if len(invCandidates) > 0 {
		out := make(map[string][]string)
		for _, p := range invCandidates {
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
		if len(out) > 0 {
			headInvs = out
		}
	}

	// Never persist partial/empty kb-cache.json if ctx expired midway (prevents commit-long JIT blackout!).
	if cachePath != "" && ctx.Err() == nil {
		if err := os.MkdirAll(filepath.Dir(cachePath), 0o755); err == nil {
			if encoded, mErr := json.Marshal(headJITCache{
				SchemaVersion:      headJitSchemaVer,
				HeadSHA:            headSHA,
				KBDirsKey:          dirsKey,
				SavedAt:            time.Now().UTC(),
				InvariantsComplete: wantCompleteInvariants,
				Notes:              notes,
				Rules:              headRules,
				Memory:             headMem,
				Invariants:         headInvs,
			}); mErr == nil {
				writeHookFileAtomic(cachePath, encoded)
			}
		}
	}
	return notes, headRules, headMem, headInvs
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
