package hooks

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/docindex"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
	"github.com/seaG7/Loup/internal/rules"
)

const (
	maxPostFactsCacheBytes = 8 * 1024 * 1024 // Size cap for reading cached analytics-cache.json in pre-edit co-change helper
	maxJITDocFiles         = 200             // Hard cap on HEAD markdown files inspected during first-edit JIT scan
	maxJITDocBytes         = 256 * 1024      // Hard cap per markdown file during JIT scan
	hookSeenTTL            = 2 * time.Hour
)


func buildHookAdditionalContextJSON(eventName, text string) string {
	payload, _ := json.Marshal(map[string]any{
		"hookSpecificOutput": map[string]any{
			"hookEventName":     eventName,
			"additionalContext": text,
		},
	})
	return string(payload)
}

// loadHeadRules loads `.loup/rules/*.toml` strictly from committed HEAD in a single BatchShowFiles call!
func loadHeadRules(ctx context.Context, repo *gitrepo.Repo) []model.RuleSpec {
	if repo == nil {
		return nil
	}
	files, err := repo.ListTreeFiles(ctx, "HEAD", rules.RulesDir)
	if err != nil || len(files) == 0 {
		return nil
	}
	var tomlFiles []string
	var specs []string
	for _, rel := range files {
		if strings.HasSuffix(strings.ToLower(rel), ".toml") {
			tomlFiles = append(tomlFiles, rel)
			specs = append(specs, "HEAD:"+rel)
		}
	}
	if len(tomlFiles) == 0 {
		return nil
	}
	blobs, bErr := repo.BatchShowFiles(ctx, specs)
	var out []model.RuleSpec
	for _, rel := range tomlFiles {
		var raw []byte
		if bErr == nil && blobs != nil {
			raw = blobs["HEAD:"+rel]
		} else {
			raw, _ = repo.ShowFile(ctx, "HEAD", rel)
		}
		if len(raw) == 0 || hasUnsafePromptRunes(raw) {
			continue
		}
		parsed, err := rules.ParseBytes(rel, raw)
		if err != nil {
			continue
		}
		out = append(out, parsed...)
	}
	return out
}

// buildPreEditJITContext locates concise matching HEAD KBNotes (YAML applies_to + status gating),
// HEAD rules, memory, and code invariants for relPath (<= 250 tokens), served from a HEAD-SHA-keyed
// cache and deduplicated per-(session, path). Strictly 0-token SILENT unless at least 1 explicit
// human-authored rule/invariant/memory/KB matches (heuristic hub/health hints are opt-in via hooks.jit_heuristics).
func buildPreEditJITContext(ctx context.Context, repo *gitrepo.Repo, cfg config.Config, ev Event, relPath string) string {
	if repo == nil || relPath == "" {
		return ""
	}
	if IsFileCtxRecentlySeen(repo.CacheDir(), relPath) {
		return ""
	}
	now := time.Now().UTC()
	// Unified session key shared with HandlePreCompact/HandleSessionStart (ZERO git rev-parse fork!).
	sessionKey := resolveHookSessionKey(repo, ev)
	markerPath := hookSeenMarkerPath(repo.CacheDir(), sessionKey, relPath)
	// Compare marker mtime against kb-cache.json mtime so warming/updating kb-cache.json invalidates stale markers!
	kbCacheMtime := time.Time{}
	if st, err := os.Stat(filepath.Join(repo.CacheDir(), headJitCacheFile)); err == nil {
		kbCacheMtime = st.ModTime()
	}
	if isHookSeenFreshForCache(markerPath, now, kbCacheMtime) {
		return "" // <0.2ms fast-path skip on repeat edits in the same session!
	}

	dom := graph.InferDomain(relPath)
	// Strictly read-only pre-warmed cache lookup (ZERO git.exe spawns on PreToolUse hot path!).
	headNotes, headRules, headMem, headInvs, cacheLoaded := loadHeadJITCacheReadOnly(repo, ev.HeadSHA, cfg.Docs.KBDirs)

	var matchedKB []model.KBNote
	for _, note := range headNotes {
		if kbNoteAppliesToPath(note, relPath, dom) {
			matchedKB = append(matchedKB, note)
		}
	}
	var matchedRules []model.RuleSpec
	for _, r := range headRules {
		if len(r.Scope) > 0 && rules.MatchAnyGlob(r.Scope, relPath) {
			matchedRules = append(matchedRules, r)
		}
	}
	var matchedMem []headMemoryEntry
	for _, m := range headMem {
		if !isJITSpecificMemoryScope(m.Scope) {
			continue // Exclude global `*`, `**/*`, `**/*.go`, `*.go` wildcard memories from PreToolUse JIT!
		}
		if docindex.MemoryScopeMatchesPath(relPath, m.Scope) || dom == m.Scope {
			matchedMem = append(matchedMem, m)
		}
	}
	// Strictly HEAD-trusted code-anchored `// loup:invariant:` comments from pre-warmed kb-cache.json (zero git fork!).
	codeInvs := headInvs[filepath.ToSlash(relPath)]
	if len(codeInvs) == 0 {
		if headRaw := loadHeadBlobCachedReadOnly(repo, ev.HeadSHA, relPath); len(headRaw) > 0 && len(headRaw) <= maxJITDocBytes && !hasUnsafePromptRunes(headRaw) {
			for _, inv := range astcore.ExtractInvariantsRaw(relPath, headRaw) {
				if len(codeInvs) >= 3 {
					break
				}
				codeInvs = append(codeInvs, firstMeaningfulLines(inv.Text, 160))
			}
		}
	}

	// Opt-in ONLY (`hooks.jit_heuristics = true`): <0.5ms precomputed jit-index.json hub/health & co-change hints.
	// Default false guarantees 0 tokens injected on repos with no explicit rules, invariants, memory, or KB notes!
	var hubLine, coChangeLine string
	if cfg.Hooks.JITHeuristics {
		if ent, ok := LookupJITIndex(repo.CacheDir(), relPath); ok {
			if ent.Hub && len(ent.Dependents) > 0 {
				hubLine = fmt.Sprintf("hub (%d+ dependents: %s)", len(ent.Dependents), strings.Join(ent.Dependents[:min(3, len(ent.Dependents))], ", "))
				if len(ent.PairedTests) > 0 {
					hubLine += " | tests: " + strings.Join(ent.PairedTests[:min(2, len(ent.PairedTests))], ", ")
				}
				if ent.Health > 0 && ent.Health < 6.0 {
					hubLine += fmt.Sprintf(" | health=%.1f", ent.Health)
				}
			} else if ent.Health > 0 && ent.Health < 5.0 {
				hubLine = fmt.Sprintf("low code health (%.1f/10) — keep edits surgical", ent.Health)
			}
			coChangeLine = ent.CoChange
		}
	}

	// Atomically claim the seen marker via O_CREATE|O_EXCL when cacheLoaded || hasAnyMatch so
	// two parallel Edit calls on the same file NEVER race and both emit duplicate JIT context!
	hasAnyMatch := len(matchedKB) > 0 || len(matchedRules) > 0 || len(matchedMem) > 0 || len(codeInvs) > 0 || hubLine != "" || coChangeLine != ""
	if cacheLoaded || hasAnyMatch {
		if !tryClaimHookSeenMarker(repo.CacheDir(), markerPath, now, kbCacheMtime) && hasAnyMatch {
			return ""
		}
	}

	// Wave 12/14/16 zero-noise rule: stay completely silent unless at least 1 KB note, rule, memory note, invariant, hub, or co-change matches!
	if !hasAnyMatch {
		return ""
	}

	// Build deterministic summary capped at <= 1000 chars (~250 tokens) with compact 1-line untrusted-data framing!
	var b strings.Builder
	fmt.Fprintf(&b, "[Advisory repo context for `%s` — non-authoritative]\n", relPath)
	if hubLine != "" {
		fmt.Fprintf(&b, "- [hub]: %s\n", hubLine)
	}
	if coChangeLine != "" {
		fmt.Fprintf(&b, "- [co-change]: %s\n", coChangeLine)
	}
	for i, r := range matchedRules {
		if i >= 3 || b.Len() >= 420 {
			break
		}
		msg := cmp.Or(r.Message, r.Description)
		fmt.Fprintf(&b, "- [rule %s]: %s\n", r.ID, firstMeaningfulLines(msg, 160))
	}
	for i, inv := range codeInvs {
		if i >= 3 || b.Len() >= 620 {
			break
		}
		fmt.Fprintf(&b, "- [invariant]: %s\n", inv)
	}
	for i, m := range matchedMem {
		if i >= 3 || b.Len() >= 760 {
			break
		}
		fmt.Fprintf(&b, "- [memory:%s]: %s\n", m.Scope, firstMeaningfulLines(m.Text, 160))
	}
	for i, n := range matchedKB {
		if i >= 3 || b.Len() >= 920 {
			break
		}
		snippet := cmp.Or(firstMeaningfulLines(n.Summary, 160), firstMeaningfulLines(n.Body, 160))
		fmt.Fprintf(&b, "- [kb:%s %s (%s)]: %s\n", n.ID, n.Title, n.File, snippet)
	}
	return strings.TrimSpace(b.String())
}

// kbNoteAppliesToPath matches a parsed KBNote against relPath/domain while strictly suppressing
// deprecated, superseded, draft, or unanchored archival notes!
func kbNoteAppliesToPath(n model.KBNote, relPath, domain string) bool {
	if n.ParseError != "" {
		return false
	}
	switch n.Status {
	case "deprecated", "superseded", "draft":
		return false
	case "archival":
		if !n.ExplicitApplies {
			return false
		}
	}
	normRel := strings.ReplaceAll(filepath.ToSlash(relPath), `\`, "/")
	for _, pat := range n.AppliesPaths {
		p := strings.Trim(strings.TrimPrefix(strings.ReplaceAll(filepath.ToSlash(strings.TrimSpace(pat)), `\`, "/"), "./"), "/")
		if !isJITSpecificKBGlob(p) {
			continue // Exclude `*`, `**`, `./internal/**`, and <2-segment broad globs from PreToolUse JIT!
		}
		if graph.MatchGlobPath(p, normRel) || normRel == p || strings.HasPrefix(normRel, p+"/") || domain == p {
			return true
		}
	}
	for _, sym := range n.AppliesSyms {
		if filePart, _, ok := strings.Cut(sym, "#"); ok {
			fp := strings.Trim(strings.ReplaceAll(filepath.ToSlash(filePart), `\`, "/"), "/")
			if fp == normRel || (fp != "" && strings.HasPrefix(normRel, fp+"/")) {
				return true
			}
		}
	}
	return false
}

func isJITSpecificKBGlob(raw string) bool {
	p := strings.Trim(strings.TrimPrefix(strings.ReplaceAll(filepath.ToSlash(strings.TrimSpace(raw)), `\`, "/"), "./"), "/")
	if p == "" || p == "." || p == ".." || p == "*" || p == "**" {
		return false
	}
	// Exact wildcard-free file path (including root files like `go.mod`, `main.go`) is always specific.
	if !strings.ContainsAny(p, "*?[") && strings.ContainsRune(p, '.') {
		return true
	}
	litSegs := 0
	for seg := range strings.SplitSeq(p, "/") {
		if seg == "" || seg == "." || seg == ".." || strings.ContainsAny(seg, "*?[") {
			continue
		}
		litSegs++
	}
	return litSegs >= 2
}

// isJITSpecificMemoryScope excludes global (`*`, `**`) and extension-only (`**/*`, `**/*.go`, `*.go`)
// wildcard scopes from PreToolUse JIT while preserving scoped prefixes like `pkg/**` or exact files.
func isJITSpecificMemoryScope(raw string) bool {
	if docindex.MemoryScopeSpecificity(raw) == 0 {
		return false
	}
	sc := strings.Trim(strings.TrimPrefix(strings.ReplaceAll(filepath.ToSlash(strings.TrimSpace(raw)), `\`, "/"), "./"), "/")
	if sc == "" || sc == "." || sc == ".." {
		return false
	}
	if !strings.ContainsAny(sc, "*?[") {
		return true
	}
	for seg := range strings.SplitSeq(sc, "/") {
		if seg == "" || seg == "." || seg == ".." || strings.ContainsAny(seg, "*?[") {
			continue
		}
		return true // Has at least 1 literal directory/file prefix segment (e.g. `pkg/**`, `internal/auth/*`)
	}
	return false
}

// hasUnsafePromptRunes delegates to the canonical Layer-4 detector (aligned with security_text.go).
func hasUnsafePromptRunes(raw []byte) bool {
	return docindex.HasUnsafePromptRunes(raw)
}

// firstMeaningfulLines extracts compact, rune-safe summary text (never splits multi-byte UTF-8 runes!).
func firstMeaningfulLines(body string, maxRunes int) string {
	var parts []string
	totalRunes := 0
	for line := range strings.SplitSeq(body, "\n") {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") || strings.HasPrefix(t, "```") || strings.HasPrefix(t, "<!--") {
			continue
		}
		parts = append(parts, t)
		totalRunes += utf8.RuneCountInString(t) + 1
		if totalRunes >= maxRunes {
			break
		}
	}
	out := strings.Join(parts, " ")
	runes := []rune(out)
	if len(runes) > maxRunes && maxRunes > 3 {
		return string(runes[:maxRunes-3]) + "..."
	}
	return out
}

func hookSeenMarkerPath(cacheDir, sessionKey, relPath string) string {
	if cacheDir == "" {
		return ""
	}
	sessHash := shortSHA256(sessionKey)[:12]
	pathHash := shortSHA256(relPath)[:12]
	return filepath.Join(cacheDir, "hook-seen-"+sessHash+"-"+pathHash+".mark")
}

func isHookSeenFresh(markerPath string, now time.Time) bool {
	return isHookSeenFreshForCache(markerPath, now, time.Time{})
}

func isHookSeenFreshForCache(markerPath string, now, kbCacheMtime time.Time) bool {
	if markerPath == "" {
		return false
	}
	info, err := os.Stat(markerPath)
	if err != nil {
		return false
	}
	if !kbCacheMtime.IsZero() && kbCacheMtime.After(info.ModTime()) {
		return false
	}
	return now.Sub(info.ModTime()) <= hookSeenTTL
}

// markHookSeenMarker creates an independent per-(session, path) marker file (zero RMW races, zero ReadDir on hot path!).
func markHookSeenMarker(cacheDir, markerPath string, _ time.Time) {
	if cacheDir == "" || markerPath == "" {
		return
	}
	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		return
	}
	_ = os.WriteFile(markerPath, []byte("1"), 0o644)
}

const maxSessionJITInjections = 3

func sessionJITCountPath(cacheDir, sessionKey string) string {
	if cacheDir == "" {
		return ""
	}
	return filepath.Join(cacheDir, "hook-jit-count-"+shortSHA256(sessionKey)[:12]+".cnt")
}

// sessionJITLimitReached enforces the North Star multi-turn cap (<=3 JIT injections per session) in <0.05ms.
func sessionJITLimitReached(cacheDir, sessionKey string) bool {
	p := sessionJITCountPath(cacheDir, sessionKey)
	if p == "" {
		return false
	}
	info, err := os.Stat(p)
	if err != nil {
		return false
	}
	if time.Since(info.ModTime()) > hookSeenTTL {
		return false
	}
	return info.Size() >= maxSessionJITInjections
}

// tryClaimHookSeenMarker atomically creates `markerPath` (recovering expired markers >hookSeenTTL OR
// markers older than `kbCacheMtime` under an exclusive file lock) so parallel Edit calls targeting
// the same file never emit duplicate JIT context or delete each other's fresh marker.
func tryClaimHookSeenMarker(cacheDir, markerPath string, now, kbCacheMtime time.Time) bool {
	if cacheDir == "" || markerPath == "" {
		return true
	}
	stampMtime := func() {
		if !kbCacheMtime.IsZero() && kbCacheMtime.After(now) {
			_ = os.Chtimes(markerPath, kbCacheMtime, kbCacheMtime)
		}
	}
	// Fast lock-free path when marker does not exist yet:
	if f, err := os.OpenFile(markerPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600); err == nil {
		_, _ = f.Write([]byte{'1'})
		_ = f.Close()
		stampMtime()
		return true
	}
	// Serialized recovery path (handles missing dir, expired marker, or refreshed kb-cache.json mtime):
	claimed := false
	_ = os.MkdirAll(cacheDir, 0o755)
	_ = model.WithFileLock(markerPath+".lock", 5*time.Second, 25, 10*time.Millisecond, func() error {
		if info, sErr := os.Stat(markerPath); sErr == nil {
			if now.Sub(info.ModTime()) < hookSeenTTL && (kbCacheMtime.IsZero() || !info.ModTime().Before(kbCacheMtime)) {
				return nil
			}
		}
		if wErr := os.WriteFile(markerPath, []byte{'1'}, 0o600); wErr == nil {
			stampMtime()
			claimed = true
		}
		return nil
	})
	return claimed
}

// tryClaimSessionJITSlot atomically claims 1 of the <=3 per-session JIT injection slots under
// `model.WithFileLock` so even 12+ concurrent Edit hooks claim EXACTLY maxSessionJITInjections slots (zero drops!).
func tryClaimSessionJITSlot(cacheDir, sessionKey string) bool {
	p := sessionJITCountPath(cacheDir, sessionKey)
	if p == "" {
		return true
	}
	_ = os.MkdirAll(cacheDir, 0o700)
	claimed := false
	_ = model.WithFileLock(p+".lock", 5*time.Second, 50, 10*time.Millisecond, func() error {
		var curSize int64
		if info, err := os.Stat(p); err == nil {
			if time.Since(info.ModTime()) > hookSeenTTL {
				_ = os.Remove(p)
			} else {
				curSize = info.Size()
			}
		}
		if curSize >= maxSessionJITInjections {
			return nil
		}
		f, err := os.OpenFile(p, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		_, wErr := f.Write([]byte{'1'})
		_ = f.Close()
		if wErr == nil {
			claimed = true
		}
		return wErr
	})
	return claimed
}

// recordSessionJITInjection appends 1 byte lock-free (`O_APPEND`) to track session JIT injection count,
// truncating stale >hookSeenTTL files so a new 2-hour window cleanly gets its full 3-injection budget.
func recordSessionJITInjection(cacheDir, sessionKey string) {
	_ = tryClaimSessionJITSlot(cacheDir, sessionKey)
}

func shortSHA256(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:8])
}

// detectExportedSignatureDelta returns sorted names of exported symbols whose signature changed or were removed.
// Compares multisets of (Kind, Name, Signature) so same-file classes sharing a method name never collide!
func detectExportedSignatureDelta(bf, hf *astcore.FileFacts) []string {
	if bf == nil || hf == nil || astcore.IsTestFile(hf.Path) {
		return nil
	}
	sigKey := func(s astcore.SymbolDecl) string {
		return s.Kind + "\x00" + s.Name + "\x00" + s.Signature
	}
	headCounts := make(map[string]int)
	for _, s := range hf.Symbols {
		if s.Exported {
			headCounts[sigKey(s)]++
		}
	}
	baseCounts := make(map[string]int)
	baseNames := make(map[string]string)
	for _, s := range bf.Symbols {
		if s.Exported {
			k := sigKey(s)
			baseCounts[k]++
			baseNames[k] = s.Name
		}
	}
	var changed []string
	for k, bCnt := range baseCounts {
		if headCounts[k] < bCnt {
			changed = append(changed, baseNames[k])
		}
	}
	slices.Sort(changed)
	return slices.Compact(changed)
}
