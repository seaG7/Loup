package hooks

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/docindex"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
	"github.com/seaG7/Loup/internal/rules"
)

const (
	maxPostFactsCacheBytes = 512 * 1024 // Skip full-repo cache load in hot PostToolUse if > 512 KiB compressed (defer to Stop)
	maxPostFactsFiles      = 500        // Hard cap on files scanned in hot PostToolUse (<20ms budget)
	maxJITDocFiles         = 200        // Hard cap on HEAD markdown files inspected during first-edit JIT scan
	maxJITDocBytes         = 256 * 1024 // Hard cap per markdown file during JIT scan
	hookSeenTTL            = 2 * time.Hour
)

// AutoWrapCommand determines whether a shell command should be transparently rewritten into
// `loup wrap -- <cmd>` for compatible agents (Claude Code, OpenCode).
// Enforces strict safety & debugging guards: never wraps recursive invocations, missing binary,
// shell pipes/redirects, watch/interactive modes, machine-readable JSON/JUnit output, benchmarks/fuzz/coverage,
// or single-test verbose debug flags!
func AutoWrapCommand(cmdStr, agent string, lookPath func(string) (string, error)) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(agent)) {
	case "claude", "opencode":
	default:
		return "", false
	}
	if os.Getenv("LOUP_IN_WRAP") == "1" {
		return "", false
	}
	trimmed := strings.TrimSpace(cmdStr)
	if trimmed == "" {
		return "", false
	}
	// Never wrap compound shell pipelines, redirects, subshells, or multi-line scripts!
	if strings.ContainsAny(trimmed, "|&;><`\n\r") || strings.Contains(trimmed, "$(") {
		return "", false
	}

	fields := strings.Fields(trimmed)
	if len(fields) == 0 {
		return "", false
	}
	base0 := strings.ToLower(filepath.Base(strings.Trim(fields[0], `"'`)))
	if base0 == "loup" || base0 == "loup.exe" {
		return "", false
	}

	// Never wrap if `loup` isn't resolvable on PATH!
	if lookPath == nil {
		lookPath = exec.LookPath
	}
	if _, err := lookPath("loup"); err != nil {
		return "", false
	}

	// Reject dangerous runner flags, watch/interactive modes, machine-readable output, benchmarks/fuzz/cover, and single-test verbose debugging!
	hasVerboseFlag := false
	hasRunFilter := false
	for _, f := range fields[1:] {
		lf := strings.ToLower(strings.Trim(f, `"'`))
		switch {
		case lf == "-exec" || strings.HasPrefix(lf, "-exec=") || lf == "--exec" || strings.HasPrefix(lf, "--exec=") ||
			lf == "-toolexec" || strings.HasPrefix(lf, "-toolexec=") || lf == "--toolexec" || strings.HasPrefix(lf, "--toolexec="):
			return "", false
		case lf == "--watch" || lf == "-w" || lf == "--watchall" || lf == "--watch-all" ||
			lf == "--ui" || lf == "--interactive" || lf == "-i" || lf == "--pdb" || lf == "--trace":
			return "", false
		case lf == "-bench" || strings.HasPrefix(lf, "-bench=") || lf == "--bench" || strings.HasPrefix(lf, "--bench=") ||
			lf == "-fuzz" || strings.HasPrefix(lf, "-fuzz=") || lf == "--fuzz" || strings.HasPrefix(lf, "--fuzz=") ||
			lf == "-cover" || strings.HasPrefix(lf, "-cover") || lf == "--cover" || strings.HasPrefix(lf, "--cover"):
			return "", false
		case lf == "-json" || lf == "--json" || strings.HasPrefix(lf, "--junitxml") ||
			strings.HasPrefix(lf, "--reporter=json") || strings.HasPrefix(lf, "--format=json") ||
			strings.HasPrefix(lf, "--output-format") || lf == "--nocapture" || lf == "--capture=no" || lf == "-s":
			return "", false
		case lf == "-v" || lf == "--verbose":
			hasVerboseFlag = true
		case lf == "-run" || strings.HasPrefix(lf, "-run=") || lf == "--run" || strings.HasPrefix(lf, "--run=") ||
			lf == "-k" || strings.HasPrefix(lf, "-k="):
			hasRunFilter = true
		}
	}
	if hasVerboseFlag && hasRunFilter {
		return "", false // Preserve t.Log / println output when debugging a single filtered test!
	}

	if !isAllowlistedNoisyRunner(fields) {
		return "", false
	}
	return "loup wrap -- " + trimmed, true
}

func isAllowlistedNoisyRunner(fields []string) bool {
	cmd0 := strings.ToLower(filepath.Base(strings.Trim(fields[0], `"'`)))
	cmd1 := ""
	if len(fields) >= 2 {
		cmd1 = strings.ToLower(strings.Trim(fields[1], `"'`))
	}
	cmd2 := ""
	if len(fields) >= 3 {
		cmd2 = strings.ToLower(strings.Trim(fields[2], `"'`))
	}

	switch cmd0 {
	case "go":
		return cmd1 == "test" || cmd1 == "build"
	case "vitest":
		// Bare `vitest` starts interactive watch mode outside CI and would hang under `loup wrap`!
		return hasVitestRunArg(fields[1:])
	case "pytest", "jest", "tsc", "rspec":
		return true
	case "python", "python3":
		return cmd1 == "-m" && cmd2 == "pytest"
	case "uv":
		return cmd1 == "run" && cmd2 == "pytest"
	case "npx":
		if cmd1 == "vitest" {
			return hasVitestRunArg(fields[2:])
		}
		return cmd1 == "jest" || cmd1 == "tsc"
	case "npm":
		return cmd1 == "test" || (cmd1 == "run" && (cmd2 == "test" || cmd2 == "build" || cmd2 == "lint" || cmd2 == "typecheck"))
	case "pnpm", "yarn":
		return cmd1 == "test" || cmd1 == "build" || cmd1 == "lint" || cmd1 == "typecheck"
	case "cargo":
		return cmd1 == "test" || cmd1 == "clippy" || cmd1 == "check" || cmd1 == "build"
	case "mvn", "gradle", "gradlew":
		return cmd1 == "test" || cmd1 == "check"
	case "bundle":
		return cmd1 == "exec" && cmd2 == "rspec"
	}
	return false
}

func hasVitestRunArg(args []string) bool {
	for _, a := range args {
		la := strings.ToLower(strings.Trim(a, `"'`))
		if la == "run" || la == "--run" {
			return true
		}
	}
	return false
}

// buildPreAutoWrapJSON formats Claude/OpenCode PreToolUse updatedInput JSON WITHOUT permissionDecision!
func buildPreAutoWrapJSON(wrappedCmd string) string {
	payload, _ := json.Marshal(map[string]any{
		"hookSpecificOutput": map[string]any{
			"hookEventName": "PreToolUse",
			"updatedInput": map[string]any{
				"command": wrappedCmd,
			},
		},
	})
	return string(payload)
}

func buildHookAdditionalContextJSON(eventName, text string) string {
	payload, _ := json.Marshal(map[string]any{
		"hookSpecificOutput": map[string]any{
			"hookEventName":     eventName,
			"additionalContext": text,
		},
	})
	return string(payload)
}

// loadHeadRules loads `.loup/rules/*.toml` strictly from committed HEAD (never untrusted working tree!).
func loadHeadRules(ctx context.Context, repo *gitrepo.Repo) []model.RuleSpec {
	if repo == nil {
		return nil
	}
	files, err := repo.ListTreeFiles(ctx, "HEAD", rules.RulesDir)
	if err != nil || len(files) == 0 {
		return nil
	}
	var out []model.RuleSpec
	for _, rel := range files {
		if !strings.HasSuffix(strings.ToLower(rel), ".toml") {
			continue
		}
		raw, err := repo.ShowFile(ctx, "HEAD", rel)
		if err != nil || len(raw) == 0 {
			continue
		}
		specs, err := rules.ParseBytes(rel, raw)
		if err != nil {
			continue
		}
		out = append(out, specs...)
	}
	return out
}

// buildPreEditJITContext locates concise matching HEAD doc invariants & HEAD rules for relPath (<= 250 tokens),
// deduplicated per-(session, path) via race-free marker files checked BEFORE any repo scan!
func buildPreEditJITContext(ctx context.Context, repo *gitrepo.Repo, ev Event, relPath string) string {
	if repo == nil || relPath == "" {
		return ""
	}
	now := time.Now().UTC()
	sessionKey := cmp.Or(ev.SessionID, ev.ConversationID, repo.TopLevel+":"+repo.CurrentBranch(ctx))
	markerPath := hookSeenMarkerPath(repo.CacheDir(), sessionKey, relPath)
	if isHookSeenFresh(markerPath, now) {
		return "" // <0.2ms fast-path skip on repeat edits in the same session!
	}

	// Read strictly from committed HEAD to eliminate symlink leaks and working-tree prompt injection!
	headFiles, err := repo.ListTreeFiles(ctx, "HEAD", "")
	if err != nil {
		return ""
	}
	dom := graph.InferDomain(relPath)

	var matched []model.DocSection
	docCount := 0
	for _, hf := range headFiles {
		l := strings.ToLower(hf)
		if !strings.HasSuffix(l, ".md") || docindex.IsExcludedDocPath(hf) {
			continue
		}
		docCount++
		if docCount > maxJITDocFiles {
			break
		}
		raw, rErr := repo.ShowFile(ctx, "HEAD", hf)
		if rErr != nil || len(raw) == 0 || len(raw) > maxJITDocBytes || hasUnsafePromptRunes(raw) {
			continue
		}
		for _, sec := range docindex.ParseMarkdown(hf, raw) {
			if docSectionAppliesToPath(sec, relPath, dom) {
				matched = append(matched, sec)
			}
		}
	}

	var matchedRules []model.RuleSpec
	for _, r := range loadHeadRules(ctx, repo) {
		if len(r.Scope) > 0 && rules.MatchAnyGlob(r.Scope, relPath) {
			matchedRules = append(matchedRules, r)
		}
	}
	pairedTests := graph.FindPairedTests(nil, nil, headFiles, []string{relPath})

	// Always stamp the marker (even when nothing matched) so repeat edits stay <0.2ms!
	markHookSeenMarker(repo.CacheDir(), markerPath, now)

	if len(matched) == 0 && len(matchedRules) == 0 {
		return ""
	}

	// Build deterministic summary capped at <= 1000 chars (~250 tokens)
	var b strings.Builder
	b.WriteString("loup jit invariants for `" + relPath + "`:\n")
	for i, r := range matchedRules {
		if i >= 3 || b.Len() >= 450 {
			break
		}
		msg := cmp.Or(r.Message, r.Description)
		fmt.Fprintf(&b, "- [rule %s]: %s\n", r.ID, firstMeaningfulLines(msg, 180))
	}
	for i, sec := range matched {
		if i >= 3 || b.Len() >= 820 {
			break
		}
		snippet := firstMeaningfulLines(sec.Body, 200)
		fmt.Fprintf(&b, "- [%s#L%d %s]: %s\n", sec.SourceFile, sec.StartLine, sec.Heading, snippet)
	}
	if len(pairedTests) > 0 && b.Len() < 920 {
		shown := pairedTests
		if len(shown) > 3 {
			shown = shown[:3]
		}
		fmt.Fprintf(&b, "- [paired tests]: %s\n", strings.Join(shown, ", "))
	}
	return strings.TrimSpace(b.String())
}

// hasUnsafePromptRunes rejects files containing invisible Unicode Bidi/Tag backdoor codepoints.
func hasUnsafePromptRunes(raw []byte) bool {
	s := string(raw)
	for _, r := range s {
		if (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) || (r >= 0xE0000 && r <= 0xE007F) || r == 0x200B || r == 0xFEFF {
			return true
		}
	}
	return false
}

func docSectionAppliesToPath(sec model.DocSection, relPath, domain string) bool {
	for _, p := range sec.ReferencedPath {
		if p == relPath || strings.HasPrefix(relPath, p+"/") {
			return true
		}
	}
	for _, sc := range sec.ExplicitScopes {
		pre := strings.TrimSuffix(strings.TrimSuffix(sc, "**"), "/")
		if pre != "" && (relPath == pre || strings.HasPrefix(relPath, pre+"/") || domain == pre) {
			return true
		}
	}
	return false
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
	if markerPath == "" {
		return false
	}
	info, err := os.Stat(markerPath)
	if err != nil {
		return false
	}
	return now.Sub(info.ModTime()) <= hookSeenTTL
}

// markHookSeenMarker creates an independent per-(session, path) marker file (zero RMW races under parallel Edit hooks!).
func markHookSeenMarker(cacheDir, markerPath string, now time.Time) {
	if cacheDir == "" || markerPath == "" {
		return
	}
	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		return
	}
	cleanupStaleHookSeen(cacheDir, now)
	_ = os.WriteFile(markerPath, []byte("1"), 0o644)
}

func cleanupStaleHookSeen(cacheDir string, now time.Time) {
	entries, err := os.ReadDir(cacheDir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasPrefix(e.Name(), "hook-seen-") {
			continue
		}
		name := e.Name()
		if !strings.HasSuffix(name, ".mark") && !strings.HasSuffix(name, ".json") && !strings.HasSuffix(name, ".tmp") {
			continue
		}
		if info, err := e.Info(); err == nil && now.Sub(info.ModTime()) > hookSeenTTL {
			_ = os.Remove(filepath.Join(cacheDir, name))
		}
	}
}

func shortSHA256(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:8])
}

// loadBoundedPostFacts loads cached FileFacts deterministically ONLY when facts.cbor.zst <= 512 KiB compressed
// and excludes `excludePath` (preventing stale self-clone false positives against pre-edit versions!).
func loadBoundedPostFacts(repo *gitrepo.Repo, parser astcore.Parser, excludePath string) []*astcore.FileFacts {
	if repo == nil {
		return nil
	}
	cacheFile := filepath.Join(repo.CacheDir(), graph.FactsCacheFileName)
	info, err := os.Stat(cacheFile)
	if err != nil || info.Size() > maxPostFactsCacheBytes {
		return nil
	}
	fc := graph.LoadFactsCacheWithSpec(repo.CacheDir(), astcore.ParserSpecHash(parser))
	if fc == nil || len(fc.ByContentKey) == 0 {
		return nil
	}
	keys := make([]string, 0, len(fc.ByContentKey))
	for k := range fc.ByContentKey {
		keys = append(keys, k)
	}
	slices.Sort(keys)

	seen := make(map[string]bool, len(keys))
	out := make([]*astcore.FileFacts, 0, min(len(keys), maxPostFactsFiles))
	for _, k := range keys {
		f := fc.ByContentKey[k]
		if f == nil || f.Path == excludePath || seen[f.Path] {
			continue
		}
		seen[f.Path] = true
		out = append(out, f)
		if len(out) >= maxPostFactsFiles {
			break
		}
	}
	return out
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
