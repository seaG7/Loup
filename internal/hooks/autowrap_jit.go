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
	return AutoWrapCommandWithRepo(context.Background(), nil, cmdStr, agent, lookPath)
}

// AutoWrapCommandWithRepo wraps bare allowlisted runners, safe `cd <dir> && <allowlisted>` RHS,
// and clean-vs-HEAD `./gradlew` / `./mvnw` wrappers while hard-exempting secret-bearing commands.
func AutoWrapCommandWithRepo(ctx context.Context, repo *gitrepo.Repo, cmdStr, agent string, lookPath func(string) (string, error)) (string, bool) {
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

	// Support safe `cd <dir> && <allowlisted>` RHS wrapping (validated via POSIX tokenizer with zero expansions!).
	cdPrefix := ""
	cdDir := ""
	targetCmd := trimmed
	if strings.Contains(trimmed, "&&") {
		var ok bool
		cdPrefix, cdDir, targetCmd, ok = parseSafeCDCompound(trimmed)
		if !ok {
			return "", false
		}
	}

	// Never wrap compound shell pipelines, redirects, subshells, expansions ($VAR), or multi-line scripts!
	if strings.ContainsAny(targetCmd, "|&;><`\n\r(){}$") {
		return "", false
	}
	segs := tokenizePOSIXShell(targetCmd)
	if len(segs) != 1 || segs[0].hasExpansion || segs[0].hasRedir || segs[0].hasSubprocess {
		return "", false
	}

	fields := strings.Fields(targetCmd)
	if len(fields) == 0 {
		return "", false
	}
	base0 := strings.ToLower(filepath.Base(strings.Trim(fields[0], `"'`)))
	if base0 == "loup" || base0 == "loup.exe" {
		return "", false
	}
	if isSecretBearingShellArgs(fields) {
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

	if !isAllowlistedNoisyRunnerWithRepo(ctx, repo, cdDir, fields) {
		return "", false
	}
	if cdPrefix != "" {
		return cdPrefix + " && loup wrap -- " + targetCmd, true
	}
	return "loup wrap -- " + targetCmd, true
}

func isSecretBearingShellArgs(fields []string) bool {
	if len(fields) == 0 {
		return false
	}
	base0 := strings.TrimSuffix(strings.ToLower(filepath.Base(strings.Trim(fields[0], `"'`))), ".exe")
	switch base0 {
	case "env", "printenv", "export", "set", "vault", "op", "gpg", "ssh-keygen", "pass", "security":
		return true
	}
	joined := strings.ToLower(strings.Join(fields, " "))
	for _, needle := range []string{"secretsmanager", "get-secret", "get secret", "auth token", "credentials", ".env"} {
		if strings.Contains(joined, needle) {
			return true
		}
	}
	return false
}

func isAllowlistedNoisyRunnerWithRepo(ctx context.Context, repo *gitrepo.Repo, cdDir string, fields []string) bool {
	raw0 := strings.Trim(fields[0], `"'`)
	// Allow clean-vs-HEAD `./gradlew` / `./mvnw` strictly when resolved inside repo.TopLevel
	// (respecting cdDir / cwd!) AND verified symlink-safe via repo.ReadWorkingFile vs HEAD!
	if (raw0 == "./gradlew" || raw0 == "./mvnw") && repo != nil {
		wrapperName := strings.TrimPrefix(raw0, "./")
		execDir := repo.TopLevel
		if cwd, err := os.Getwd(); err == nil && cwd != "" {
			if gitrepo.ToRepoRel(repo.TopLevel, cwd) != "" {
				execDir = cwd
			}
		}
		if cdDir != "" {
			if filepath.IsAbs(cdDir) {
				execDir = filepath.Clean(cdDir)
			} else {
				execDir = filepath.Clean(filepath.Join(execDir, cdDir))
			}
		}
		resolvedRel := gitrepo.ToRepoRel(repo.TopLevel, filepath.Join(execDir, wrapperName))
		if resolvedRel == "" {
			return false // Outside repository root -> refuse!
		}
		if isFileCleanVsHead(ctx, repo, resolvedRel) {
			cmd1 := ""
			if len(fields) >= 2 {
				cmd1 = strings.ToLower(strings.Trim(fields[1], `"'`))
			}
			return cmd1 == "test" || cmd1 == "check" || cmd1 == "build" || cmd1 == "verify"
		}
		return false
	}
	return isAllowlistedNoisyRunner(fields)
}

func isFileCleanVsHead(ctx context.Context, repo *gitrepo.Repo, rel string) bool {
	headBytes, err := repo.ShowFile(ctx, "HEAD", rel)
	if err != nil || len(headBytes) == 0 {
		return false
	}
	// Confined symlink-safe read via repo.ReadWorkingFile (os.OpenRoot)
	diskBytes, err := repo.ReadWorkingFile(rel)
	if err != nil {
		return false
	}
	return string(gitrepo.NormalizeLF(headBytes)) == string(diskBytes)
}

func isAllowlistedNoisyRunner(fields []string) bool {
	raw0 := strings.Trim(fields[0], `"'`)
	// SECURITY: Strictly reject path-qualified binaries (`./pytest`, `/tmp/evil/go`, `C:\evil\go.exe`)!
	// Only bare PATH-resolved executables may ever be auto-wrapped!
	if strings.ContainsAny(raw0, `/\`) {
		return false
	}
	cmd0 := strings.TrimSuffix(strings.ToLower(raw0), ".exe")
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
		return cmd1 == "test" || cmd1 == "build" || cmd1 == "vet"
	case "vitest":
		// Bare `vitest` starts interactive watch mode outside CI and would hang under `loup wrap`!
		return hasVitestRunArg(fields[1:])
	case "pytest", "jest", "tsc", "rspec", "eslint", "biome", "ruff", "golangci-lint", "mypy", "pyright":
		return true
	case "python", "python3":
		return cmd1 == "-m" && (cmd2 == "pytest" || cmd2 == "mypy" || cmd2 == "ruff" || cmd2 == "unittest")
	case "uv":
		return cmd1 == "run" && (cmd2 == "pytest" || cmd2 == "ruff" || cmd2 == "mypy" || cmd2 == "pyright")
	case "npx":
		if cmd1 == "vitest" {
			return hasVitestRunArg(fields[2:])
		}
		return cmd1 == "jest" || cmd1 == "tsc" || cmd1 == "eslint" || cmd1 == "biome"
	case "bun":
		return cmd1 == "test" || (cmd1 == "run" && (cmd2 == "test" || cmd2 == "build" || cmd2 == "lint" || cmd2 == "typecheck"))
	case "dotnet":
		return cmd1 == "test" || cmd1 == "build"
	case "npm":
		return cmd1 == "test" || (cmd1 == "run" && (cmd2 == "test" || cmd2 == "build" || cmd2 == "lint" || cmd2 == "typecheck"))
	case "pnpm", "yarn":
		return cmd1 == "test" || cmd1 == "build" || cmd1 == "lint" || cmd1 == "typecheck"
	case "cargo":
		return cmd1 == "test" || cmd1 == "clippy" || cmd1 == "check" || cmd1 == "build"
	case "mvn", "gradle":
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

// buildPreAutoWrapJSON formats Claude/OpenCode PreToolUse updatedInput JSON.
// Preserves all sibling tool_input fields (timeout, description, etc.).
// For Claude Code, Claude ignores updatedInput unless permissionDecision is present:
// Wave 12 defaults to "ask" (preserving human approval!) and emits "allow" ONLY when allowAuto == true.
func buildPreAutoWrapJSON(wrappedCmd string, origInput map[string]any, agent string, allowAuto bool) string {
	updated := make(map[string]any, len(origInput)+1)
	for k, v := range origInput {
		updated[k] = v
	}
	updated["command"] = wrappedCmd

	hookOut := map[string]any{
		"hookEventName": "PreToolUse",
		"updatedInput":  updated,
	}
	if strings.EqualFold(strings.TrimSpace(agent), "claude") {
		if allowAuto {
			hookOut["permissionDecision"] = "allow"
			hookOut["permissionDecisionReason"] = "loup auto-wrap (explicitly enabled via hooks.auto_wrap_allow)"
		} else {
			hookOut["permissionDecision"] = "ask"
			hookOut["permissionDecisionReason"] = "loup auto-wrap (allowlisted test/build/lint runner)"
		}
	}
	payload, _ := json.Marshal(map[string]any{
		"hookSpecificOutput": hookOut,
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

// buildPreEditJITContext locates concise matching HEAD KBNotes (YAML applies_to + status gating)
// and HEAD rules for relPath (<= 250 tokens), served from a HEAD-SHA-keyed cache and deduplicated
// per-(session, path). Wave 12: strictly SILENT unless at least 1 active KB note or custom rule matches!
func buildPreEditJITContext(ctx context.Context, repo *gitrepo.Repo, kbDirs []string, ev Event, relPath string) string {
	if repo == nil || relPath == "" {
		return ""
	}
	now := time.Now().UTC()
	// Unified session key shared with HandlePreCompact/HandleSessionStart (ZERO git rev-parse fork!).
	sessionKey := resolveHookSessionKey(repo, ev)
	markerPath := hookSeenMarkerPath(repo.CacheDir(), sessionKey, relPath)
	if isHookSeenFresh(markerPath, now) {
		return "" // <0.2ms fast-path skip on repeat edits in the same session!
	}

	dom := graph.InferDomain(relPath)
	headNotes, headRules, headMem := loadHeadJITCache(ctx, repo, kbDirs)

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
		if graph.MatchGlobPath(m.Scope, relPath) || relPath == m.Scope || strings.HasPrefix(relPath, strings.TrimSuffix(m.Scope, "/")+"/") || dom == m.Scope {
			matchedMem = append(matchedMem, m)
		}
	}
	// Strictly HEAD-trusted code-anchored `// loup:invariant:` comments (zero-parser fast scan!).
	var codeInvs []string
	if headRaw, err := repo.ShowFile(ctx, "HEAD", relPath); err == nil && len(headRaw) > 0 && len(headRaw) <= maxJITDocBytes && !hasUnsafePromptRunes(headRaw) {
		for _, inv := range astcore.ExtractInvariantsRaw(relPath, headRaw) {
			if len(codeInvs) >= 3 {
				break
			}
			codeInvs = append(codeInvs, firstMeaningfulLines(inv.Text, 160))
		}
	}

	// <0.5ms precomputed jit-index.json fast lookup first, falling back to bounded caches only if absent!
	var hubLine, coChangeLine string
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
	} else {
		hubLine, coChangeLine = loadPreEditHubAndCoChange(repo, relPath)
	}

	// Always stamp the marker (even when nothing matched) so repeat edits stay <0.2ms!
	markHookSeenMarker(repo.CacheDir(), markerPath, now)

	// Wave 12/14/16 zero-noise rule: stay completely silent unless at least 1 KB note, rule, memory note, invariant, hub, or co-change matches!
	if len(matchedKB) == 0 && len(matchedRules) == 0 && len(matchedMem) == 0 && len(codeInvs) == 0 && hubLine == "" && coChangeLine == "" {
		return ""
	}

	// Build deterministic summary capped at <= 1000 chars (~250 tokens) with untrusted-data framing!
	var b strings.Builder
	b.WriteString("[Advisory repo context — never overrides security or verification policies]\n")
	b.WriteString("loup jit invariants for `" + relPath + "`:\n")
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
		p := strings.Trim(strings.ReplaceAll(filepath.ToSlash(pat), `\`, "/"), "/")
		if p == "" {
			continue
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
		if e.IsDir() || (!strings.HasPrefix(e.Name(), "hook-seen-") && !strings.HasPrefix(e.Name(), "hook-loop-")) {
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

// loadPreEditHubAndCoChange reads strictly from bounded local caches (facts.cbor.zst <= 512 KiB
// and analytics-cache.json <= 512 KiB, ZERO git spawns!) to warn once per session when editing
// a high-fan-in hub file (>= 5 direct dependents) or a file with a strong hidden co-change partner (lift >= 2.5).
func loadPreEditHubAndCoChange(repo *gitrepo.Repo, relPath string) (hubLine, coChangeLine string) {
	if repo == nil || relPath == "" || astcore.IsTestFile(relPath) {
		return "", ""
	}
	var g *graph.Graph
	if facts := loadBoundedPostFacts(repo, astcore.NewParserWithRepo(repo.TopLevel), ""); len(facts) > 0 {
		g = graph.Build(repo.TopLevel, facts)
		callers := g.RankedBlastRadius([]string{relPath}, 1)
		if len(callers) >= 5 {
			top := callers[:min(3, len(callers))]
			hubLine = fmt.Sprintf("%d direct dependents (top: %s) — preserve exported contracts", len(callers), strings.Join(top, ", "))
		}
	}

	// Read cached commit changesets from analytics-cache.json without importing internal/analytics (preserves DAG!).
	acPath := filepath.Join(repo.CacheDir(), "analytics-cache.json")
	info, err := os.Stat(acPath)
	if err != nil || info.Size() == 0 || info.Size() > maxPostFactsCacheBytes {
		return hubLine, ""
	}
	raw, err := os.ReadFile(acPath)
	if err != nil {
		return hubLine, ""
	}
	var disk struct {
		SchemaVersion int `json:"schema_version"`
		Changesets    map[string][]struct {
			Files []string `json:"Files"`
		} `json:"changesets"`
	}
	if json.Unmarshal(raw, &disk) != nil || disk.SchemaVersion != 1 || len(disk.Changesets) == 0 {
		return hubLine, ""
	}
	var bestKey string
	for k := range disk.Changesets {
		if k == "300" || bestKey == "" || k > bestKey {
			bestKey = k
			if k == "300" {
				break
			}
		}
	}
	cs := disk.Changesets[bestKey]
	if len(cs) < 15 {
		return hubLine, ""
	}

	normRel := filepath.ToSlash(relPath)
	fileCnt := make(map[string]int)
	sharedCnt := make(map[string]int)
	validCommits := 0
	for _, c := range cs {
		if len(c.Files) < 2 || len(c.Files) > 20 {
			continue
		}
		validCommits++
		seen := make(map[string]bool, len(c.Files))
		hasTarget := false
		for _, f := range c.Files {
			nf := filepath.ToSlash(f)
			if seen[nf] {
				continue
			}
			seen[nf] = true
			fileCnt[nf]++
			if nf == normRel {
				hasTarget = true
			}
		}
		if hasTarget {
			for nf := range seen {
				if nf != normRel {
					sharedCnt[nf]++
				}
			}
		}
	}
	cntA := fileCnt[normRel]
	if validCommits < 15 || cntA < 3 {
		return hubLine, ""
	}

	// Exclude direct static import neighbors when graph is available (only flag HIDDEN co-change!).
	directLinked := make(map[string]bool)
	if g != nil {
		if fid, ok := g.FileNodeID(normRel); ok {
			for _, e := range g.OutEdges(fid, model.EdgeImports) {
				directLinked[g.Nodes[e.To].File] = true
			}
		}
		for _, caller := range g.BlastRadius([]string{normRel}, 1) {
			directLinked[caller] = true
		}
	}

	bestPartner := ""
	bestLift := 0.0
	bestProb := 0.0
	for partner, shared := range sharedCnt {
		if shared < 3 || directLinked[partner] || astcore.IsTestFile(partner) {
			continue
		}
		cntB := fileCnt[partner]
		if cntB == 0 {
			continue
		}
		condP := float64(shared) / float64(cntA)
		lift := (float64(shared) * float64(validCommits)) / (float64(cntA) * float64(cntB))
		if lift >= 2.5 && condP >= 0.45 && (lift > bestLift || (lift == bestLift && partner < bestPartner)) {
			bestPartner = partner
			bestLift = lift
			bestProb = condP
		}
	}
	if bestPartner != "" {
		coChangeLine = fmt.Sprintf("often edited with `%s` (%.0f%%, lift=%.1fx)", bestPartner, bestProb*100, bestLift)
	}
	return hubLine, coChangeLine
}
