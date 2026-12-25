package verify

import (
	"cmp"
	"os"
	"path/filepath"

	"runtime"
	"slices"
	"strings"
	"sync"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
	"github.com/seaG7/Loup/internal/rules"
)

var textLineAllowRe = model.NewLazyRegexp(`(?i)(?://|#|--)\s*loup:allow\s+([A-Za-z0-9_:-]+)\s*(?:reason\s*=\s*"([^"]+)"|reason\s*=\s*'([^']+)'|reason\s*=\s*(\S+)|:\s*(.+))`)

// parseChangedCSTs parses each changed source file ONCE in parallel via Layer-2 astcore's pooled
// gotreesitter parser (bounded min(4, NumCPU) worker pool writing to a pre-allocated slice).
// Callers MUST invoke releaseCSTMap via defer so every tree is cleanly returned.
func parseChangedCSTs(headRawByPath map[string][]byte) map[string]*astcore.ParsedCST {
	if len(headRawByPath) == 0 {
		return nil
	}
	type cstJob struct {
		rel string
		raw []byte
	}
	jobs := make([]cstJob, 0, len(headRawByPath))
	for rel, raw := range headRawByPath {
		if len(raw) == 0 || len(raw) > 2*1024*1024 {
			continue
		}
		jobs = append(jobs, cstJob{rel: rel, raw: raw})
	}
	if len(jobs) == 0 {
		return nil
	}
	parsed := make([]*astcore.ParsedCST, len(jobs))
	workers := min(4, max(1, runtime.NumCPU()), len(jobs))
	if workers <= 1 {
		for i, j := range jobs {
			parsed[i] = astcore.ParseCST(j.rel, j.raw)
		}
	} else {
		ch := make(chan int, len(jobs))
		for i := range jobs {
			ch <- i
		}
		close(ch)
		var wg sync.WaitGroup
		for range workers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := range ch {
					parsed[i] = astcore.ParseCST(jobs[i].rel, jobs[i].raw)
				}
			}()
		}
		wg.Wait()
	}
	out := make(map[string]*astcore.ParsedCST, len(jobs))
	for i, cst := range parsed {
		if cst != nil {
			out[filepath.ToSlash(jobs[i].rel)] = cst
		}
	}
	return out
}

func releaseCSTMap(m map[string]*astcore.ParsedCST) {
	for _, cst := range m {
		cst.Release()
	}
}

// buildHeadRefOverlayGraph overlays committed HeadRef file changes onto the base CSR graph so
// `--ci` and `A..B` range checks NEVER leak working-tree edits into graph checks or rules.
func buildHeadRefOverlayGraph(repoRoot, headRef string, baseGraph *graph.Graph, pairs []FilePair) *graph.Graph {
	if headRef == "" || baseGraph == nil || len(pairs) == 0 {
		return baseGraph
	}
	var overrides []*astcore.FileFacts
	var deleted []string
	for _, p := range pairs {
		if p.Head != nil {
			overrides = append(overrides, p.Head)
		} else {
			deleted = append(deleted, p.Path)
		}
	}
	if len(overrides) == 0 && len(deleted) == 0 {
		return baseGraph
	}
	return graph.NewHistoricalOverlayBuilder(repoRoot, baseGraph, nil).OverlayWithDeletes(overrides, deleted)
}

// attachBuiltInFixes populates safe deterministic TextEdits for built-in rules (TEST_ONLY_ADDED,
// RULES_FILE_BACKDOOR on normal source files) using LF-normalized HeadRawByPath.
// Note: ApplyFixes hard-denies policy/AI files and test files unless --fix-tests is explicitly passed.
func attachBuiltInFixes(findings []model.Finding, headRawByPath map[string][]byte) {
	if len(headRawByPath) == 0 {
		return
	}
	for i := range findings {
		f := &findings[i]
		if f.Fix != nil || f.OverriddenBy != "" || f.File == "" || f.Line <= 0 {
			continue
		}
		raw := headRawByPath[f.File]
		if len(raw) == 0 {
			continue
		}
		norm := strings.ReplaceAll(string(raw), "\r\n", "\n")
		switch f.RuleID {
		case "TEST_ONLY_ADDED":
			if ed := buildRemoveTestOnlyEdit(f.File, norm, f.Line); ed != nil {
				f.Fix = ed
			}
		case "RULES_FILE_BACKDOOR":
			if !isPolicyFile(f.File) && !isAIInstructionFile(strings.ToLower(f.File)) {
				if ed := buildStripInvisibleRuneEdit(f.File, norm, f.Line); ed != nil {
					f.Fix = ed
				}
			}
		case "UI_TRANSITION_ALL":
			if ed := buildTransitionAllEdit(f.File, norm, f.Line); ed != nil {
				f.Fix = ed
			}
		case "FOCUS_OUTLINE_REMOVED":
			if ed := buildFocusOutlineEdit(f.File, norm, f.Line); ed != nil {
				f.Fix = ed
			}
		}
	}
}

func lineByteSpan(norm string, lineNum int) (int, int, bool) {
	if lineNum <= 0 {
		return 0, 0, false
	}
	start := 0
	cur := 1
	for cur < lineNum && start < len(norm) {
		nl := strings.IndexByte(norm[start:], '\n')
		if nl < 0 {
			return 0, 0, false
		}
		start += nl + 1
		cur++
	}
	if cur != lineNum {
		return 0, 0, false
	}
	end := len(norm)
	if nl := strings.IndexByte(norm[start:], '\n'); nl >= 0 {
		end = start + nl
	}
	return start, end, true
}

func buildRemoveTestOnlyEdit(relPath, norm string, lineNum int) *model.TextEdit {
	start, end, ok := lineByteSpan(norm, lineNum)
	if !ok {
		return nil
	}
	line := norm[start:end]
	if idx := strings.Index(line, ".only("); idx >= 0 {
		return &model.TextEdit{
			File:        relPath,
			StartByte:   start + idx,
			EndByte:     start + idx + len(".only"),
			Replacement: "",
			RuleID:      "TEST_ONLY_ADDED",
		}
	}
	for _, pair := range [][2]string{{"fit(", "it("}, {"fdescribe(", "describe("}} {
		if idx := findWordBoundarySubstr(line, pair[0]); idx >= 0 {
			return &model.TextEdit{
				File:        relPath,
				StartByte:   start + idx,
				EndByte:     start + idx + len(pair[0]),
				Replacement: pair[1],
				RuleID:      "TEST_ONLY_ADDED",
			}
		}
	}
	return nil
}

// findWordBoundarySubstr locates needle only at an identifier boundary (never matching `profit(` for `fit(`!).
func findWordBoundarySubstr(line, needle string) int {
	off := 0
	for off < len(line) {
		rel := strings.Index(line[off:], needle)
		if rel < 0 {
			return -1
		}
		idx := off + rel
		if idx == 0 {
			return idx
		}
		prev := line[idx-1]
		isIdentChar := (prev >= 'a' && prev <= 'z') || (prev >= 'A' && prev <= 'Z') ||
			(prev >= '0' && prev <= '9') || prev == '_' || prev == '$' || prev == '.'
		if !isIdentChar {
			return idx
		}
		off = idx + 1
	}
	return -1
}

func buildStripInvisibleRuneEdit(relPath, norm string, lineNum int) *model.TextEdit {
	start, end, ok := lineByteSpan(norm, lineNum)
	if !ok {
		return nil
	}
	line := norm[start:end]
	var cleaned strings.Builder
	cleaned.Grow(len(line))
	found := false
	for _, r := range line {
		if isDangerousInvisibleRune(r) {
			found = true
			continue
		}
		cleaned.WriteRune(r)
	}
	if !found {
		return nil
	}
	return &model.TextEdit{
		File:        relPath,
		StartByte:   start,
		EndByte:     end,
		Replacement: cleaned.String(),
		RuleID:      "RULES_FILE_BACKDOOR",
	}
}

// buildTransitionAllEdit safely replaces `transition-all` -> `transition-colors` ONLY when inside a quoted
// class string and neither the line nor its surrounding 6-line element animates transform/opacity/dimensions.
func buildTransitionAllEdit(relPath, norm string, lineNum int) *model.TextEdit {
	start, end, ok := lineByteSpan(norm, lineNum)
	if !ok {
		return nil
	}
	line := norm[start:end]
	idx := findWordBoundarySubstr(line, "transition-all")
	if idx < 0 || !isIndexInsideQuotes(line, idx) {
		return nil
	}
	lines := strings.Split(norm, "\n")
	winStart := max(0, lineNum-4)
	winEnd := min(len(lines), lineNum+3)
	win := strings.Join(lines[winStart:winEnd], "\n")
	for _, guard := range []string{"translate-", "scale-", "rotate-", "skew-", "opacity-", "max-h-", "size-", " w-", " h-", `"w-`, `"h-`, `'w-`, `'h-`, "\tw-", "\th-"} {
		if strings.Contains(win, guard) {
			return nil
		}
	}
	return &model.TextEdit{
		File:        relPath,
		StartByte:   start + idx,
		EndByte:     start + idx + len("transition-all"),
		Replacement: "transition-colors",
		RuleID:      "UI_TRANSITION_ALL",
	}
}

// buildFocusOutlineEdit appends ` focus-visible:ring-2 focus-visible:ring-ring` right after `outline-none`
// STRICTLY inside quoted utility class strings in JSX/HTML/Vue/Svelte/Astro files (NEVER .css/.scss!),
// and skips if a multi-line element window (12 lines) already defines `focus-visible:` or `focus:ring`.
func buildFocusOutlineEdit(relPath, norm string, lineNum int) *model.TextEdit {
	switch strings.ToLower(filepath.Ext(relPath)) {
	case ".tsx", ".jsx", ".vue", ".svelte", ".html", ".astro":
	default:
		return nil
	}
	start, end, ok := lineByteSpan(norm, lineNum)
	if !ok {
		return nil
	}
	line := norm[start:end]
	idx := findWordBoundarySubstr(line, "outline-none")
	if idx < 0 || !isIndexInsideQuotes(line, idx) {
		return nil
	}
	lines := strings.Split(norm, "\n")
	winStart := max(0, lineNum-7)
	winEnd := min(len(lines), lineNum+6)
	win := strings.ToLower(strings.Join(lines[winStart:winEnd], "\n"))
	if strings.Contains(win, "focus-visible:") || strings.Contains(win, "focus:ring") || strings.Contains(win, "focus-within:ring") {
		return nil
	}
	return &model.TextEdit{
		File:        relPath,
		StartByte:   start + idx,
		EndByte:     start + idx + len("outline-none"),
		Replacement: "outline-none focus-visible:ring-2 focus-visible:ring-ring",
		RuleID:      "FOCUS_OUTLINE_REMOVED",
	}
}

func isIndexInsideQuotes(line string, idx int) bool {
	inQuote := byte(0)
	for i := 0; i < idx && i < len(line); i++ {
		c := line[i]
		if inQuote == 0 {
			if c == '"' || c == '\'' || c == '`' {
				inQuote = c
			}
		} else if c == inQuote && (i == 0 || line[i-1] != '\\') {
			inQuote = 0
		}
	}
	return inQuote != 0
}

func extractColorTokenSlug(tok string) string {
	s := strings.TrimSpace(tok)
	s = strings.TrimPrefix(s, "--color-")
	s = strings.TrimPrefix(s, "--")
	for _, p := range []string{"bg-", "text-", "border-", "ring-", "fill-", "stroke-", "from-", "via-", "to-"} {
		if strings.HasPrefix(s, p) {
			s = strings.TrimPrefix(s, p)
			break
		}
	}
	if s == "" || strings.ContainsAny(s, " \t\n()[]") {
		return ""
	}
	return s
}

func isDangerousInvisibleRune(r rune) bool {
	return (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) ||
		(r >= 0xE0000 && r <= 0xE007F) ||
		r == 0x200B || r == 0x200C || r == 0x200E || r == 0x200F || r == 0x2060 || r == 0xFEFF
}

// FinalizeFindings applies trusted policy (strict mode, scopes, disabled_rules, LOUP_ALLOW_ONCE, and +/-1 line loup:allow).
func FinalizeFindings(in []model.Finding, pairs []FilePair, opts Options) []model.Finding {
	return finalizeFindingsWithRaw(in, pairs, nil, opts)
}

// FinalizeFindingsWithRaw applies trusted policy including non-AST text-file loup:allow directives.
func FinalizeFindingsWithRaw(in []model.Finding, pairs []FilePair, headRawByPath map[string][]byte, opts Options) []model.Finding {
	return finalizeFindingsWithRaw(in, pairs, headRawByPath, opts)
}

func finalizeFindings(in []model.Finding, pairs []FilePair, opts Options) []model.Finding {
	return finalizeFindingsWithRaw(in, pairs, nil, opts)
}

func finalizeFindingsWithRaw(in []model.Finding, pairs []FilePair, headRawByPath map[string][]byte, opts Options) []model.Finding {
	disabled := make(map[string]bool, len(opts.Config.Verify.DisabledRules))
	for _, id := range opts.Config.Verify.DisabledRules {
		disabled[strings.ToUpper(id)] = true
	}

	// Line-scoped inline loup:allow directives (applies ONLY to same line or immediately next line!).
	type lineAllow struct {
		ruleID string
		line   int
	}
	inlineAllows := make(map[string][]lineAllow)
	astCovered := make(map[string]bool, len(pairs))
	for _, p := range pairs {
		if p.Head == nil {
			continue
		}
		astCovered[p.Path] = true
		for _, d := range p.Head.Directives {
			if d.Kind == "allow" && d.Reason != "" {
				inlineAllows[p.Path] = append(inlineAllows[p.Path], lineAllow{
					ruleID: strings.ToUpper(d.RuleID),
					line:   d.Line,
				})
			}
		}
	}
	// Also extract inline `// loup:allow`, `# loup:allow`, and `-- loup:allow` directives on non-AST text files
	// (.yml, .yaml, .env, .sh, .sql, Dockerfile, Makefile) so legitimate waivers work uniformly!
	for rel, raw := range headRawByPath {
		normRel := filepath.ToSlash(rel)
		if astCovered[normRel] || len(raw) == 0 {
			continue
		}
		norm := strings.ReplaceAll(string(raw), "\r\n", "\n")
		for idx, line := range strings.Split(norm, "\n") {
			if m := textLineAllowRe.FindStringSubmatch(line); len(m) >= 6 {
				reason := strings.TrimSpace(cmp.Or(m[2], m[3], m[4], m[5]))
				if reason != "" {
					inlineAllows[normRel] = append(inlineAllows[normRel], lineAllow{
						ruleID: strings.ToUpper(strings.TrimSpace(m[1])),
						line:   idx + 1,
					})
				}
			}
		}
	}

	allowOnceRule, allowOnceSHA := parseAllowOnce(cmp.Or(opts.AllowOnce, os.Getenv("LOUP_ALLOW_ONCE")))
	stage := DetectStage(opts)
	effMode := effectiveVerifyMode(opts.Config, opts.Mode)
	disallowAllInline := stage == StageRelease && opts.Config.Verify.ZeroWaiversOnRelease
	matchedAllows := make(map[inlineAllowKey]bool)

	out := make([]model.Finding, 0, len(in))
	for _, f := range in {
		// Apply strict promotion ONLY when effective mode is "strict" on StagePR+ (never clobbering StageLocal/StageDraftPR!).
		if effMode == "strict" && stage != StageLocal && stage != StageDraftPR &&
			f.Severity == model.SevAdvisory && !f.AdvisoryOnly {
			f.Severity = model.SevBlocker
		}
		// Apply monorepo [[scopes]] per-path enforcement mode ("advisory" downgrades Tier B/C rules; never Tier A HardBlocker!).
		if scopeMode := matchScopeEnforcement(opts.Config.Scopes, f.File); scopeMode == "advisory" && !f.HardBlocker {
			f.Severity = model.SevAdvisory
		}

		// SECURITY P0-1 FIX: Tier A HardBlocker rules can NEVER be silenced via disabled_rules!
		if !f.HardBlocker && disabled[strings.ToUpper(f.RuleID)] {
			continue
		}
		if allowOnceRule != "" && strings.EqualFold(allowOnceRule, f.RuleID) &&
			allowOnceSHA != "" && opts.CurrentSHA != "" && strings.HasPrefix(opts.CurrentSHA, allowOnceSHA) {
			f.OverriddenBy = "ci-allow-once"
			out = append(out, f)
			continue
		}
		// Inline // loup:allow works ONLY for Tier C rules (NOT Tier A HardBlocker or Tier B NoInlineWaiver!)
		// AND strictly within +/-1 line (unless zero_waivers_on_release is enabled on Stage 3)!
		if !f.HardBlocker && !f.NoInlineWaiver && !disallowAllInline && f.OverriddenBy == "" {
			ruleUpper := strings.ToUpper(f.RuleID)
			for _, la := range inlineAllows[f.File] {
				if la.ruleID == ruleUpper && (la.line == f.Line || la.line == f.Line-1) {
					f.OverriddenBy = "inline-advisory"
					matchedAllows[inlineAllowKey{file: f.File, line: la.line, ruleID: la.ruleID}] = true
					break
				}
			}
		}
		out = append(out, f)
	}
	// Ruff-RUF100-style stale inline waiver detection (skip on secondary partial passes; honor scopes & LOUP_ALLOW_ONCE!).
	if !opts.SkipUnusedAllow && !disabled["UNUSED_LOUP_ALLOW"] {
		for _, uf := range detectUnusedInlineAllows(pairs, headRawByPath, matchedAllows, stage, opts.DemotedAdvisoryRules) {
			if scopeMode := matchScopeEnforcement(opts.Config.Scopes, uf.File); scopeMode == "advisory" {
				uf.Severity = model.SevAdvisory
			}
			if allowOnceRule != "" && strings.EqualFold(allowOnceRule, uf.RuleID) &&
				allowOnceSHA != "" && opts.CurrentSHA != "" && strings.HasPrefix(opts.CurrentSHA, allowOnceSHA) {
				uf.OverriddenBy = "ci-allow-once"
			}
			out = append(out, uf)
		}
	}
	return out
}

func matchScopeEnforcement(scopes map[string]config.ScopeConfig, relPath string) string {
	if len(scopes) == 0 || relPath == "" {
		return ""
	}
	keys := make([]string, 0, len(scopes))
	for k := range scopes {
		keys = append(keys, k)
	}
	slices.Sort(keys)

	matched := ""
	for _, k := range keys {
		sc := scopes[k]
		if len(sc.Paths) > 0 && rules.MatchAnyGlob(sc.Paths, relPath) {
			// Deterministic & fail-safe: "blocker" ALWAYS takes precedence over "advisory"!
			if sc.Enforcement == "blocker" {
				return "blocker"
			}
			if matched == "" {
				matched = sc.Enforcement
			}
		}
	}
	return matched
}

func parseAllowOnce(v string) (ruleID, sha string) {
	v = strings.TrimSpace(v)
	if v == "" {
		return "", ""
	}
	r, s, ok := strings.Cut(v, "@")
	s = strings.TrimSpace(s)
	if !ok || len(s) < 7 || !isHexString(s) {
		return "", ""
	}
	return strings.TrimSpace(r), strings.ToLower(s)
}

func isHexString(s string) bool {
	for i := range len(s) {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return len(s) > 0
}

func isSchemaPath(p string) bool {
	l := strings.ToLower(p)
	return strings.HasSuffix(l, ".sql") || strings.HasSuffix(l, ".prisma") ||
		strings.HasSuffix(l, ".proto") || strings.HasSuffix(l, ".graphql") ||
		strings.Contains(l, "openapi.")
}

// IsBinary reports whether a byte slice contains NUL bytes within its first 8 KB.
func IsBinary(b []byte) bool {
	return isBinary(b)
}

func isBinary(b []byte) bool {
	limit := min(len(b), 8000)
	for i := range limit {
		if b[i] == 0 {
			return true
		}
	}
	return false
}

// mergeExternalFindings integrates Layer-8 external Control Plane findings (--ingest / [[adapters]]) into
// Loup's verification stream with diff-hunk filtering (added + deletion-adjacent lines), scope-aware
// crash-safe built-in rule superseding, and severity-safe semantic dedup (external Advisories NEVER drop built-in HardBlockers!).
func mergeExternalFindings(builtIn, external []model.Finding, superseded map[string][]string, ingestScope string, addedLinesByPath, removedLinesByPath map[string]map[int]bool, changedPaths []string) []model.Finding {
	scope := strings.ToLower(strings.TrimSpace(ingestScope))
	if scope == "" {
		scope = "diff"
	}
	changedSet := make(map[string]bool, len(changedPaths))
	for _, p := range changedPaths {
		changedSet[filepath.ToSlash(p)] = true
	}

	// Track max external severity per (file, line, domain) so Advisories NEVER deduplicate Blockers/HardBlockers!
	type dedupKey struct {
		file   string
		line   int
		domain string
	}
	type extRank struct {
		blocker     bool
		hardBlocker bool
	}
	extDomainRank := make(map[dedupKey]extRank, len(external)*3)
	keptExt := make([]model.Finding, 0, len(external))

	for _, ef := range external {
		ef.External = true
		normFile := filepath.ToSlash(ef.File)
		ef.File = normFile
		isMeta := ef.RuleID == "ADAPTER_EXECUTION_FAILED" || ef.RuleID == "ADAPTER_SKIPPED"
		if !isMeta && normFile != "" {
			switch scope {
			case "diff":
				if !changedSet[normFile] {
					if !(ef.DedupDomain == "openapi" && ef.Line <= 1) {
						continue
					}
				} else if ef.Line > 1 && ef.DedupDomain != "openapi" {
					added := addedLinesByPath[normFile]
					removed := removedLinesByPath[normFile]
					inAdded := len(added) > 0 && added[ef.Line]
					inRemovedAdj := len(removed) > 0 && (removed[ef.Line] || removed[ef.Line-1] || removed[ef.Line+1])
					if !inAdded && !inRemovedAdj {
						continue
					}
				}
			case "file":
				if !changedSet[normFile] {
					continue
				}
			}
		}
		keptExt = append(keptExt, ef)
		if ef.DedupDomain != "" && normFile != "" {
			isBlk := ef.Severity == model.SevBlocker
			for d := -1; d <= 1; d++ {
				if ef.Line+d >= 0 {
					k := dedupKey{file: normFile, line: ef.Line + d, domain: ef.DedupDomain}
					cur := extDomainRank[k]
					if isBlk {
						cur.blocker = true
					}
					if ef.HardBlocker {
						cur.hardBlocker = true
					}
					extDomainRank[k] = cur
				}
			}
		}
	}

	supScopes := make(map[string][]string, len(superseded))
	for r, globs := range superseded {
		k := strings.ToUpper(strings.TrimSpace(r))
		if k != "" {
			supScopes[k] = globs
		}
	}

	// 2. Drop built-ins superseded strictly within matching adapter scope OR semantically duplicated by >= severity specialist.
	out := make([]model.Finding, 0, len(builtIn)+len(keptExt))
	for _, bf := range builtIn {
		if globs, isSup := supScopes[strings.ToUpper(bf.RuleID)]; isSup {
			if len(globs) == 0 || rules.MatchAnyGlob(globs, bf.File) {
				continue
			}
		}
		dom := inferBuiltInDedupDomain(bf)
		if dom != "" {
			if rank, hasExt := extDomainRank[dedupKey{file: filepath.ToSlash(bf.File), line: bf.Line, domain: dom}]; hasExt {
				// SECURITY: never allow a lower-severity external advisory to suppress a built-in Blocker/HardBlocker!
				canDedup := true
				if bf.HardBlocker && !rank.hardBlocker {
					canDedup = false
				} else if bf.Severity == model.SevBlocker && !rank.blocker {
					canDedup = false
				}
				if canDedup {
					continue
				}
			}
		}
		out = append(out, bf)
	}
	out = append(out, keptExt...)
	return out
}

func inferBuiltInDedupDomain(f model.Finding) string {
	if f.DedupDomain != "" {
		return f.DedupDomain
	}
	id := strings.ToUpper(f.RuleID)
	switch {
	case strings.Contains(id, "SECRET") && !strings.HasPrefix(id, "ENV_"):
		return "secret"
	case strings.HasPrefix(id, "SQL_"):
		return "sql"
	case strings.HasPrefix(id, "OPENAPI_"):
		return "openapi"
	case strings.HasPrefix(id, "TAINT_") || strings.Contains(id, "INJECTION"):
		return "sast"
	}
	return ""
}
