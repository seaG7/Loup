package verify

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"runtime"
	"slices"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
	"github.com/seaG7/Loup/internal/rules"
)

var textLineAllowRe = model.NewLazyRegexp(`(?i)^(?://|#|--)\s*loup:allow\s+([A-Za-z0-9_:-]+)(?:\s+(.*))?$`)

// parseInlineAllowLine extracts a strictly comment-anchored `loup:allow <RULE> <reason>` directive
// (supporting free-form reasons, `: reason`, and `reason="..."`) while ignoring string literals and doc prose!
func parseInlineAllowLine(line string) (ruleID, reason string, ok bool) {
	tail := extractDirectiveCommentTail(line)
	if tail == "" {
		return "", "", false
	}
	m := textLineAllowRe.FindStringSubmatch(strings.TrimSpace(tail))
	if len(m) < 3 {
		return "", "", false
	}
	ruleID = strings.TrimRight(strings.ToUpper(strings.TrimSpace(m[1])), ":")
	reason = strings.TrimSpace(m[2])
	reason = strings.TrimPrefix(reason, ":")
	reason = strings.TrimSpace(reason)
	if ruleID == "" || reason == "" {
		return "", "", false
	}
	return ruleID, reason, true
}

func extractDirectiveCommentTail(line string) string {
	var quote byte
	escaped := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if quote != 0 {
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' && quote != '`' {
				escaped = true
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '"' || c == '\'' || c == '`' {
			quote = c
			continue
		}
		if c == '/' && i+1 < len(line) && line[i+1] == '/' {
			return line[i:]
		}
		if c == '-' && i+1 < len(line) && line[i+1] == '-' {
			return line[i:]
		}
		if c == '#' {
			return line[i:]
		}
	}
	return ""
}

// parseChangedCSTs parses each changed source file ONCE in parallel via Layer-2 astcore's pooled
// gotreesitter parser (bounded worker pool writing to a pre-allocated slice).
// Callers MUST invoke releaseCSTMap via defer so every tree is cleanly returned.
func parseChangedCSTs(headRawByPath map[string][]byte) map[string]*astcore.ParsedCST {
	return parseChangedCSTsForRules(headRawByPath, nil, true)
}

// parseChangedCSTsForRules gates pure-Go gotreesitter GLR parsing on `.go` files strictly when
// an active `ast_pattern` rule can target Go (Go silent-error checks already use stdlib `go/parser`,
// eliminating 7–12s of GLR overhead on Go diffs!), while preserving full CST parsing for
// TS/JS/Python/Vue/Svelte and any other CST-supported language.
func parseChangedCSTsForRules(headRawByPath map[string][]byte, effectiveRules []model.RuleSpec, forceGo bool) map[string]*astcore.ParsedCST {
	if len(headRawByPath) == 0 {
		return nil
	}
	needGoCST := forceGo
	if !needGoCST {
		for _, r := range effectiveRules {
			if r.Kind != model.RuleASTPattern {
				continue
			}
			l := strings.ToLower(strings.TrimSpace(r.Lang))
			if l == "" || l == "go" || l == "golang" {
				needGoCST = true
				break
			}
		}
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
		ext := strings.ToLower(filepath.Ext(rel))
		if ext == ".go" && !needGoCST {
			continue
		}
		// Wave 35.3 P0 CRLF invariant: always parse CSTs from LF-normalized bytes so all
		// structural rule `TextEdit` byte offsets are guaranteed in LF coordinates!
		if bytes.Contains(raw, []byte{'\r'}) {
			raw = bytes.ReplaceAll(raw, []byte("\r\n"), []byte("\n"))
		}
		jobs = append(jobs, cstJob{rel: rel, raw: raw})
	}
	if len(jobs) == 0 {
		return nil
	}
	parsed := make([]*astcore.ParsedCST, len(jobs))
	workers := max(1, min(runtime.GOMAXPROCS(0), len(jobs)))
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

// FinalizeFindings applies trusted policy (strict mode, scopes, disabled_rules, LOUP_ALLOW_ONCE, and +/-1 line loup:allow).
func FinalizeFindings(in []model.Finding, pairs []FilePair, opts Options) []model.Finding {
	return finalizeFindingsWithRaw(in, pairs, nil, nil, opts)
}

// FinalizeFindingsWithRaw applies trusted policy including non-AST text-file loup:allow directives.
func FinalizeFindingsWithRaw(in []model.Finding, pairs []FilePair, headRawByPath map[string][]byte, opts Options) []model.Finding {
	return finalizeFindingsWithRaw(in, pairs, headRawByPath, nil, opts)
}

func finalizeFindings(in []model.Finding, pairs []FilePair, opts Options) []model.Finding {
	return finalizeFindingsWithRaw(in, pairs, nil, nil, opts)
}

func finalizeFindingsWithRaw(in []model.Finding, pairs []FilePair, headRawByPath map[string][]byte, addedLinesByPath map[string]map[int]string, opts Options) []model.Finding {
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
			if ruleID, _, ok := parseInlineAllowLine(line); ok {
				inlineAllows[normRel] = append(inlineAllows[normRel], lineAllow{
					ruleID: ruleID,
					line:   idx + 1,
				})
			}
		}
	}

	var allowOnceRule, allowOnceSHA string
	if opts.CI {
		allowOnceRule, allowOnceSHA = parseAllowOnce(cmp.Or(opts.AllowOnce, os.Getenv("LOUP_ALLOW_ONCE")))
	}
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
	// Ruff-RUF100-style stale inline waiver detection (diff-scoped to added lines +/-1, strictly AdvisoryOnly!).
	if !opts.SkipUnusedAllow && !disabled["UNUSED_LOUP_ALLOW"] {
		for _, uf := range detectUnusedInlineAllows(pairs, headRawByPath, addedLinesByPath, matchedAllows, opts.DemotedAdvisoryRules) {
			if allowOnceRule != "" && strings.EqualFold(allowOnceRule, uf.RuleID) &&
				allowOnceSHA != "" && opts.CurrentSHA != "" && strings.HasPrefix(opts.CurrentSHA, allowOnceSHA) {
				uf.OverriddenBy = "ci-allow-once"
			}
			out = append(out, uf)
		}
	}
	// Group active (non-overridden) SILENT_ERROR_FALLBACK advisories to at most 1 per file AFTER inline
	// waiver matching so per-line `// loup:allow` and `UNUSED_LOUP_ALLOW` stay 100% accurate!
	return groupActiveSilentFallbacks(out)
}

func groupActiveSilentFallbacks(in []model.Finding) []model.Finding {
	byFile := make(map[string][]int)
	for i, f := range in {
		if f.RuleID == "SILENT_ERROR_FALLBACK" && f.OverriddenBy == "" {
			byFile[f.File] = append(byFile[f.File], i)
		}
	}
	if len(byFile) == 0 {
		return in
	}
	drop := make(map[int]bool)
	extraFor := make(map[int]int)
	for _, idxs := range byFile {
		if len(idxs) <= 1 {
			continue
		}
		slices.SortFunc(idxs, func(a, b int) int {
			if c := cmp.Compare(in[a].Line, in[b].Line); c != 0 {
				return c
			}
			return cmp.Compare(a, b)
		})
		keep := idxs[0]
		extraFor[keep] = len(idxs) - 1
		for _, idx := range idxs[1:] {
			drop[idx] = true
		}
	}
	if len(drop) == 0 {
		return in
	}
	out := make([]model.Finding, 0, len(in)-len(drop))
	for i, f := range in {
		if drop[i] {
			continue
		}
		if n := extraFor[i]; n > 0 {
			f.Message = fmt.Sprintf("%s (+%d more in file)", f.Message, n)
		}
		out = append(out, f)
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
	limit := min(len(b), 8192)
	for i := range limit {
		if b[i] == 0 {
			return true
		}
	}
	return false
}

// isBinaryForPath classifies binary files safely without allowing control-byte / encoding
// bypasses on known source, config, documentation, lockfile, or AI-instruction files.
//   - Any NUL byte (0x00) in the first 8 KB is always binary.
//   - Fuzzy >20% invalid-UTF-8 / control-byte detection applies ONLY to unknown/unrecognized
//     extensions (e.g. raw heightmaps/data blobs without NUL bytes), NEVER to known text/code/policy paths.
func isBinaryForPath(relPath string, b []byte) bool {
	if isBinary(b) {
		return true
	}
	if isKnownTextOrSecurityPath(relPath) {
		return false
	}
	limit := min(len(b), 8192)
	if limit < 64 {
		return false
	}
	sample := b[:limit]
	bad := 0
	for i := 0; i < len(sample); {
		c := sample[i]
		if c < 0x80 {
			if c < 0x20 && c != '\t' && c != '\n' && c != '\r' && c != '\f' && c != '\v' && c != 0x1b {
				bad++
			}
			i++
			continue
		}
		r, size := utf8.DecodeRune(sample[i:])
		if r == utf8.RuneError && size == 1 {
			if i+4 >= len(sample) && len(b) > limit {
				break
			}
			bad++
		}
		i += size
	}
	return bad*5 > limit
}

func isKnownTextOrSecurityPath(relPath string) bool {
	norm := strings.ToLower(strings.ReplaceAll(filepath.ToSlash(relPath), `\`, "/"))
	if norm == "" {
		return true
	}
	if isPolicyFile(norm) || isAIInstructionFile(norm) {
		return true
	}
	base := filepath.Base(norm)
	if isLockfileName(base) || base == ".env" || strings.HasPrefix(base, ".env.") ||
		base == "makefile" || base == "gnumakefile" || base == "dockerfile" || strings.HasPrefix(base, "dockerfile.") ||
		base == "gemfile" || base == "rakefile" || base == "justfile" || base == "cmakelists.txt" {
		return true
	}
	switch strings.ToLower(filepath.Ext(base)) {
	case ".go", ".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs",
		".py", ".pyi", ".rs", ".cs", ".csx", ".java", ".kt", ".kts", ".scala",
		".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".m", ".mm",
		".rb", ".php", ".swift", ".dart", ".lua", ".zig", ".ex", ".exs", ".erl", ".hs", ".ml", ".mli", ".fs", ".fsx",
		".sh", ".bash", ".zsh", ".fish", ".ps1", ".psm1", ".bat", ".cmd",
		".sql", ".graphql", ".gql", ".proto", ".prisma", ".tf", ".hcl", ".nix", ".bzl",
		".html", ".htm", ".css", ".scss", ".sass", ".less", ".vue", ".svelte", ".astro", ".xml", ".svg", ".xaml", ".uxml", ".uss",
		".json", ".jsonc", ".json5", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".properties", ".env",
		".md", ".mdx", ".txt", ".rst", ".adoc", ".csv", ".tsv", ".lock", ".sum", ".mod", ".csproj", ".sln", ".gradle", ".cmake":
		return true
	}
	return false
}

// ApplyStageAndRiskPolicy applies Loup's canonical stage/mode/profile/risk policy to findings
// (exported so post-verify streams like `loup check --worktrees` enforce the exact same policy).
func ApplyStageAndRiskPolicy(findings []model.Finding, stage ExecutionStage, mode string, profile RepoProfile, risk model.RiskSummary) []model.Finding {
	return applyStageAndRiskPolicy(findings, stage, mode, profile, risk)
}

// overlayRepoFilesWithASTPairs returns a snapshot-accurate FileFacts slice replacing/adding
// modified files from astPairs (Head) and omitting deleted files so `deny_external` in
// `--ci` / `--staged` never reads stale working-tree imports.
func overlayRepoFilesWithASTPairs(repoFiles []*astcore.FileFacts, astPairs []FilePair) []*astcore.FileFacts {
	if len(astPairs) == 0 {
		return repoFiles
	}
	byPath := make(map[string]*astcore.FileFacts, len(astPairs))
	for _, p := range astPairs {
		byPath[filepath.ToSlash(p.Path)] = p.Head // nil means deleted
	}
	out := make([]*astcore.FileFacts, 0, len(repoFiles)+len(astPairs))
	seen := make(map[string]bool, len(repoFiles))
	for _, rf := range repoFiles {
		if rf == nil {
			continue
		}
		norm := filepath.ToSlash(rf.Path)
		seen[norm] = true
		if head, touched := byPath[norm]; touched {
			if head != nil {
				out = append(out, head)
			}
			continue
		}
		out = append(out, rf)
	}
	for _, p := range astPairs {
		norm := filepath.ToSlash(p.Path)
		if !seen[norm] && p.Head != nil {
			out = append(out, p.Head)
		}
	}
	return out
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
	// SECURITY: NEVER allow `supersedes` to suppress a HardBlocker unless the superseding adapter actually
	// scanned `bf.File` (represented by a non-empty file/glob list matching `bf.File`, never an empty wildcard!).
	out := make([]model.Finding, 0, len(builtIn)+len(keptExt))
	for _, bf := range builtIn {
		if globs, isSup := supScopes[strings.ToUpper(bf.RuleID)]; isSup {
			if bf.HardBlocker {
				if len(globs) > 0 && rules.MatchAnyGlob(globs, bf.File) {
					continue
				}
			} else if len(globs) == 0 || rules.MatchAnyGlob(globs, bf.File) {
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

// applyDemotedAdvisories suppresses locally auto-demoted noisy advisory rules (North Star §7).
// SECURITY INVARIANT: Runs BEFORE Stage/Risk downgrades, skips disk read in CI mode, and NEVER suppresses
// any SevBlocker, HardBlocker, NoInlineWaiver, External, Core Integrity, or Workflow-Hygiene Blocker rule!
func applyDemotedAdvisories(repo *gitrepo.Repo, ciMode bool, explicit []string, findings []model.Finding) ([]model.Finding, map[string]bool) {
	if len(findings) == 0 {
		return findings, nil
	}
	demoted := make(map[string]bool, len(explicit))
	for _, id := range explicit {
		if id != "" {
			demoted[id] = true
		}
	}
	if len(demoted) == 0 && !ciMode && repo != nil {
		for _, dir := range []string{
			repo.SharedCacheDir(),
			repo.CacheDir(),
		} {
			if dir == "" || dir == "loup" {
				continue
			}
			raw, err := os.ReadFile(filepath.Join(dir, model.DemotedAdvisoriesFileName))
			if err != nil || len(raw) == 0 {
				continue
			}
			var doc model.DemotedAdvisories
			if json.Unmarshal(raw, &doc) == nil {
				for _, id := range doc.Rules {
					if id != "" {
						demoted[id] = true
					}
				}
				break
			}
		}
	}
	if len(demoted) == 0 {
		return findings, nil
	}
	kept := make([]model.Finding, 0, len(findings))
	for _, f := range findings {
		if f.Severity != model.SevAdvisory || f.HardBlocker || f.NoInlineWaiver || f.External ||
			isCoreIntegrityBlocker(f) || isWorkflowHygieneBlocker(f.RuleID) {
			kept = append(kept, f)
			continue
		}
		if demoted[f.RuleID] {
			continue
		}
		kept = append(kept, f)
	}
	return kept, demoted
}
