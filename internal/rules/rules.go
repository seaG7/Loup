package rules

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/pelletier/go-toml/v2"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
)

const RulesDir = ".loup/rules"

type ruleFile struct {
	Rules []model.RuleSpec `toml:"rules"`
}

// EvalContext holds commit/diff inputs needed to evaluate declarative project rules.
type EvalContext struct {
	Graph            *graph.Graph
	RepoFiles        []*astcore.FileFacts
	ChangedFiles     []string
	ChangedExports   map[string]bool               // file path -> true if exported signatures changed
	SchemaChanged    map[string]bool               // file path -> true if SQL/OpenAPI/Proto/GraphQL changed
	RawByPath        map[string][]byte             // head source bytes for native ast_pattern rules
	CSTByPath        map[string]*astcore.ParsedCST // optional pre-parsed pooled CSTs (single-parse verify pipeline!)
	AddedLinesByPath map[string]map[int]bool       // optional diff-added lines (nil in `loup rule test` -> whole-file!)
}

var deprecatedRemovedKinds = map[model.RuleKind]bool{
	"ui_slop":   true,
	"copy_slop": true,
	"text_slop": true,
}

// IsDeprecatedRemovedKind reports whether kind was removed in core pruning (kept skipped for backward compat).
func IsDeprecatedRemovedKind(kind model.RuleKind) bool {
	return deprecatedRemovedKinds[kind]
}

// hasActiveEnforcementFields guards against covert rule neutering where an attacker flips a real
// enforcement rule's `kind` to a removed kind (`ui_slop`/`copy_slop`/`text_slop`) to silently disable it.
func hasActiveEnforcementFields(r model.RuleSpec) bool {
	if len(r.DenyTargets) > 0 ||
		len(r.AllowTargets) > 0 ||
		len(r.DenyExternal) > 0 ||
		len(r.Layers) > 0 ||
		len(r.Modules) > 0 ||
		len(r.Entrypoints) > 0 ||
		strings.TrimSpace(r.Lang) != "" ||
		strings.TrimSpace(r.Pattern) != "" ||
		strings.TrimSpace(r.Not) != "" ||
		strings.TrimSpace(r.Inside) != "" ||
		strings.TrimSpace(r.Has) != "" ||
		strings.TrimSpace(r.Follows) != "" ||
		strings.TrimSpace(r.Precedes) != "" ||
		len(r.Constraints) > 0 ||
		strings.TrimSpace(r.Fix) != "" ||
		strings.TrimSpace(r.Trigger) != "" ||
		strings.TrimSpace(r.UnclaimedModules) != "" ||
		r.AllowTypeOnly ||
		r.MaxHops > 0 ||
		len(r.All) > 0 ||
		len(r.Any) > 0 ||
		len(r.Target) > 0 {
		return true
	}
	// Guard against 1-line `path_guard` blocker neutering (a path_guard blocker has no target/pattern fields,
	// only scope + severity="blocker", and zero slop-specific fields like mode/signals).
	if r.Severity == model.SevBlocker && strings.TrimSpace(r.SlopMode) == "" && len(r.Signals) == 0 {
		return true
	}
	return false
}

// ParseBytes parses and validates a single TOML rule file buffer with strict unknown-field checking.
// Removed legacy kinds (`ui_slop`, `copy_slop`) without active enforcement fields are skipped cleanly
// so existing repositories upgrading Loup never crash.
func ParseBytes(name string, data []byte) ([]model.RuleSpec, error) {
	specs, _, err := ParseBytesWithWarnings(name, data)
	return specs, err
}

// ParseBytesWithWarnings parses a TOML rule file and also returns non-blocking deprecation notices
// for skipped legacy rule kinds (`ui_slop`, `copy_slop`).
func ParseBytesWithWarnings(name string, data []byte) ([]model.RuleSpec, []string, error) {
	var rf ruleFile
	dec := toml.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rf); err != nil {
		return nil, nil, fmt.Errorf("parse %s: %w", name, enrichStrictRuleTOMLError(err))
	}
	active := make([]model.RuleSpec, 0, len(rf.Rules))
	var warnings []string
	for _, r := range rf.Rules {
		if IsDeprecatedRemovedKind(r.Kind) {
			if hasActiveEnforcementFields(r) {
				return nil, nil, fmt.Errorf("invalid rule %q in %s: deprecated kind %q cannot carry active enforcement fields", r.ID, name, r.Kind)
			}
			warnings = append(warnings, fmt.Sprintf("rule %q in %s uses removed kind %q (skipped; remove or migrate to ast_pattern/path_guard)", r.ID, name, r.Kind))
			continue
		}
		if err := Validate(r); err != nil {
			return nil, nil, fmt.Errorf("invalid rule %q in %s: %w", r.ID, name, err)
		}
		active = append(active, r)
	}
	return active, warnings, nil
}

var knownRuleFields = []string{
	"rules", "id", "description", "kind", "scope", "deny_targets", "allow_targets",
	"unclaimed_modules", "layers", "modules", "entrypoints", "lang", "pattern",
	"all", "any", "not", "inside", "has", "follows", "precedes", "constraints",
	"scope_mode", "exclude_tests", "deny_external", "allow_type_only", "fix",
	"max_hops", "target", "trigger", "severity", "message", "fix_hint", "origin",
	"mode", "signals", "min_score", "min_families", "advisory_only", "exempt_paths", "tests",
	"family", "weight", "cap", "match_class_any", "match_element_classes_all", "match_element_any",
	"match_phrases", "match_regex",
	"name", "changed_files", "changed_exports", "from_file", "imports", "code", "should_match",
}

func enrichStrictRuleTOMLError(err error) error {
	var strictErr *toml.StrictMissingError
	if !errors.As(err, &strictErr) || len(strictErr.Errors) == 0 {
		return err
	}
	var parts []string
	for _, e := range strictErr.Errors {
		keys := e.Key()
		keyPath := strings.Join(keys, ".")
		leaf := keyPath
		if len(keys) > 0 {
			leaf = keys[len(keys)-1]
		}
		if sug := closestRuleKey(leaf); sug != "" {
			parts = append(parts, fmt.Sprintf("unknown rule field %q (did you mean %q?)", keyPath, sug))
		} else {
			parts = append(parts, fmt.Sprintf("unknown rule field %q", keyPath))
		}
	}
	return fmt.Errorf("%s", strings.Join(parts, "; "))
}

func closestRuleKey(got string) string {
	got = strings.ToLower(strings.TrimSpace(got))
	if got == "" {
		return ""
	}
	best := ""
	bestDist := 4
	for _, cand := range knownRuleFields {
		d := ruleLevenshtein(got, cand)
		if d < bestDist {
			bestDist = d
			best = cand
		}
	}
	return best
}

func ruleLevenshtein(a, b string) int {
	ra, rb := []rune(a), []rune(b)
	if len(ra) == 0 {
		return len(rb)
	}
	if len(rb) == 0 {
		return len(ra)
	}
	prev := make([]int, len(rb)+1)
	cur := make([]int, len(rb)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(ra); i++ {
		cur[0] = i
		for j := 1; j <= len(rb); j++ {
			cost := 1
			if ra[i-1] == rb[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, min(cur[j-1]+1, prev[j-1]+cost))
		}
		prev, cur = cur, prev
	}
	return prev[len(rb)]
}

// LoadDir loads all *.toml rule files from <repoRoot>/.loup/rules.
func LoadDir(repoRoot string) ([]model.RuleSpec, error) {
	all, _, err := LoadDirWithWarnings(repoRoot)
	return all, err
}

// LoadDirWithWarnings loads all *.toml rule files from <repoRoot>/.loup/rules and returns any
// non-blocking deprecation notices for skipped legacy rule kinds.
func LoadDirWithWarnings(repoRoot string) ([]model.RuleSpec, []string, error) {
	dir := filepath.Join(repoRoot, filepath.FromSlash(RulesDir))
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil, nil
		}
		return nil, nil, fmt.Errorf("read %s: %w", RulesDir, err)
	}

	var all []model.RuleSpec
	var warnings []string
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(strings.ToLower(e.Name()), ".toml") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, nil, err
		}
		specs, w, err := ParseBytesWithWarnings(RulesDir+"/"+e.Name(), data)
		if err != nil {
			return nil, nil, err
		}
		all = append(all, specs...)
		warnings = append(warnings, w...)
	}
	slices.SortFunc(all, func(a, b model.RuleSpec) int {
		return cmp.Compare(a.ID, b.ID)
	})
	return all, warnings, nil
}

// Validate checks rule schema invariants (including fail-closed CST compilation for ast_pattern rules!).
func Validate(r model.RuleSpec) error {
	if r.ID == "" {
		return errors.New("rule id is required")
	}
	switch r.Kind {
	case model.RuleBoundaryDeny:
		if len(r.Scope) == 0 {
			return errors.New("scope globs are required")
		}
		if len(r.DenyTargets) == 0 && len(r.DenyExternal) == 0 {
			return errors.New("boundary_deny requires deny_targets or deny_external")
		}
	case model.RuleBoundaryAllow:
		if len(r.Scope) == 0 {
			return errors.New("boundary_allow requires scope")
		}
		if len(r.AllowTargets) == 0 {
			return errors.New("boundary_allow requires allow_targets")
		}
	case model.RuleLayers:
		if len(r.Layers) < 2 {
			return errors.New("layers requires at least 2 layer tiers")
		}
	case model.RuleIndependence:
		if len(r.Modules) < 2 {
			return errors.New("independence requires at least 2 modules")
		}
	case model.RulePublicInterface:
		if len(r.Scope) == 0 || len(r.Entrypoints) == 0 {
			return errors.New("public_interface requires scope and entrypoints")
		}
	case model.RuleCoChangeGuard:
		if len(r.Scope) == 0 {
			return errors.New("scope globs are required")
		}
		if len(r.Target) == 0 {
			return errors.New("co_change_guard requires target")
		}
		switch strings.TrimSpace(r.Trigger) {
		case "", "exported_signature", "schema", "any":
		default:
			return fmt.Errorf("co_change_guard unsupported trigger %q (expected exported_signature | schema | any)", r.Trigger)
		}
	case model.RulePathGuard:
		if len(r.Scope) == 0 {
			return errors.New("scope globs are required")
		}
	case model.RuleASTPattern:
		if r.Lang == "" {
			return errors.New("ast_pattern requires lang")
		}
		if r.Pattern == "" && len(r.All) == 0 && len(r.Any) == 0 {
			return errors.New("ast_pattern requires pattern, all, or any")
		}
		// Fail closed: every structural pattern MUST parse cleanly without CST errors!
		for _, p := range collectRulePatterns(r) {
			cp, err := CompileStructuralPattern(r.Lang, p)
			if err != nil {
				return fmt.Errorf("ast_pattern compile error: %w", err)
			}
			cp.Close()
		}
	default:
		return fmt.Errorf("unsupported rule kind %q (supported: boundary_deny, boundary_allow, layers, independence, public_interface, co_change_guard, path_guard, ast_pattern)", r.Kind)
	}
	if r.Severity != model.SevBlocker && r.Severity != model.SevAdvisory {
		return fmt.Errorf("invalid severity %q", r.Severity)
	}
	return nil
}

func collectRulePatterns(r model.RuleSpec) []string {
	var pats []string
	for _, p := range []string{r.Pattern, r.Not, r.Inside, r.Has, r.Follows, r.Precedes} {
		if strings.TrimSpace(p) != "" {
			pats = append(pats, p)
		}
	}
	pats = append(pats, r.All...)
	pats = append(pats, r.Any...)
	return pats
}

// Evaluate runs declarative rules against a commit/working-tree diff context.
func Evaluate(specs []model.RuleSpec, ctx EvalContext) []model.Finding {
	var findings []model.Finding
	changedSet := make(map[string]bool, len(ctx.ChangedFiles))
	for _, f := range ctx.ChangedFiles {
		changedSet[filepath.ToSlash(f)] = true
	}

	var allAllowScopes []string
	for _, r := range specs {
		if r.Kind == model.RuleBoundaryAllow {
			allAllowScopes = append(allAllowScopes, r.Scope...)
		}
	}

	for _, r := range specs {
		switch r.Kind {
		case model.RulePathGuard:
			for _, f := range ctx.ChangedFiles {
				if MatchAnyGlob(r.Scope, f) {
					findings = append(findings, model.Finding{
						RuleID:         "CUSTOM:" + r.ID,
						Category:       "custom-rule",
						Severity:       r.Severity,
						NoInlineWaiver: r.Severity == model.SevBlocker,
						File:           f,
						Line:           1,
						Message:        cmp.Or(r.Message, r.Description),
					})
				}
			}

		case model.RuleCoChangeGuard:
			trigger := cmp.Or(r.Trigger, "exported_signature")
			for _, f := range ctx.ChangedFiles {
				if !MatchAnyGlob(r.Scope, f) {
					continue
				}
				// Fixed inverted logic: if trigger=="exported_signature", require f in ChangedExports!
				if trigger == "exported_signature" && !ctx.ChangedExports[f] {
					continue
				}
				if trigger == "schema" && !ctx.SchemaChanged[f] {
					continue
				}
				targetTouched := false
				for cf := range changedSet {
					if MatchAnyGlob(r.Target, cf) {
						targetTouched = true
						break
					}
				}
				if !targetTouched {
					findings = append(findings, model.Finding{
						RuleID:         "CUSTOM:" + r.ID,
						Category:       "custom-rule",
						Severity:       r.Severity,
						NoInlineWaiver: r.Severity == model.SevBlocker,
						File:           f,
						Line:           1,
						Message:        cmp.Or(r.Message, fmt.Sprintf("Changed %s without updating co-change target %v", f, r.Target)),
					})
				}
			}

		case model.RuleBoundaryDeny:
			findings = append(findings, evalBoundaryDeny(r, ctx)...)

		case model.RuleBoundaryAllow:
			findings = append(findings, evalBoundaryAllow(r, ctx, allAllowScopes)...)

		case model.RuleLayers:
			findings = append(findings, evalLayers(r, ctx)...)

		case model.RuleIndependence:
			findings = append(findings, evalIndependence(r, ctx)...)

		case model.RulePublicInterface:
			findings = append(findings, evalPublicInterface(r, ctx)...)

		case model.RuleASTPattern:
			findings = append(findings, EvaluateStructuralRules([]model.RuleSpec{r}, ctx)...)
		}
	}
	return findings
}

// RunFixtures executes embedded polymorphic RuleTestFixtures (<50 ms).
func RunFixtures(specs []model.RuleSpec) []error {
	var errs []error
	for _, r := range specs {
		for _, tc := range r.Tests {
			matched := evalFixture(r, tc)
			if matched != tc.ShouldMatch {
				errs = append(errs, fmt.Errorf("rule %s test %q: matched=%v want %v", r.ID, tc.Name, matched, tc.ShouldMatch))
			}
		}
	}
	return errs
}

func evalFixture(r model.RuleSpec, tc model.RuleTestFixture) bool {
	switch r.Kind {
	case model.RulePathGuard:
		for _, f := range tc.ChangedFiles {
			if MatchAnyGlob(r.Scope, f) {
				return true
			}
		}
		return false
	case model.RuleCoChangeGuard:
		changedExports := make(map[string]bool)
		for _, ce := range tc.ChangedExports {
			changedExports[filepath.ToSlash(ce)] = true
		}
		if len(tc.ChangedExports) > 0 && len(tc.ChangedFiles) > 0 {
			changedExports[filepath.ToSlash(tc.ChangedFiles[0])] = true
		}
		schemaChanged := make(map[string]bool)
		for _, f := range tc.ChangedFiles {
			l := strings.ToLower(f)
			if strings.HasSuffix(l, ".sql") || strings.HasSuffix(l, ".proto") ||
				strings.HasSuffix(l, ".prisma") || strings.HasSuffix(l, ".graphql") ||
				strings.Contains(l, "openapi.") {
				schemaChanged[filepath.ToSlash(f)] = true
			}
		}
		findings := Evaluate([]model.RuleSpec{r}, EvalContext{
			ChangedFiles:   tc.ChangedFiles,
			ChangedExports: changedExports,
			SchemaChanged:  schemaChanged,
		})
		return len(findings) > 0
	case model.RuleBoundaryDeny:
		if r.ExcludeTests && (astcore.IsTestFile(tc.FromFile) || astcore.IsTestHelperFile(tc.FromFile)) {
			return false
		}
		if !MatchAnyGlob(r.Scope, tc.FromFile) {
			return false
		}
		for _, imp := range tc.Imports {
			if (len(r.DenyTargets) > 0 && MatchAnyGlob(r.DenyTargets, imp)) ||
				(len(r.DenyExternal) > 0 && MatchAnyGlob(r.DenyExternal, imp)) {
				return true
			}
		}
		return false
	case model.RuleBoundaryAllow:
		if !MatchAnyGlob(r.Scope, tc.FromFile) {
			return strings.EqualFold(r.UnclaimedModules, "forbid") && !MatchAnyGlob(r.AllowTargets, tc.FromFile)
		}
		for _, imp := range tc.Imports {
			if !MatchAnyGlob(r.Scope, imp) && !MatchAnyGlob(r.AllowTargets, imp) {
				return true
			}
		}
		return false
	case model.RuleLayers:
		if r.ExcludeTests && (astcore.IsTestFile(tc.FromFile) || astcore.IsTestHelperFile(tc.FromFile)) {
			return false
		}
		layerOf := func(f string) int {
			for i, globs := range r.Layers {
				if MatchAnyGlob(globs, f) {
					return i
				}
			}
			return -1
		}
		sl := layerOf(tc.FromFile)
		if sl <= 0 {
			return false
		}
		for _, imp := range tc.Imports {
			if tl := layerOf(imp); tl >= 0 && tl < sl {
				return true
			}
		}
		return false
	case model.RuleIndependence:
		if r.ExcludeTests && (astcore.IsTestFile(tc.FromFile) || astcore.IsTestHelperFile(tc.FromFile)) {
			return false
		}
		modOf := func(f string) int {
			for i, g := range r.Modules {
				if MatchAnyGlob([]string{g}, f) {
					return i
				}
			}
			return -1
		}
		sm := modOf(tc.FromFile)
		if sm < 0 {
			return false
		}
		for _, imp := range tc.Imports {
			if tm := modOf(imp); tm >= 0 && tm != sm {
				return true
			}
		}
		return false
	case model.RulePublicInterface:
		if MatchAnyGlob(r.Scope, tc.FromFile) {
			return false
		}
		for _, imp := range tc.Imports {
			if MatchAnyGlob(r.Scope, imp) && !MatchAnyGlob(r.Entrypoints, imp) {
				return true
			}
		}
		return false
	case model.RuleASTPattern:
		rel := cmp.Or(tc.FromFile, "fixture."+cmp.Or(r.Lang, "go"))
		ms, err := MatchStructuralSource(r, rel, []byte(tc.Code))
		return err == nil && len(ms) > 0
	}
	return false
}

// GlobSet pre-expands and pre-splits glob patterns once for zero-allocation hot-path matching across 100k+ files.
type GlobSet struct {
	pos []compiledGlob
	neg []compiledGlob
}

type compiledGlob struct {
	matchAll  bool
	dirPrefix string   // fast path for simple `foo/bar/**` (no wildcards before `/**`)
	segs      []string // fallback segment list
}

func compileOneGlob(pat string) compiledGlob {
	slash := filepath.ToSlash(pat)
	if slash == "**" || slash == "*" {
		return compiledGlob{matchAll: true}
	}
	trimmed := strings.Trim(slash, "/")
	if trimmed == "**" {
		return compiledGlob{matchAll: true}
	}
	if strings.HasSuffix(trimmed, "/**") {
		pfx := strings.TrimSuffix(trimmed, "/**")
		if pfx != "" && !strings.ContainsAny(pfx, `*?[\`) {
			return compiledGlob{dirPrefix: pfx}
		}
	}
	return compiledGlob{segs: strings.Split(trimmed, "/")}
}

func (cg compiledGlob) matches(p string, tSegs *[]string) bool {
	if cg.matchAll {
		return true
	}
	if cg.dirPrefix != "" {
		return p == cg.dirPrefix || strings.HasPrefix(p, cg.dirPrefix+"/")
	}
	if *tSegs == nil {
		*tSegs = strings.Split(strings.Trim(p, "/"), "/")
	}
	return matchSegments(cg.segs, *tSegs)
}

// CompileGlobSet compiles globs (supporting `**`, `{a,b}`, and `!negation`) for repeated matching.
func CompileGlobSet(globs []string) *GlobSet {
	if len(globs) == 0 {
		return nil
	}
	gs := &GlobSet{}
	for _, raw := range globs {
		g := strings.TrimSpace(raw)
		if g == "" {
			continue
		}
		if after, isNeg := strings.CutPrefix(g, "!"); isNeg {
			if after == "" {
				continue
			}
			for _, exp := range expandBraceGlob(filepath.ToSlash(after)) {
				gs.neg = append(gs.neg, compileOneGlob(exp))
			}
			continue
		}
		for _, exp := range expandBraceGlob(filepath.ToSlash(g)) {
			gs.pos = append(gs.pos, compileOneGlob(exp))
		}
	}
	if len(gs.pos) == 0 && len(gs.neg) == 0 {
		return nil
	}
	return gs
}

// Match reports whether relPath matches any positive pattern and no `!negation` pattern.
func (gs *GlobSet) Match(relPath string) bool {
	if gs == nil || len(gs.pos) == 0 {
		return false
	}
	p := strings.Trim(filepath.ToSlash(relPath), "/")
	var tSegs []string
	for _, ng := range gs.neg {
		if ng.matches(p, &tSegs) {
			return false
		}
	}
	for _, pg := range gs.pos {
		if pg.matches(p, &tSegs) {
			return true
		}
	}
	return false
}

// HasNegationMatch reports whether any `!pattern` negation entry in gs explicitly matches relPath.
func (gs *GlobSet) HasNegationMatch(relPath string) bool {
	if gs == nil || len(gs.neg) == 0 {
		return false
	}
	p := strings.Trim(filepath.ToSlash(relPath), "/")
	var tSegs []string
	for _, ng := range gs.neg {
		if ng.matches(p, &tSegs) {
			return true
		}
	}
	return false
}

// MatchAnyGlob matches POSIX paths with support for `**` recursive globs, `{a,b}` brace expansion,
// and `!pattern` negation globs (if any negation matches, returns false).
func MatchAnyGlob(globs []string, relPath string) bool {
	p := filepath.ToSlash(relPath)
	matchedPos := false
	hasPos := false
	for _, raw := range globs {
		g := strings.TrimSpace(raw)
		if g == "" {
			continue
		}
		if after, neg := strings.CutPrefix(g, "!"); neg {
			for _, exp := range expandBraceGlob(filepath.ToSlash(after)) {
				if matchGlob(exp, p) {
					return false
				}
			}
			continue
		}
		hasPos = true
		if !matchedPos {
			for _, exp := range expandBraceGlob(filepath.ToSlash(g)) {
				if matchGlob(exp, p) {
					matchedPos = true
					break
				}
			}
		}
	}
	return hasPos && matchedPos
}

// HasNegationMatch reports whether any `!pattern` negation entry in globs explicitly un-excludes relPath.
func HasNegationMatch(globs []string, relPath string) bool {
	if len(globs) == 0 {
		return false
	}
	p := filepath.ToSlash(relPath)
	for _, raw := range globs {
		g := strings.TrimSpace(raw)
		if after, neg := strings.CutPrefix(g, "!"); neg && after != "" {
			for _, exp := range expandBraceGlob(filepath.ToSlash(after)) {
				if matchGlob(exp, p) {
					return true
				}
			}
		}
	}
	return false
}

// expandBraceGlob expands single-level `{a,b,c}` brace groups in globs (e.g. `src/**/*.{ts,tsx}`).
func expandBraceGlob(pat string) []string {
	open := strings.IndexByte(pat, '{')
	if open < 0 {
		return []string{pat}
	}
	closeIdx := strings.IndexByte(pat[open:], '}')
	if closeIdx < 0 {
		return []string{pat}
	}
	closeIdx += open
	prefix := pat[:open]
	suffix := pat[closeIdx+1:]
	alts := strings.Split(pat[open+1:closeIdx], ",")
	out := make([]string, 0, len(alts))
	for _, a := range alts {
		out = append(out, expandBraceGlob(prefix+strings.TrimSpace(a)+suffix)...)
	}
	return out
}

// matchGlob implements proper segment-level glob matching with arbitrary `**` and `*` segments.
func matchGlob(pattern, target string) bool {
	if pattern == "**" || pattern == "*" {
		return true
	}
	pSegs := strings.Split(strings.Trim(pattern, "/"), "/")
	tSegs := strings.Split(strings.Trim(target, "/"), "/")
	return matchSegments(pSegs, tSegs)
}

func matchSegments(pSegs, tSegs []string) bool {
	pi, ti := 0, 0
	starP, starT := -1, -1
	for ti < len(tSegs) {
		if pi < len(pSegs) && pSegs[pi] == "**" {
			starP = pi
			starT = ti
			pi++
			continue
		}
		if pi < len(pSegs) {
			if ok, _ := path.Match(pSegs[pi], tSegs[ti]); ok {
				pi++
				ti++
				continue
			}
		}
		if starP != -1 {
			pi = starP + 1
			starT++
			ti = starT
			continue
		}
		return false
	}
	for pi < len(pSegs) && pSegs[pi] == "**" {
		pi++
	}
	return pi == len(pSegs)
}
