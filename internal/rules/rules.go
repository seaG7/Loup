package rules

import (
	"cmp"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/pelletier/go-toml/v2"

	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
)

const RulesDir = ".loup/rules"

type ruleFile struct {
	Rules []model.RuleSpec `toml:"rules"`
}

// EvalContext holds commit/diff inputs needed to evaluate declarative project rules.
type EvalContext struct {
	Graph          *graph.Graph
	ChangedFiles   []string
	ChangedExports map[string]bool // file path -> true if exported signatures changed
	SchemaChanged  map[string]bool // file path -> true if SQL/OpenAPI/Proto/GraphQL changed
}

// ParseBytes parses and validates a single TOML rule file buffer.
func ParseBytes(name string, data []byte) ([]model.RuleSpec, error) {
	var rf ruleFile
	if err := toml.Unmarshal(data, &rf); err != nil {
		return nil, fmt.Errorf("parse %s: %w", name, err)
	}
	for _, r := range rf.Rules {
		if err := Validate(r); err != nil {
			return nil, fmt.Errorf("invalid rule %q in %s: %w", r.ID, name, err)
		}
	}
	return rf.Rules, nil
}

// LoadDir loads all *.toml rule files from <repoRoot>/.loup/rules.
func LoadDir(repoRoot string) ([]model.RuleSpec, error) {
	dir := filepath.Join(repoRoot, filepath.FromSlash(RulesDir))
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("read %s: %w", RulesDir, err)
	}

	var all []model.RuleSpec
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(strings.ToLower(e.Name()), ".toml") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, err
		}
		specs, err := ParseBytes(RulesDir+"/"+e.Name(), data)
		if err != nil {
			return nil, err
		}
		all = append(all, specs...)
	}
	slices.SortFunc(all, func(a, b model.RuleSpec) int {
		return cmp.Compare(a.ID, b.ID)
	})
	return all, nil
}

// Validate checks rule schema invariants.
func Validate(r model.RuleSpec) error {
	if r.ID == "" {
		return errors.New("rule id is required")
	}
	if len(r.Scope) == 0 {
		return errors.New("scope globs are required")
	}
	switch r.Kind {
	case model.RuleBoundaryDeny:
		if len(r.DenyTargets) == 0 {
			return errors.New("boundary_deny requires deny_targets")
		}
	case model.RuleCoChangeGuard:
		if len(r.Target) == 0 {
			return errors.New("co_change_guard requires target")
		}
	case model.RulePathGuard:
		// scope alone is sufficient
	default:
		return fmt.Errorf("unsupported rule kind %q (supported: boundary_deny, co_change_guard, path_guard)", r.Kind)
	}
	if r.Severity != model.SevBlocker && r.Severity != model.SevAdvisory {
		return fmt.Errorf("invalid severity %q", r.Severity)
	}
	return nil
}

// Evaluate runs declarative rules against a commit/working-tree diff context.
func Evaluate(specs []model.RuleSpec, ctx EvalContext) []model.Finding {
	var findings []model.Finding
	changedSet := make(map[string]bool, len(ctx.ChangedFiles))
	for _, f := range ctx.ChangedFiles {
		changedSet[filepath.ToSlash(f)] = true
	}

	for _, r := range specs {
		switch r.Kind {
		case model.RulePathGuard:
			for _, f := range ctx.ChangedFiles {
				if MatchAnyGlob(r.Scope, f) {
					findings = append(findings, model.Finding{
						RuleID:      "CUSTOM:" + r.ID,
						Category:    "custom-rule",
						Severity:    r.Severity,
						HardBlocker: r.Severity == model.SevBlocker,
						File:        f,
						Line:        1,
						Message:     cmp.Or(r.Message, r.Description),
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
						RuleID:      "CUSTOM:" + r.ID,
						Category:    "custom-rule",
						Severity:    r.Severity,
						HardBlocker: r.Severity == model.SevBlocker,
						File:        f,
						Line:        1,
						Message:     cmp.Or(r.Message, fmt.Sprintf("Changed %s without updating co-change target %v", f, r.Target)),
					})
				}
			}

		case model.RuleBoundaryDeny:
			if ctx.Graph == nil {
				continue
			}
			hops := cmp.Or(r.MaxHops, 1)
			for _, f := range ctx.ChangedFiles {
				if !MatchAnyGlob(r.Scope, f) {
					continue
				}
				if hit, ok := ctx.Graph.ReachesTarget(f, hops, func(t string) bool {
					return MatchAnyGlob(r.DenyTargets, t)
				}); ok {
					findings = append(findings, model.Finding{
						RuleID:      "CUSTOM:" + r.ID,
						Category:    "custom-rule",
						Severity:    r.Severity,
						HardBlocker: r.Severity == model.SevBlocker,
						File:        f,
						Line:        1,
						Message:     cmp.Or(r.Message, fmt.Sprintf("Forbidden dependency %s -> %s", f, hit)),
						Evidence:    f + " -> " + hit,
					})
				}
			}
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
		if !MatchAnyGlob(r.Scope, tc.FromFile) {
			return false
		}
		for _, imp := range tc.Imports {
			if MatchAnyGlob(r.DenyTargets, imp) {
				return true
			}
		}
		return false
	}
	return false
}

// MatchAnyGlob matches POSIX paths with support for `**` recursive globs.
func MatchAnyGlob(globs []string, relPath string) bool {
	p := filepath.ToSlash(relPath)
	for _, g := range globs {
		if matchGlob(filepath.ToSlash(g), p) {
			return true
		}
	}
	return false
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
