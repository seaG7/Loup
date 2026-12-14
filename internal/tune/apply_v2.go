package tune

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/pelletier/go-toml/v2"

	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
	"github.com/seaG7/Loup/internal/rules"
)

// ApplyProposal safely executes automatable proposals (`add_co_change`, `add_boundary`,
// `prune_dead_rule` in tuned.toml, `downgrade_noisy_rule` in tuned.toml).
// NEVER clobbers hand-authored TOML comments or silently deletes human prose from AGENTS.md!
func ApplyProposal(repoRoot string, prop model.TuningProposal) (string, error) {
	switch prop.Kind {
	case "prune_dead_rule":
		if prop.RuleTarget == "" {
			return "", errors.New("prune_dead_rule proposal missing rule_target")
		}
		return mutateTunedRule(repoRoot, prop.RuleTarget, true)
	case "downgrade_noisy_rule":
		if prop.RuleTarget == "" {
			return "", errors.New("downgrade_noisy_rule proposal missing rule_target")
		}
		return mutateTunedRule(repoRoot, prop.RuleTarget, false)
	case "prune_redundant_prose":
		if prop.DiffPatch != "" {
			return "", fmt.Errorf("manual prose removal required (never auto-deletes human text):\n%s", prop.DiffPatch)
		}
		return "", errors.New("manual prose edit required (never auto-deletes human text from AGENTS.md)")
	default:
		return ApplyRuleProposal(repoRoot, prop)
	}
}

// mutateTunedRule modifies ONLY auto-managed `.loup/rules/tuned.toml` (never overwrites hand-authored .toml files!).
func mutateTunedRule(repoRoot, ruleID string, remove bool) (string, error) {
	target := filepath.Join(repoRoot, filepath.FromSlash(rules.RulesDir), "tuned.toml")
	raw, err := os.ReadFile(target)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf("rule %q is not in auto-managed %s (edit its hand-authored rule file manually to preserve comments)", ruleID, target)
		}
		return "", err
	}
	var existing struct {
		Rules []model.RuleSpec `toml:"rules"`
	}
	if err := toml.Unmarshal(raw, &existing); err != nil {
		return target, fmt.Errorf("parse %s: %w", target, err)
	}
	found := false
	kept := make([]model.RuleSpec, 0, len(existing.Rules))
	for _, r := range existing.Rules {
		if r.ID == ruleID {
			found = true
			if remove {
				continue
			}
			r.Severity = model.SevAdvisory
		}
		kept = append(kept, r)
	}
	if !found {
		return "", fmt.Errorf("rule %q lives in a hand-authored file outside tuned.toml — update it manually to preserve comments", ruleID)
	}
	existing.Rules = kept
	out, err := toml.Marshal(existing)
	if err != nil {
		return "", err
	}
	return target, writeFileAtomic(target, out)
}

func writeFileAtomic(target string, data []byte) error {
	dir := filepath.Dir(target)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".loup-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	var lastErr error
	for range 5 {
		if err := os.Rename(tmp, target); err == nil {
			return nil
		} else {
			lastErr = err
			time.Sleep(10 * time.Millisecond)
		}
	}
	_ = os.Remove(tmp)
	return lastErr
}

// inferSharedFoundationBoundaries proposes at most 2 advisory boundary_deny rules protecting
// pure Shared Foundations (`fan-in >= 3`, `fan-out == 0`) not already guarded by an existing rule!
func inferSharedFoundationBoundaries(g *graph.Graph, activeRules []model.RuleSpec) []model.TuningProposal {
	if g == nil {
		return nil
	}
	domains, edges := g.DomainEdges()
	if len(domains) < 4 {
		return nil
	}
	inDeg := make(map[string]int, len(domains))
	outDeg := make(map[string]int, len(domains))
	importers := make(map[string][]string)
	for pair := range edges {
		outDeg[pair[0]]++
		inDeg[pair[1]]++
		importers[pair[1]] = append(importers[pair[1]], pair[0])
	}

	guardedScopes := make(map[string]bool)
	for _, r := range activeRules {
		if r.Kind == model.RuleBoundaryDeny {
			for _, sc := range r.Scope {
				pre := strings.TrimSuffix(strings.TrimSuffix(strings.ReplaceAll(sc, `\`, "/"), "**"), "/")
				guardedScopes[pre] = true
			}
		}
	}

	var foundations []string
	for _, d := range domains {
		if inDeg[d] >= 3 && outDeg[d] == 0 && !guardedScopes[d] && d != "." && d != "root" {
			foundations = append(foundations, d)
		}
	}
	slices.SortFunc(foundations, func(a, b string) int {
		if inDeg[b] != inDeg[a] {
			return inDeg[b] - inDeg[a]
		}
		return strings.Compare(a, b)
	})
	if len(foundations) > 2 {
		foundations = foundations[:2]
	}

	var out []model.TuningProposal
	for _, f := range foundations {
		imps := importers[f]
		slices.Sort(imps)
		denyTargets := make([]string, 0, min(len(imps), 8))
		var validImps []string
		for _, imp := range imps {
			if imp == "." || imp == "root" {
				continue
			}
			validImps = append(validImps, imp)
			denyTargets = append(denyTargets, imp+"/**")
			if len(denyTargets) >= 8 {
				break
			}
		}
		if len(denyTargets) == 0 {
			continue
		}
		id := "boundary-foundation-" + slug(f)
		sampleExt, stdlibImp := inferPrimaryExtAndStdlib(g)
		sampleTarget := validImps[0] + "/x" + sampleExt
		out = append(out, model.TuningProposal{
			ID:         id,
			Kind:       "add_boundary",
			Title:      fmt.Sprintf("Protect shared foundation %q (fan-in=%d, fan-out=0) from upward imports", f, inDeg[f]),
			Applicable: true,
			Evidence: model.Evidence{
				SampleSize:      len(domains),
				RecurrenceCount: inDeg[f],
				WindowDays:      90,
				MetricsSummary:  fmt.Sprintf("%s is imported by %d domains and has 0 outgoing domain dependencies", f, inDeg[f]),
			},
			HumanAction: fmt.Sprintf("Apply advisory boundary_deny rule keeping %s free of upward dependencies.", f),
			RulePatch: &model.RuleSpec{
				ID:          id,
				Description: fmt.Sprintf("Shared foundation %s must not import higher-layer callers", f),
				Kind:        model.RuleBoundaryDeny,
				Scope:       []string{f + "/**"},
				DenyTargets: denyTargets,
				MaxHops:     1,
				Severity:    model.SevAdvisory,
				Message:     fmt.Sprintf("Shared foundation %s must not depend back on higher-layer domains", f),
				Origin:      "analytics:foundation",
				Tests: []model.RuleTestFixture{
					{
						Name:        "blocks_foundation_importing_caller",
						FromFile:    f + "/sample" + sampleExt,
						Imports:     []string{sampleTarget},
						ShouldMatch: true,
					},
					{
						Name:        "allows_foundation_stdlib",
						FromFile:    f + "/sample" + sampleExt,
						Imports:     []string{stdlibImp},
						ShouldMatch: false,
					},
				},
			},
			TargetFiles: []string{f + "/**"},
		})
	}
	return out
}

func inferPrimaryExtAndStdlib(g *graph.Graph) (ext, stdlib string) {
	if g == nil {
		return ".go", "fmt"
	}
	counts := make(map[string]int)
	for _, n := range g.Nodes {
		if n.Kind != model.NodeFile || n.File == "" {
			continue
		}
		e := strings.ToLower(filepath.Ext(n.File))
		switch e {
		case ".go", ".ts", ".tsx", ".js", ".jsx", ".py", ".rs":
			counts[e]++
		}
	}
	bestExt := ".go"
	bestCnt := 0
	for e, c := range counts {
		if c > bestCnt || (c == bestCnt && e < bestExt) {
			bestCnt = c
			bestExt = e
		}
	}
	switch bestExt {
	case ".ts", ".tsx", ".js", ".jsx":
		return ".ts", "node:path"
	case ".py":
		return ".py", "os"
	case ".rs":
		return ".rs", "std::fmt"
	default:
		return ".go", "fmt"
	}
}

func ruleMatchesZeroFiles(r model.RuleSpec, workingFiles []string) bool {
	if len(r.Scope) == 0 {
		return false
	}
	for _, wf := range workingFiles {
		if rules.MatchAnyGlob(r.Scope, wf) {
			return false
		}
	}
	return true
}

// ruleMatchesZeroFilesInRoot checks static top-level scope prefixes against repoRoot when workingFiles isn't preloaded.
func ruleMatchesZeroFilesInRoot(r model.RuleSpec, repoRoot string) bool {
	if len(r.Scope) == 0 || repoRoot == "" {
		return false
	}
	for _, sc := range r.Scope {
		clean := strings.TrimPrefix(strings.ReplaceAll(strings.TrimSpace(sc), `\`, "/"), "./")
		prefix := strings.TrimSuffix(strings.TrimSuffix(clean, "**"), "/")
		if prefix == "" || strings.ContainsAny(prefix, "*?[") {
			return false
		}
		if _, err := os.Stat(filepath.Join(repoRoot, filepath.FromSlash(prefix))); err == nil {
			return false
		}
	}
	return true
}

func buildSectionDeleteDiff(docName, content string, startLine, endLine int) string {
	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	if startLine < 1 || startLine > len(lines) {
		return ""
	}
	end := min(endLine, len(lines))
	var b strings.Builder
	fmt.Fprintf(&b, "--- a/%s\n+++ b/%s\n@@ -%d,%d +%d,0 @@\n", docName, docName, startLine, end-startLine+1, startLine)
	for i := startLine - 1; i < end && i < startLine+15; i++ {
		fmt.Fprintf(&b, "-%s\n", lines[i])
	}
	if end-startLine+1 > 16 {
		fmt.Fprintf(&b, "-... (+%d more lines)\n", end-startLine+1-16)
	}
	return b.String()
}
