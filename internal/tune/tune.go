package tune

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/pelletier/go-toml/v2"

	"github.com/seaG7/Loup/internal/analytics"
	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/docindex"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
	"github.com/seaG7/Loup/internal/rules"
)

const TuningStateFile = ".loup/tuning-state.toml"

// DismissedEntry tracks a proposal intentionally declined by the team (with TTL).
type DismissedEntry struct {
	ID        string    `toml:"id"`
	Reason    string    `toml:"reason"`
	ExpiresAt time.Time `toml:"expires_at"`
}

// State persists dismissed proposal IDs in .loup/tuning-state.toml.
type State struct {
	Dismissed []DismissedEntry `toml:"dismissed"`
}

// BacktestResult reports historical noise rate of a candidate rule across the last N commits.
type BacktestResult struct {
	RuleID         string   `json:"rule_id"`
	CommitsChecked int      `json:"commits_checked"`
	Hits           int      `json:"hits"`
	HitCommits     []string `json:"hit_commits,omitzero"`
}

// LoadState loads .loup/tuning-state.toml if present. Returns an error on malformed TOML (fail-closed!).
func LoadState(repoRoot string) (State, error) {
	raw, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(TuningStateFile)))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return State{}, nil
		}
		return State{}, err
	}
	var s State
	if err := toml.Unmarshal(raw, &s); err != nil {
		return State{}, fmt.Errorf("parse %s: %w", TuningStateFile, err)
	}
	return s, nil
}

// Dismiss records a proposal ID with reason and TTL (default 90 days), refusing to overwrite corrupted state.
func Dismiss(repoRoot, id, reason string, ttlDays int) error {
	ttlDays = cmp.Or(ttlDays, 90)
	s, err := LoadState(repoRoot)
	if err != nil {
		return err
	}
	exp := time.Now().UTC().Add(time.Duration(ttlDays) * 24 * time.Hour)
	updated := false
	for i := range s.Dismissed {
		if s.Dismissed[i].ID == id {
			s.Dismissed[i].Reason = reason
			s.Dismissed[i].ExpiresAt = exp
			updated = true
			break
		}
	}
	if !updated {
		s.Dismissed = append(s.Dismissed, DismissedEntry{ID: id, Reason: reason, ExpiresAt: exp})
	}
	raw, err := toml.Marshal(s)
	if err != nil {
		return err
	}
	p := filepath.Join(repoRoot, filepath.FromSlash(TuningStateFile))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	return writeFileAtomic(p, raw)
}

// GenerateProposals produces strictly deterministic, non-flaky Zero-Rule Self-Tuning proposals
// improving BOTH the repository and Loup itself (NEVER adds prose rules to AGENTS.md!).
func GenerateProposals(repoRoot string, rep *analytics.FullReport, activeRules []model.RuleSpec, now time.Time) []model.TuningProposal {
	return GenerateProposalsWithGraph(repoRoot, rep, activeRules, nil, nil, now)
}

// GenerateProposalsWithGraph extends GenerateProposals with Shared-Foundation `add_boundary`,
// zero-match-scope `prune_dead_rule`, and `downgrade_noisy_rule` proposals.
func GenerateProposalsWithGraph(repoRoot string, rep *analytics.FullReport, activeRules []model.RuleSpec, g *graph.Graph, workingFiles []string, now time.Time) []model.TuningProposal {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	state, _ := LoadState(repoRoot)
	dismissed := make(map[string]bool)
	for _, d := range state.Dismissed {
		if d.ExpiresAt.After(now) {
			dismissed[d.ID] = true
		}
	}

	var out []model.TuningProposal
	seenID := make(map[string]bool)
	add := func(p model.TuningProposal) {
		if !dismissed[p.ID] && !seenID[p.ID] {
			seenID[p.ID] = true
			out = append(out, p)
		}
	}

	// 1. Flaky CI harness isolation (GEPA-Curator: NEVER generate code rules from infra_flaky!)
	if rep.Runs != nil && rep.Runs.TotalRuns >= 5 && rep.Runs.InfraFlakyRatio > 0.15 {
		add(model.TuningProposal{
			ID:    "fix-flaky-harness",
			Kind:  "fix_flaky_harness",
			Title: fmt.Sprintf("CI infra/flaky failures account for %.0f%% of failures", rep.Runs.InfraFlakyRatio*100),
			Evidence: model.Evidence{
				SampleSize:      rep.Runs.TotalRuns,
				RecurrenceCount: rep.Runs.FailureTaxonomy[model.FailInfraFlaky],
				WindowDays:      90,
				MetricsSummary:  fmt.Sprintf("infra_flaky=%d (%.1f%% of failures)", rep.Runs.FailureTaxonomy[model.FailInfraFlaky], rep.Runs.InfraFlakyRatio*100),
			},
			HumanAction: "Stabilize flaky tests / runner network timeouts before tightening static rules.",
		})
	}

	// 2. Dead rule pruning (ONLY auto-generated `analytics:*` rules OR rules whose scope matches 0 repo files —
	//    NEVER suggests deleting healthy hand-written `boundary_deny` invariants!)
	ruleByID := make(map[string]model.RuleSpec, len(activeRules))
	for _, r := range activeRules {
		ruleByID[r.ID] = r
	}
	if rep.Runs != nil && rep.Runs.TotalRuns >= 20 {
		for _, rh := range rep.Runs.RuleHealth {
			if strings.HasPrefix(rh.RuleID, "CUSTOM:") && rh.DeadFor90Days {
				ruleName := strings.TrimPrefix(rh.RuleID, "CUSTOM:")
				spec, hasSpec := ruleByID[ruleName]
				if !hasSpec {
					continue // Already deleted from .loup/rules/ -> never emit ghost prune proposals!
				}
				isAuto := strings.HasPrefix(spec.Origin, "analytics:")
				matchesZero := false
				if len(workingFiles) > 0 {
					matchesZero = ruleMatchesZeroFiles(spec, workingFiles)
				} else if repoRoot != "" {
					matchesZero = ruleMatchesZeroFilesInRoot(spec, repoRoot)
				}
				if !isAuto && !matchesZero {
					continue // Healthy hand-authored invariant with 0 violations = WORKING AS INTENDED!
				}
				add(model.TuningProposal{
					ID:         "prune-dead-" + slug(ruleName),
					Kind:       "prune_dead_rule",
					Title:      fmt.Sprintf("Remove dead custom rule %q (0 triggers in 90 days)", ruleName),
					RuleTarget: ruleName,
					Applicable: isAuto,
					Evidence: model.Evidence{
						SampleSize:      rep.Runs.TotalRuns,
						RecurrenceCount: 0,
						WindowDays:      90,
						MetricsSummary:  "0 triggers across 90-day window",
					},
					HumanAction: "Delete unused rule from .loup/rules/ to keep verification lean.",
				})
			}
		}
	}

	// 2b. Downgrade noisy non-HardBlocker custom rules (>=5 fires & >=50% override rate!)
	if rep.Runs != nil {
		for _, rh := range rep.Runs.RuleHealth {
			if !strings.HasPrefix(rh.RuleID, "CUSTOM:") || rh.FiredCount < 5 || rh.OverriddenCount*2 < rh.FiredCount {
				continue
			}
			ruleName := strings.TrimPrefix(rh.RuleID, "CUSTOM:")
			spec, ok := ruleByID[ruleName]
			if !ok || spec.Severity != model.SevBlocker {
				continue
			}
			isAuto := strings.HasPrefix(spec.Origin, "analytics:")
			add(model.TuningProposal{
				ID:         "downgrade-noisy-" + slug(ruleName),
				Kind:       "downgrade_noisy_rule",
				Title:      fmt.Sprintf("Downgrade noisy rule %q to advisory (%d/%d overridden)", ruleName, rh.OverriddenCount, rh.FiredCount),
				RuleTarget: ruleName,
				Applicable: isAuto,
				Evidence: model.Evidence{
					SampleSize:      rh.FiredCount,
					RecurrenceCount: rh.OverriddenCount,
					WindowDays:      90,
					MetricsSummary:  fmt.Sprintf("%d/%d fires overridden (>=50%% override pressure)", rh.OverriddenCount, rh.FiredCount),
				},
				HumanAction: fmt.Sprintf("Change severity = \"advisory\" for rule %q in .loup/rules/.", ruleName),
			})
		}
	}

	// 3. Hidden Co-Change Coupling -> contract-aware co_change_guard (CodeScene-filtered!)
	existingCoChange := make(map[[2]string]bool)
	for _, r := range activeRules {
		if r.Kind == model.RuleCoChangeGuard {
			for _, sc := range r.Scope {
				for _, tg := range r.Target {
					existingCoChange[[2]string{sc, tg}] = true
					existingCoChange[[2]string{tg, sc}] = true
				}
			}
		}
	}
	if rep.Entropy != nil && !rep.Entropy.InsufficientHist {
		for _, cc := range rep.Entropy.HiddenCoChanges {
			if existingCoChange[[2]string{cc.FileA, cc.FileB}] {
				continue
			}
			id := "cochange-" + slug(cc.FileA+"-"+cc.FileB)
			add(model.TuningProposal{
				ID:    id,
				Kind:  "add_co_change",
				Title: fmt.Sprintf("Hidden coupling: %s <-> %s (%.0f%% co-change, lift %.1fx)", cc.FileA, cc.FileB, cc.ConditionalP*100, cc.Lift),
				Evidence: model.Evidence{
					SampleSize:      rep.Entropy.CommitsAnalyzed,
					RecurrenceCount: cc.SharedCommits,
					WindowDays:      90,
					MetricsSummary:  fmt.Sprintf("shared=%d/%d commits, P=%.2f, lift=%.2f (no direct import)", cc.SharedCommits, cc.FileACommits, cc.ConditionalP, cc.Lift),
				},
				HumanAction: "Add contract-aware co_change_guard rule or refactor shared contract.",
				RulePatch: &model.RuleSpec{
					ID:          id,
					Description: fmt.Sprintf("Hidden co-change pair (%s <-> %s)", cc.FileA, cc.FileB),
					Kind:        model.RuleCoChangeGuard,
					Scope:       []string{cc.FileA},
					Target:      []string{cc.FileB},
					Trigger:     "exported_signature",
					Severity:    model.SevAdvisory,
					Message:     fmt.Sprintf("%s frequently changed with %s (%d/%d commits) — verify contract sync.", cc.FileA, cc.FileB, cc.SharedCommits, cc.FileACommits),
					Origin:      "analytics:co-change",
					Tests: []model.RuleTestFixture{
						{
							Name:           "triggers_when_partner_untouched",
							ChangedFiles:   []string{cc.FileA},
							ChangedExports: []string{cc.FileA},
							ShouldMatch:    true,
						},
						{
							Name:           "passes_when_partner_updated",
							ChangedFiles:   []string{cc.FileA, cc.FileB},
							ChangedExports: []string{cc.FileA},
							ShouldMatch:    false,
						},
					},
				},
				Applicable:  true,
				TargetFiles: []string{cc.FileA, cc.FileB},
			})
		}
	}

	// 3b. Shared Foundations `add_boundary` protection (max 2 advisory proposals, fan-in >= 3 & 0 outgoing edges!)
	for _, p := range inferSharedFoundationBoundaries(g, activeRules) {
		add(p)
	}

	// 4. Rework Hotspots (14-Day Code Survival >= 30% with meaningful sample)
	if rep.Survival != nil && !rep.Survival.InsufficientHistory {
		for _, m := range rep.Survival.Modules {
			if m.ReworkRate >= 0.30 && m.AddedLines >= 80 && m.CommitsAnalyzed >= 5 {
				add(model.TuningProposal{
					ID:    "rework-" + slug(m.Domain),
					Kind:  "rework_hotspot",
					Title: fmt.Sprintf("High 14-day rework in %s (%.1f%% lines rewritten)", m.Domain, m.ReworkRate*100),
					Evidence: model.Evidence{
						SampleSize:      m.AddedLines,
						RecurrenceCount: m.CommitsAnalyzed,
						WindowDays:      14,
						MetricsSummary:  fmt.Sprintf("%d/%d added lines rewritten within 14d across %d commits", m.RewrittenIn14d, m.AddedLines, m.CommitsAnalyzed),
					},
					HumanAction: "Strengthen contract tests, types, or boundary_deny rules in this domain (do NOT add verbose prose to AGENTS.md).",
				})
			}
		}
	}

	// 5. Prune Redundant Prose in AGENTS.md / CLAUDE.md (fewer rules for AI!)
	if repoRoot != "" {
		for _, p := range DetectRedundantProse(repoRoot, activeRules) {
			add(p)
		}
	}

	slices.SortFunc(out, func(a, b model.TuningProposal) int {
		return cmp.Compare(a.ID, b.ID)
	})
	return out
}

// DetectRedundantProse deterministically finds sections in AGENTS.md/CLAUDE.md that duplicate
// already-enforced .loup/rules/* IDs or active linter configs (100% deterministic, zero NLP!).
func DetectRedundantProse(repoRoot string, activeRules []model.RuleSpec) []model.TuningProposal {
	var proposals []model.TuningProposal
	seenID := make(map[string]bool)
	linterTokens := detectConfiguredLinterTokens(repoRoot)

	for _, docName := range []string{"AGENTS.md", "CLAUDE.md"} {
		raw, err := os.ReadFile(filepath.Join(repoRoot, docName))
		if err != nil {
			continue
		}
		sections := docindex.ParseMarkdown(docName, raw)
		for _, sec := range sections {
			if sec.Kind == model.SectionAutoFact {
				continue
			}
			for _, r := range activeRules {
				if containsIdentifier(sec.Body, r.ID) {
					pid := "prune-prose-" + slug(docName+"-"+r.ID)
					if seenID[pid] {
						continue
					}
					seenID[pid] = true
					proposals = append(proposals, model.TuningProposal{
						ID:    pid,
						Kind:  "prune_redundant_prose",
						Title: fmt.Sprintf("Redundant prose in %s#L%d duplicates active rule %q", docName, sec.StartLine, r.ID),
						Evidence: model.Evidence{
							SampleSize:      1,
							RecurrenceCount: 1,
							MetricsSummary:  fmt.Sprintf("Section %q (~%d tok) repeats enforced rule %s", sec.Heading, sec.TokenCount, r.ID),
						},
						HumanAction: fmt.Sprintf("Delete redundant instruction in %s#L%d-L%d — already enforced deterministically by .loup/rules/.", docName, sec.StartLine, sec.EndLine),
						TargetFiles: []string{docName},
						DiffPatch:   buildSectionDeleteDiff(docName, string(raw), sec.StartLine, sec.EndLine),
					})
				}
			}
			// Also flag verbose sections (>20 tokens) repeating specific enabled linter rule names!
			if sec.TokenCount > 20 {
				for _, lt := range linterTokens {
					if containsIdentifier(sec.Body, lt.rule) {
						pid := "prune-prose-linter-" + slug(docName+"-"+lt.rule)
						if seenID[pid] {
							continue
						}
						seenID[pid] = true
						proposals = append(proposals, model.TuningProposal{
							ID:    pid,
							Kind:  "prune_redundant_prose",
							Title: fmt.Sprintf("Redundant prose in %s#L%d duplicates %s linter rule %q", docName, sec.StartLine, lt.config, lt.rule),
							Evidence: model.Evidence{
								SampleSize:      1,
								RecurrenceCount: 1,
								MetricsSummary:  fmt.Sprintf("Section %q (~%d tok) repeats rule %s already configured in %s", sec.Heading, sec.TokenCount, lt.rule, lt.config),
							},
							HumanAction: fmt.Sprintf("Remove prose duplicating %s in %s#L%d-L%d — linter enforces it deterministically.", lt.rule, docName, sec.StartLine, sec.EndLine),
							TargetFiles: []string{docName},
							DiffPatch:   buildSectionDeleteDiff(docName, string(raw), sec.StartLine, sec.EndLine),
						})
					}
				}
			}
		}
	}
	return proposals
}

type linterRuleToken struct {
	config string
	rule   string
}

func detectConfiguredLinterTokens(repoRoot string) []linterRuleToken {
	type probe struct {
		file   string
		tokens []string
	}
	// Only unambiguous, tool-qualified linter rule IDs (NO generic English words like `unused`, `UP`, `SIM`!)
	probes := []probe{
		{file: ".golangci.yml", tokens: []string{"errcheck", "gosec", "staticcheck", "gocritic", "govet", "ineffassign"}},
		{file: ".golangci.yaml", tokens: []string{"errcheck", "gosec", "staticcheck", "gocritic", "govet", "ineffassign"}},
		{file: "ruff.toml", tokens: []string{"E501", "F401", "B006", "S101", "I001"}},
		{file: "biome.json", tokens: []string{"noExplicitAny", "noUnusedVariables", "noConsoleLog", "useConst"}},
	}
	var out []linterRuleToken
	for _, pr := range probes {
		raw, err := os.ReadFile(filepath.Join(repoRoot, pr.file))
		if err != nil {
			continue
		}
		text := string(raw)
		for _, tok := range pr.tokens {
			if containsIdentifier(text, tok) {
				out = append(out, linterRuleToken{config: pr.file, rule: tok})
			}
		}
	}
	return out
}

// BacktestRule replays a candidate RuleSpec in diff-scoped mode across the last N first-parent commits.
func BacktestRule(ctx context.Context, repo *gitrepo.Repo, g *graph.Graph, r model.RuleSpec, lastN int) (*BacktestResult, error) {
	if err := rules.Validate(r); err != nil {
		return nil, err
	}
	lastN = cmp.Or(lastN, 50)
	commits, err := repo.RecentCommits(ctx, lastN)
	if err != nil {
		return nil, err
	}
	res := &BacktestResult{RuleID: r.ID}
	parser := astcore.NewParser()

	for _, c := range commits {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if c.ParentSHA == "" {
			continue
		}
		changes, err := repo.DiffRange(ctx, c.ParentSHA, c.SHA)
		if err != nil {
			continue
		}
		res.CommitsChecked++
		changedFiles := make([]string, 0, len(changes))
		changedExports := make(map[string]bool)
		schemaChanged := make(map[string]bool)

		for _, ch := range changes {
			changedFiles = append(changedFiles, ch.Path)
			l := strings.ToLower(ch.Path)
			if strings.HasSuffix(l, ".sql") || strings.HasSuffix(l, ".proto") || strings.Contains(l, "openapi.") {
				schemaChanged[ch.Path] = true
			}
			if _, ok := parser.Supports(ch.Path); ok && r.Kind == model.RuleCoChangeGuard {
				if ch.Kind == gitrepo.ChangeAdded {
					if headB, err2 := repo.ShowFile(ctx, c.SHA, ch.Path); err2 == nil {
						if hf, _ := parser.ParseFile(ch.Path, headB); hasAnyExport(hf) {
							changedExports[ch.Path] = true
						}
					}
					continue
				}
				if baseB, err1 := repo.ShowFile(ctx, c.ParentSHA, cmp.Or(ch.OldPath, ch.Path)); err1 == nil {
					if headB, err2 := repo.ShowFile(ctx, c.SHA, ch.Path); err2 == nil {
						bf, _ := parser.ParseFile(ch.Path, baseB)
						hf, _ := parser.ParseFile(ch.Path, headB)
						if exportsChanged(bf, hf) {
							changedExports[ch.Path] = true
						}
					}
				}
			}
		}

		fs := rules.Evaluate([]model.RuleSpec{r}, rules.EvalContext{
			Graph:          g,
			ChangedFiles:   changedFiles,
			ChangedExports: changedExports,
			SchemaChanged:  schemaChanged,
		})
		if len(fs) > 0 {
			res.Hits++
			res.HitCommits = append(res.HitCommits, c.SHA[:min(8, len(c.SHA))])
		}
	}
	return res, nil
}

// ApplyRuleProposal appends a proposal's RulePatch into .loup/rules/tuned.toml after strict validation.
// Fail-closed: refuses to clobber malformed tuned.toml, rejects cross-file duplicate IDs, and requires
// passing embedded fixtures for blocker rules.
func ApplyRuleProposal(repoRoot string, prop model.TuningProposal) (string, error) {
	if prop.RulePatch == nil {
		return "", errors.New("proposal has no automatable RulePatch (manual human action required)")
	}
	if err := rules.Validate(*prop.RulePatch); err != nil {
		return "", err
	}
	if prop.RulePatch.Severity == model.SevBlocker && len(prop.RulePatch.Tests) < 2 {
		return "", fmt.Errorf("blocker rule %q requires at least 2 embedded test fixtures (1 positive, 1 negative)", prop.RulePatch.ID)
	}
	if len(prop.RulePatch.Tests) > 0 {
		if errs := rules.RunFixtures([]model.RuleSpec{*prop.RulePatch}); len(errs) > 0 {
			return "", fmt.Errorf("rule %q failed embedded fixtures: %v", prop.RulePatch.ID, errs[0])
		}
	}

	// Check for duplicate rule IDs across ALL .loup/rules/*.toml files.
	allActive, err := rules.LoadDir(repoRoot)
	if err != nil {
		return "", fmt.Errorf("load existing rules: %w", err)
	}
	for _, r := range allActive {
		if r.ID == prop.RulePatch.ID {
			return "", fmt.Errorf("rule %q already exists in %s", r.ID, rules.RulesDir)
		}
	}

	target := filepath.Join(repoRoot, filepath.FromSlash(rules.RulesDir), "tuned.toml")
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		return "", err
	}
	var existing struct {
		Rules []model.RuleSpec `toml:"rules"`
	}
	if raw, err := os.ReadFile(target); err == nil {
		if uErr := toml.Unmarshal(raw, &existing); uErr != nil {
			return target, fmt.Errorf("parse existing %s: %w", target, uErr)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return target, err
	}
	existing.Rules = append(existing.Rules, *prop.RulePatch)
	out, err := toml.Marshal(existing)
	if err != nil {
		return "", err
	}
	return target, writeFileAtomic(target, out)
}

func hasAnyExport(hf *astcore.FileFacts) bool {
	if hf == nil {
		return false
	}
	for _, s := range hf.Symbols {
		if s.Exported {
			return true
		}
	}
	return false
}

func exportsChanged(bf, hf *astcore.FileFacts) bool {
	if bf == nil || hf == nil {
		return true
	}
	baseExp := make(map[string]string)
	for _, s := range bf.Symbols {
		if s.Exported {
			baseExp[s.Kind+":"+s.Name] = s.Signature
		}
	}
	headExp := make(map[string]string)
	for _, s := range hf.Symbols {
		if s.Exported {
			headExp[s.Kind+":"+s.Name] = s.Signature
		}
	}
	if len(baseExp) != len(headExp) {
		return true
	}
	for k, v := range baseExp {
		if headExp[k] != v {
			return true
		}
	}
	return false
}

// containsIdentifier checks whether needle appears in text on non-identifier boundaries
// (so "auth" does NOT match "author" or "reauth").
func containsIdentifier(text, needle string) bool {
	if needle == "" {
		return false
	}
	isIdentChar := func(r rune) bool {
		return unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' || r == '-'
	}
	start := 0
	for {
		idx := strings.Index(text[start:], needle)
		if idx < 0 {
			return false
		}
		abs := start + idx
		leftOK := abs == 0 || !isIdentChar(rune(text[abs-1]))
		rightPos := abs + len(needle)
		rightOK := rightPos >= len(text) || !isIdentChar(rune(text[rightPos]))
		if leftOK && rightOK {
			return true
		}
		start = abs + len(needle)
	}
}

func slug(s string) string {
	s = strings.ToLower(s)
	var b strings.Builder
	prevDash := false
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			prevDash = false
		} else if !prevDash {
			b.WriteByte('-')
			prevDash = true
		}
	}
	return strings.Trim(b.String(), "-")
}
