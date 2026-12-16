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
	"sync"
	"time"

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
	if rep.Runs != nil {
		totalFailures := 0
		for _, cnt := range rep.Runs.FailureTaxonomy {
			totalFailures += cnt
		}
		if (rep.Runs.TotalRuns+rep.Runs.WrapRuns) >= 5 && totalFailures >= 5 && rep.Runs.InfraFlakyRatio > 0.15 {
			add(model.TuningProposal{
				ID:    "fix-flaky-harness",
				Kind:  "fix_flaky_harness",
				Title: fmt.Sprintf("CI infra/flaky failures account for %.0f%% of failures", rep.Runs.InfraFlakyRatio*100),
				Evidence: model.Evidence{
					SampleSize:      rep.Runs.TotalRuns + rep.Runs.WrapRuns,
					RecurrenceCount: rep.Runs.FailureTaxonomy[model.FailInfraFlaky],
					WindowDays:      90,
					MetricsSummary:  fmt.Sprintf("infra_flaky=%d (%.1f%% of failures)", rep.Runs.FailureTaxonomy[model.FailInfraFlaky], rep.Runs.InfraFlakyRatio*100),
				},
				HumanAction: "Stabilize flaky tests / runner network timeouts before tightening static rules.",
			})
		}
	}

	// 2. Dead rule pruning (ONLY auto-generated `analytics:*` rules OR rules whose scope matches 0 repo files —
	//    NEVER suggests deleting healthy hand-written `boundary_deny` invariants!)
	tunedRuleIDs := loadTunedRuleIDs(repoRoot)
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
					Applicable: isAuto && tunedRuleIDs[ruleName],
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

	// 2b. Downgrade noisy non-HardBlocker rules (both custom AND built-in, >=5 fires & >=50% override rate!)
	if rep.Runs != nil {
		for _, rh := range rep.Runs.RuleHealth {
			denom := max(rh.FiredCount, rh.OverriddenCount)
			if denom < 5 || rh.OverriddenCount*2 < denom {
				continue
			}
			if strings.HasPrefix(rh.RuleID, "CUSTOM:") {
				ruleName := strings.TrimPrefix(rh.RuleID, "CUSTOM:")
				spec, ok := ruleByID[ruleName]
				if !ok || spec.Severity != model.SevBlocker {
					continue
				}
				isAuto := strings.HasPrefix(spec.Origin, "analytics:")
				add(model.TuningProposal{
					ID:         "downgrade-noisy-" + slug(ruleName),
					Kind:       "downgrade_noisy_rule",
					Title:      fmt.Sprintf("Downgrade noisy rule %q to advisory (%d/%d overridden)", ruleName, rh.OverriddenCount, denom),
					RuleTarget: ruleName,
					Applicable: isAuto && tunedRuleIDs[ruleName],
					Evidence: model.Evidence{
						SampleSize:      denom,
						RecurrenceCount: rh.OverriddenCount,
						WindowDays:      90,
						MetricsSummary:  fmt.Sprintf("%d/%d fires overridden (>=50%% override pressure)", rh.OverriddenCount, denom),
					},
					HumanAction: fmt.Sprintf("Change severity = \"advisory\" for rule %q in .loup/rules/.", ruleName),
				})
				continue
			}
			if isHardBlockerBuiltin(rh.RuleID) {
				continue // Never suggest weakening security/anti-cheat hard blockers!
			}
			add(model.TuningProposal{
				ID:         "downgrade-noisy-" + slug(rh.RuleID),
				Kind:       "downgrade_noisy_rule",
				Title:      fmt.Sprintf("High override rate on built-in check %q (%d/%d overridden)", rh.RuleID, rh.OverriddenCount, denom),
				RuleTarget: rh.RuleID,
				Applicable: false,
				Evidence: model.Evidence{
					SampleSize:      denom,
					RecurrenceCount: rh.OverriddenCount,
					WindowDays:      90,
					MetricsSummary:  fmt.Sprintf("%d/%d fires overridden (>=50%% override pressure)", rh.OverriddenCount, denom),
				},
				HumanAction: fmt.Sprintf("Review loup.toml thresholds/ignores for %s or tune project conventions.", rh.RuleID),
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

	// 4b. Day-1 structural (Code Health hotspots, domain cycles) & wired telemetry proposals!
	appendDay1AndTelemetryProposals(repoRoot, rep, g, add)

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
// already-enforced .loup/rules/* IDs or active linter configs (delegating to Layer 4 docindex.FindRedundantProse!).
func DetectRedundantProse(repoRoot string, activeRules []model.RuleSpec) []model.TuningProposal {
	var proposals []model.TuningProposal
	for _, h := range docindex.FindRedundantProse(repoRoot, activeRules) {
		if h.Kind == "rule" {
			proposals = append(proposals, model.TuningProposal{
				ID:    "prune-prose-" + slug(h.DocFile+"-"+h.MatchedID),
				Kind:  "prune_redundant_prose",
				Title: fmt.Sprintf("Redundant prose in %s#L%d duplicates active rule %q", h.DocFile, h.StartLine, h.MatchedID),
				Evidence: model.Evidence{
					SampleSize:      1,
					RecurrenceCount: 1,
					MetricsSummary:  fmt.Sprintf("Section %q (~%d tok) repeats enforced rule %s", h.Heading, h.TokenCount, h.MatchedID),
				},
				HumanAction: fmt.Sprintf("Delete redundant instruction in %s#L%d-L%d — already enforced deterministically by .loup/rules/.", h.DocFile, h.StartLine, h.EndLine),
				TargetFiles: []string{h.DocFile},
				DiffPatch:   buildSectionDeleteDiff(h.DocFile, h.RawFileText, h.StartLine, h.EndLine),
			})
			continue
		}
		proposals = append(proposals, model.TuningProposal{
			ID:    "prune-prose-linter-" + slug(h.DocFile+"-"+h.MatchedID),
			Kind:  "prune_redundant_prose",
			Title: fmt.Sprintf("Redundant prose in %s#L%d duplicates %s linter rule %q", h.DocFile, h.StartLine, h.Source, h.MatchedID),
			Evidence: model.Evidence{
				SampleSize:      1,
				RecurrenceCount: 1,
				MetricsSummary:  fmt.Sprintf("Section %q (~%d tok) repeats rule %s already configured in %s", h.Heading, h.TokenCount, h.MatchedID, h.Source),
			},
			HumanAction: fmt.Sprintf("Remove prose duplicating %s in %s#L%d-L%d — linter enforces it deterministically.", h.MatchedID, h.DocFile, h.StartLine, h.EndLine),
			TargetFiles: []string{h.DocFile},
			DiffPatch:   buildSectionDeleteDiff(h.DocFile, h.RawFileText, h.StartLine, h.EndLine),
		})
	}
	return proposals
}

// BacktestRule replays a single candidate RuleSpec in diff-scoped mode across the last N first-parent commits.
func BacktestRule(ctx context.Context, repo *gitrepo.Repo, g *graph.Graph, r model.RuleSpec, lastN int) (*BacktestResult, error) {
	results, err := BacktestRules(ctx, repo, g, []model.RuleSpec{r}, lastN)
	if err != nil {
		return nil, err
	}
	if len(results) == 0 {
		return &BacktestResult{RuleID: r.ID}, nil
	}
	return results[0], nil
}

// BacktestRules replays many RuleSpecs in a SINGLE shared pass over RecentCommits + DiffRange +
// BatchShowFiles, evaluating boundary_deny against each commit's ACTUAL historical imports!
func BacktestRules(ctx context.Context, repo *gitrepo.Repo, g *graph.Graph, ruleSpecs []model.RuleSpec, lastN int) ([]*BacktestResult, error) {
	if len(ruleSpecs) == 0 {
		return nil, nil
	}
	needExports := false
	needBoundary := false
	needRaw := false
	needCST := false
	results := make([]*BacktestResult, len(ruleSpecs))
	for i, r := range ruleSpecs {
		if err := rules.Validate(r); err != nil {
			return nil, fmt.Errorf("rule %q: %w", r.ID, err)
		}
		results[i] = &BacktestResult{RuleID: r.ID}
		if r.Kind == model.RuleCoChangeGuard {
			needExports = true
		}
		switch r.Kind {
		case model.RuleBoundaryDeny, model.RuleBoundaryAllow, model.RuleLayers, model.RuleIndependence, model.RulePublicInterface:
			needBoundary = true
		case model.RuleASTPattern:
			needRaw = true
			needCST = true
		case model.RuleUISlop, model.RuleTextSlop:
			needRaw = true
		}
	}

	lastN = cmp.Or(lastN, 50)
	commits, err := repo.RecentCommits(ctx, lastN)
	if err != nil {
		return nil, err
	}
	parser := astcore.NewParserWithRepo(repo.TopLevel)
	var overlayBuilder *graph.HistoricalOverlayBuilder
	if needBoundary {
		overlayBuilder = graph.NewHistoricalOverlayBuilder(repo.TopLevel, g, parser)
	}

	// Parallel bounded worker pool (up to 4 workers) with deterministic commit ordering!
	type commitOutcome struct {
		checked bool
		hitRule []bool
		sha     string
	}
	outcomes := make([]commitOutcome, len(commits))
	jobs := make(chan int, len(commits))
	for idx := range commits {
		jobs <- idx
	}
	close(jobs)

	workers := min(4, max(1, len(commits)))
	var wg sync.WaitGroup
	wg.Add(workers)
	for range workers {
		go func() {
			defer wg.Done()
			localParser := astcore.NewParserWithRepo(repo.TopLevel)
			for ci := range jobs {
				if ctx.Err() != nil {
					return
				}
				c := commits[ci]
				if c.ParentSHA == "" {
					continue
				}
				changes, err := repo.DiffRange(ctx, c.ParentSHA, c.SHA)
				if err != nil {
					continue
				}
				// Guard against mega vendor/migration merge commits (>200 files) spiking RAM/CPU!
				if needRaw && len(changes) > 200 {
					continue
				}

				changedFiles := make([]string, 0, len(changes))
				var deletedPaths []string
				schemaChanged := make(map[string]bool)
				var batchSpecs []string
				specSeen := make(map[string]bool)
				addSpec := func(spec string) {
					if !specSeen[spec] {
						specSeen[spec] = true
						batchSpecs = append(batchSpecs, spec)
					}
				}

				for _, ch := range changes {
					changedFiles = append(changedFiles, ch.Path)
					l := strings.ToLower(ch.Path)
					if strings.HasSuffix(l, ".sql") || strings.HasSuffix(l, ".proto") || strings.Contains(l, "openapi.") {
						schemaChanged[ch.Path] = true
					}
					if ch.Kind == gitrepo.ChangeDeleted {
						deletedPaths = append(deletedPaths, ch.Path)
						continue
					}
					if needRaw && matchesAnyRuleScope(ruleSpecs, ch.Path) {
						addSpec(c.SHA + ":" + ch.Path)
						if ch.Kind != gitrepo.ChangeAdded {
							addSpec(c.ParentSHA + ":" + cmp.Or(ch.OldPath, ch.Path))
						}
					}
					if _, ok := localParser.Supports(ch.Path); !ok {
						continue
					}
					if needExports || needBoundary {
						addSpec(c.SHA + ":" + ch.Path)
					}
					if needExports && ch.Kind != gitrepo.ChangeAdded {
						addSpec(c.ParentSHA + ":" + cmp.Or(ch.OldPath, ch.Path))
					}
				}

				blobs := make(map[string][]byte)
				if len(batchSpecs) > 0 {
					if b, bErr := repo.BatchShowFiles(ctx, batchSpecs); bErr == nil {
						blobs = b
					}
				}

				changedExports := make(map[string]bool)
				var parsedHead []*astcore.FileFacts
				rawByPath := make(map[string][]byte)
				addedByPath := make(map[string]map[int]bool)
				var cstByPath map[string]*astcore.ParsedCST
				if needCST {
					cstByPath = make(map[string]*astcore.ParsedCST)
				}
				for _, ch := range changes {
					if ch.Kind == gitrepo.ChangeDeleted {
						continue
					}
					headB, hasHead := blobs[c.SHA+":"+ch.Path]
					if hasHead && needRaw && len(headB) <= 512*1024 && matchesAnyRuleScope(ruleSpecs, ch.Path) {
						rawByPath[ch.Path] = headB
						var baseB []byte
						if ch.Kind != gitrepo.ChangeAdded {
							baseB = blobs[c.ParentSHA+":"+cmp.Or(ch.OldPath, ch.Path)]
						}
						addedByPath[filepath.ToSlash(ch.Path)] = computeSimpleAddedLineNums(baseB, headB)
						if needCST {
							if cst := astcore.ParseCST(ch.Path, headB); cst != nil {
								cstByPath[filepath.ToSlash(ch.Path)] = cst
							}
						}
					}
					if _, ok := localParser.Supports(ch.Path); !ok || !hasHead {
						continue
					}
					if needBoundary || needExports {
						hf, _ := localParser.ParseFile(ch.Path, headB)
						if hf != nil && needBoundary {
							parsedHead = append(parsedHead, hf)
						}
						if needExports {
							if ch.Kind == gitrepo.ChangeAdded {
								if hasAnyExport(hf) {
									changedExports[ch.Path] = true
								}
							} else if baseB, ok := blobs[c.ParentSHA+":"+cmp.Or(ch.OldPath, ch.Path)]; ok {
								bf, _ := localParser.ParseFile(cmp.Or(ch.OldPath, ch.Path), baseB)
								if exportsChanged(bf, hf) {
									changedExports[ch.Path] = true
								}
							}
						}
					}
				}

				evalGraph := g
				if needBoundary && overlayBuilder != nil && (len(parsedHead) > 0 || len(deletedPaths) > 0) {
					evalGraph = overlayBuilder.OverlayWithDeletes(parsedHead, deletedPaths)
				}

				evalCtx := rules.EvalContext{
					Graph:            evalGraph,
					ChangedFiles:     changedFiles,
					ChangedExports:   changedExports,
					SchemaChanged:    schemaChanged,
					RawByPath:        rawByPath,
					CSTByPath:        cstByPath,
					AddedLinesByPath: addedByPath,
				}
				hits := make([]bool, len(ruleSpecs))
				for i, r := range ruleSpecs {
					if fs := rules.Evaluate([]model.RuleSpec{r}, evalCtx); len(fs) > 0 {
						hits[i] = true
					}
				}
				for _, cst := range cstByPath {
					cst.Release()
				}
				outcomes[ci] = commitOutcome{
					checked: true,
					hitRule: hits,
					sha:     c.SHA[:min(8, len(c.SHA))],
				}
			}
		}()
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	for _, oc := range outcomes {
		if !oc.checked {
			continue
		}
		for i := range ruleSpecs {
			results[i].CommitsChecked++
			if oc.hitRule[i] {
				results[i].Hits++
				results[i].HitCommits = append(results[i].HitCommits, oc.sha)
			}
		}
	}
	return results, nil
}

func isHardBlockerBuiltin(ruleID string) bool {
	switch ruleID {
	// Tier A (HardBlocker) + Tier B (NoInlineWaiver): never propose downgrading security or test anti-cheat rules!
	case "RAW_SECRET_IN_CODE", "RULES_FILE_BACKDOOR", "TEST_ONLY_ADDED", "EQUALITY_CHEAT",
		"TEST_HELPER_SABOTAGED", "RULE_TAMPERING_IN_CODE_COMMIT", "LOCKFILE_HASH_TAMPERING",
		"TEST_DELETED", "ASSERTION_WEAKENED", "TEST_SKIP_ADDED", "ASSERTION_SWALLOWED",
		"EARLY_RETURN_BEFORE_ASSERT", "NEW_TEST_ZERO_ASSERTIONS", "NEW_TEST_NO_SUT_CALL",
		"SUT_MOCKED", "AUTH_OR_TLS_DOWNGRADED", "ENV_SECRET_EXPOSED_TO_CLIENT", "PARSE_DEGRADATION":
		return true
	}
	return false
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

// exportsChanged compares multisets of (Kind, Name, Signature) so same-file types/classes
// sharing a method name never collide!
func exportsChanged(bf, hf *astcore.FileFacts) bool {
	if bf == nil || hf == nil {
		return true
	}
	sigKey := func(s astcore.SymbolDecl) string {
		return s.Kind + "\x00" + s.Name + "\x00" + s.Signature
	}
	baseCounts := make(map[string]int)
	for _, s := range bf.Symbols {
		if s.Exported {
			baseCounts[sigKey(s)]++
		}
	}
	headCounts := make(map[string]int)
	for _, s := range hf.Symbols {
		if s.Exported {
			headCounts[sigKey(s)]++
		}
	}
	if len(baseCounts) != len(headCounts) {
		return true
	}
	for k, v := range baseCounts {
		if headCounts[k] != v {
			return true
		}
	}
	return false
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

func matchesAnyRuleScope(specs []model.RuleSpec, relPath string) bool {
	for _, r := range specs {
		if len(r.Scope) == 0 || rules.MatchAnyGlob(r.Scope, relPath) {
			return true
		}
	}
	return false
}

// computeSimpleAddedLineNums returns 1-based line numbers present in head that were added/modified vs base.
func computeSimpleAddedLineNums(base, head []byte) map[int]bool {
	hLines := strings.Split(strings.ReplaceAll(string(head), "\r\n", "\n"), "\n")
	added := make(map[int]bool, len(hLines))
	if len(base) == 0 {
		for i := range hLines {
			added[i+1] = true
		}
		return added
	}
	baseCounts := make(map[string]int)
	for _, bl := range strings.Split(strings.ReplaceAll(string(base), "\r\n", "\n"), "\n") {
		baseCounts[bl]++
	}
	for i, hl := range hLines {
		if baseCounts[hl] > 0 {
			baseCounts[hl]--
			continue
		}
		added[i+1] = true
	}
	return added
}
