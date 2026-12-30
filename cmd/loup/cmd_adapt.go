package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/seaG7/Loup/internal/analytics"
	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/model"
	"github.com/seaG7/Loup/internal/rules"
	"github.com/seaG7/Loup/internal/setup"
	"github.com/seaG7/Loup/internal/verify"
)

// Type aliases preserve CLI test compatibility while keeping adaptation logic in Layer-6 `internal/analytics`.
type (
	AdaptRecommendation = analytics.AdaptRecommendation
	AdaptReport         = analytics.AdaptReport
)

func runStatsAdapt(ctx context.Context, repo *gitrepo.Repo, cfg config.Config, apply bool, format string, traceCutoff time.Time) int {
	now := time.Now().UTC()
	runsDir := sharedRunsDir(repo)
	events, err := loadRepoRunEvents(repo)
	if err != nil {
		fmt.Fprintf(os.Stderr, "loup stats --adapt: %v\n", err)
		return model.ExitRuntimeError
	}
	if !traceCutoff.IsZero() {
		events = analytics.FilterEventsSince(events, traceCutoff)
	}
	activeRules, _ := rules.LoadDir(repo.TopLevel)
	customIDs := make([]string, 0, len(activeRules))
	existingRuleIDs := make(map[string]bool, len(activeRules))
	existingCoChange := make(map[string]bool)
	for _, r := range activeRules {
		customIDs = append(customIDs, r.ID)
		existingRuleIDs[r.ID] = true
		if r.Kind == model.RuleCoChangeGuard {
			for _, w := range r.Scope {
				for _, req := range r.Target {
					existingCoChange[filepath.ToSlash(w)+"->"+filepath.ToSlash(req)] = true
					existingCoChange[filepath.ToSlash(req)+"->"+filepath.ToSlash(w)] = true
				}
			}
		}
	}
	runM := analytics.AggregateRuns(events, customIDs, now)
	var trace analytics.HookTraceSummary
	if !traceCutoff.IsZero() {
		trace = analytics.LoadHookTrace(runsDir, traceCutoff)
	} else {
		trace = analytics.LoadHookTraceRolling(runsDir, 14, 200)
	}
	trackedFiles, _ := repo.ListIndexFiles(ctx)
	largeRepo := len(trackedFiles) >= 5000 || isLargeGitIndex(repo)
	stopBudgetMs := analytics.DefaultStopP95BudgetMs(runtime.GOOS, largeRepo)
	gain := analytics.BuildGainSummaryWithAgg(events, trace, nil, runM, 0, stopBudgetMs)

	alreadyDemoted := make(map[string]bool)
	for _, id := range analytics.LoadDemotedAdvisoryRules(runsDir) {
		alreadyDemoted[id] = true
	}

	hasFsmonitorGap := false
	if largeRepo && (runtime.GOOS == "windows" || runtime.GOOS == "darwin") {
		for _, it := range setup.RunDoctorWithTrackedCount(repo.TopLevel, cfg, nil, len(trackedFiles)) {
			if it.Check == "git_fsmonitor" && it.Status == "GAP" {
				hasFsmonitorGap = true
				break
			}
		}
	}

	// Fast cached hidden co-change mining (ComputeHiddenCoChangesCached — ZERO full-repo AST LSH clone scan!).
	var coChangeCandidates []analytics.CoChangeAdaptCandidate
	var approvedSpecsByID = make(map[string]model.RuleSpec)
	parser := astcore.NewParserWithRepo(repo.TopLevel)
	_, g, _ := indexRepoWithOpts(ctx, repo, parser, indexOpts{SkipJITWarm: true, SkipSave: true})
	headSHA, _ := repo.HeadSHA(ctx)
	if pairs, _, _, cErr := analytics.ComputeHiddenCoChangesCached(ctx, repo.TopLevel, repo.CacheDir(), headSHA, g, analytics.DefaultCoChangeOptions()); cErr == nil && len(pairs) > 0 {
		var candSpecs []model.RuleSpec
		var candPairs []analytics.CoChangePair
		batchIDs := make(map[string]bool)
		for _, cc := range pairs {
			if cc.ConditionalP < 0.70 || cc.Lift < 2.0 || cc.SharedCommits < 4 {
				continue
			}
			fa := filepath.ToSlash(cc.FileA)
			fb := filepath.ToSlash(cc.FileB)
			if existingCoChange[fa+"->"+fb] || !isEligibleAutoCoChangeFile(fa) || !isEligibleAutoCoChangeFile(fb) {
				continue
			}
			id := makeUniqueCoChangeRuleID(fa, fb)
			if existingRuleIDs[id] || batchIDs[id] {
				continue
			}
			batchIDs[id] = true
			candSpecs = append(candSpecs, model.RuleSpec{
				ID:           id,
				Description:  fmt.Sprintf("Auto-discovered co-change guard for %s and %s", fa, fb),
				Kind:         model.RuleCoChangeGuard,
				Severity:     model.SevAdvisory,
				AdvisoryOnly: true,
				Trigger:      "exported_signature",
				Message:      fmt.Sprintf("Historically %s and %s change together (P=%.0f%%, lift=%.1fx, n=%d); verify both stay in sync.", fa, fb, cc.ConditionalP*100, cc.Lift, cc.SharedCommits),
				Scope:        []string{fa},
				Target:       []string{fb},
			})
			candPairs = append(candPairs, cc)
			if len(candSpecs) >= 5 {
				break
			}
		}
		if len(candSpecs) > 0 {
			if btRes, bErr := verify.BacktestRules(ctx, repo, g, candSpecs, 50); bErr == nil {
				for i, bt := range btRes {
					if bt == nil || bt.CommitsChecked < 10 {
						continue
					}
					noisePct := float64(bt.Hits) * 100 / float64(bt.CommitsChecked)
					if bt.Hits*20 >= bt.CommitsChecked { // Strict <5% noise gate
						continue
					}
					sp := candSpecs[i]
					approvedSpecsByID[sp.ID] = sp
					coChangeCandidates = append(coChangeCandidates, analytics.CoChangeAdaptCandidate{
						Spec:            sp,
						Pair:            candPairs[i],
						BacktestHits:    bt.Hits,
						BacktestCommits: bt.CommitsChecked,
						NoiseRatePct:    noisePct,
						Snippet:         renderCoChangeRuleTOML(sp),
					})
				}
			}
		}
	}

	rep := analytics.BuildAdaptRecommendations(analytics.AdaptInput{
		RunsDir:            runsDir,
		GOOS:               runtime.GOOS,
		TrackedFiles:       len(trackedFiles),
		LargeRepo:          largeRepo,
		HasFsmonitorGap:    hasFsmonitorGap,
		StopBudgetMs:       stopBudgetMs,
		RunMetrics:         runM,
		Gain:               gain,
		Trace:              trace,
		AlreadyDemoted:     alreadyDemoted,
		CoChangeCandidates: coChangeCandidates,
	})
	if apply {
		rep.Mode = "applied"
		applyAdaptRecommendations(ctx, repo, runsDir, runM, approvedSpecsByID, &rep, now)
	}

	if format == "json" {
		if err := writeJSON(rep); err != nil {
			return model.ExitRuntimeError
		}
		return model.ExitOK
	}
	fmt.Print(rep.FormatCLI())
	return model.ExitOK
}

func applyAdaptRecommendations(
	ctx context.Context,
	repo *gitrepo.Repo,
	runsDir string,
	runM *analytics.RunMetrics,
	approvedSpecsByID map[string]model.RuleSpec,
	rep *AdaptReport,
	now time.Time,
) {
	needDemote := false
	var coChangeIdxs []int
	var coChangeSpecs []model.RuleSpec
	for i := range rep.Recommendations {
		rec := &rep.Recommendations[i]
		if !rec.SafeAutoApply {
			continue
		}
		switch rec.Kind {
		case "demote_noisy_advisory":
			needDemote = true
		case "co_change_guard":
			if sp, ok := approvedSpecsByID[rec.ID]; ok {
				coChangeIdxs = append(coChangeIdxs, i)
				coChangeSpecs = append(coChangeSpecs, sp)
			}
		}
	}
	var demoteErr error
	if needDemote && runM != nil {
		_, demoteErr = analytics.SyncDemotedAdvisories(runsDir, runM.RuleHealth, now)
	}
	for i := range rep.Recommendations {
		rec := &rep.Recommendations[i]
		if !rec.SafeAutoApply {
			continue
		}
		switch rec.Kind {
		case "demote_noisy_advisory":
			if demoteErr != nil {
				rec.SkippedReason = demoteErr.Error()
				rep.SkippedCount++
			} else {
				rec.Applied = true
				rep.AppliedCount++
			}
		case "enable_fsmonitor":
			if err := gitrepo.NewCommand(ctx, repo.TopLevel, "config", "core.fsmonitor", "true").Run(); err != nil {
				rec.SkippedReason = err.Error()
				rep.SkippedCount++
			} else {
				rec.Applied = true
				rep.AppliedCount++
			}
		}
	}
	if len(coChangeSpecs) > 0 {
		if dirtyReason := checkWorkingTreeCleanForRuleWrite(ctx, repo); dirtyReason != "" {
			for _, idx := range coChangeIdxs {
				rep.Recommendations[idx].SkippedReason = dirtyReason
				rep.SkippedCount++
			}
		} else if writtenIDs, wErr := appendAutoCoChangeRules(repo.TopLevel, coChangeSpecs); wErr != nil {
			for _, idx := range coChangeIdxs {
				rep.Recommendations[idx].SkippedReason = wErr.Error()
				rep.SkippedCount++
			}
		} else {
			for _, idx := range coChangeIdxs {
				if writtenIDs[rep.Recommendations[idx].ID] {
					rep.Recommendations[idx].Applied = true
					rep.AppliedCount++
				} else {
					rep.Recommendations[idx].SkippedReason = "rule ID already present in .loup/rules/cochange-auto.toml"
					rep.SkippedCount++
				}
			}
		}
	}
}

func isEligibleAutoCoChangeFile(rel string) bool {
	if rel == "" || astcore.IsTestFile(rel) || isNonCodeDocOrConfigPath(rel) {
		return false
	}
	if strings.ContainsAny(rel, "*?[]{}") || strings.HasPrefix(rel, "!") {
		return false
	}
	if config.ClassifyFileRole(rel) != config.RoleFirstParty || config.IsVendoredPath(rel) {
		return false
	}
	return true
}

func makeUniqueCoChangeRuleID(fa, fb string) string {
	sum := sha256.Sum256([]byte(fa + "\x00" + fb))
	return "auto-cochange-" + sanitizeRuleSlug(filepath.Base(fa)+"-"+filepath.Base(fb)) + "-" + hex.EncodeToString(sum[:3])
}

func sanitizeRuleSlug(s string) string {
	var b strings.Builder
	prevDash := false
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			prevDash = false
		} else if !prevDash && b.Len() > 0 {
			b.WriteByte('-')
			prevDash = true
		}
		if b.Len() >= 48 {
			break
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		return "pair"
	}
	return out
}

func renderCoChangeRuleTOML(sp model.RuleSpec) string {
	return fmt.Sprintf(`[[rules]]
id = %q
description = %q
kind = "co_change_guard"
severity = "advisory"
advisory_only = true
trigger = %q
scope = [%q]
target = [%q]
message = %q
`, sp.ID, sp.Description, sp.Trigger, sp.Scope[0], sp.Target[0], sp.Message)
}

func checkWorkingTreeCleanForRuleWrite(ctx context.Context, repo *gitrepo.Repo) string {
	changes, err := repo.DiffWorkingTree(ctx, "HEAD")
	if err != nil {
		return fmt.Sprintf("unable to verify clean working tree (%v) — refusing `.loup/rules/` write", err)
	}
	for _, ch := range changes {
		if !verify.IsPolicyFile(ch.Path) {
			return fmt.Sprintf("working tree has uncommitted code/test edit (%s) — commit or stash first to avoid RULE_TAMPERING_IN_CODE_COMMIT", ch.Path)
		}
	}
	if staged, sErr := repo.DiffStaged(ctx, "HEAD"); sErr == nil {
		for _, ch := range staged {
			if !verify.IsPolicyFile(ch.Path) {
				return fmt.Sprintf("git index has staged code/test edit (%s) — commit or unstage first to avoid RULE_TAMPERING_IN_CODE_COMMIT", ch.Path)
			}
		}
	}
	return ""
}

func appendAutoCoChangeRules(repoRoot string, specs []model.RuleSpec) (map[string]bool, error) {
	dst := filepath.Join(repoRoot, ".loup", "rules", "cochange-auto.toml")
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return nil, err
	}
	existing := ""
	if raw, err := os.ReadFile(dst); err == nil {
		existing = string(raw)
	}
	var b strings.Builder
	if strings.TrimSpace(existing) == "" {
		b.WriteString("# Auto-generated advisory co-change guards verified by `loup stats --adapt --apply` (<5% backtest noise).\n")
	} else {
		b.WriteString(strings.TrimRight(existing, "\n") + "\n")
	}
	written := make(map[string]bool, len(specs))
	for _, sp := range specs {
		if written[sp.ID] || strings.Contains(existing, fmt.Sprintf("id = %q", sp.ID)) {
			continue
		}
		b.WriteByte('\n')
		b.WriteString(renderCoChangeRuleTOML(sp))
		written[sp.ID] = true
	}
	if len(written) == 0 {
		return written, nil
	}
	return written, model.AtomicWriteFile(dst, []byte(b.String()), 0o644)
}
