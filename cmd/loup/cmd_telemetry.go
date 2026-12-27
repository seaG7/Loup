package main

import (
	"cmp"
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/seaG7/Loup/internal/analytics"
	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/digest"
	"github.com/seaG7/Loup/internal/docindex"
	"github.com/seaG7/Loup/internal/docs"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
	"github.com/seaG7/Loup/internal/verify"
)

// resolveTelemetryBranch resolves the active branch in pure Go (0 git forks!) and falls back to
// CI PR/branch environment variables when running on a detached HEAD in GitHub Actions / GitLab CI.
func resolveTelemetryBranch(repo *gitrepo.Repo) string {
	br := readFastBranchName(repo)
	if br != "" && br != "HEAD" {
		return br
	}
	if ci := cmp.Or(
		strings.TrimSpace(os.Getenv("GITHUB_HEAD_REF")),
		strings.TrimSpace(os.Getenv("GITHUB_REF_NAME")),
		strings.TrimSpace(os.Getenv("CI_COMMIT_REF_NAME")),
		strings.TrimSpace(os.Getenv("BRANCH_NAME")),
	); ci != "" {
		return ci
	}
	return cmp.Or(br, "HEAD")
}

// cmdTelemetryMeta carries optional per-invocation duration, phase timings, budget, and truncation flags.
type cmdTelemetryMeta struct {
	DurationMs   int
	PhaseMs      map[string]int
	BudgetTokens int
	Truncated    bool
}

func mergePhaseMaps(base, extra map[string]int) map[string]int {
	if len(base) == 0 && len(extra) == 0 {
		return nil
	}
	out := make(map[string]int, len(base)+len(extra))
	for k, v := range base {
		if v > 0 {
			out[k] = v
		}
	}
	for k, v := range extra {
		if v > 0 {
			out[k] = v
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// recordVerifyTelemetry records unified, honest verification telemetry across `loup check`, `loup ci`,
// early tampering/fixture blocks, and MCP `loup_verify`:
//   - Counts overridden blockers in BOTH `FindingsByRule` AND `OverridesByRule` so `OverriddenCount <= FiredCount`
//     and noisy rules are never falsely marked Dead>90d!
//   - Tracks advisory triggers in `AdvisoriesByRule` so active advisory/tuned rules update `FiredCount`/`LastFired`
//     without inflating `TotalIntegrityBlocks`!
//   - Preserves pre-fix blockers when `--fix` resolved issues cleanly (so `--fix` never erases `PreCICatches`
//     or fakes a First-Green PASS!).
func recordVerifyTelemetry(
	repo *gitrepo.Repo,
	cfg config.Config,
	src string,
	headSHA string,
	preFixRep *verify.Report,
	finalRep *verify.Report,
	changes []gitrepo.FileChange,
	g *graph.Graph,
	appliedFixes int,
	staleMemCount int,
	logErrors bool,
	metaOpt ...cmdTelemetryMeta,
) {
	if repo == nil || !cfg.Analytics.Enabled || finalRep == nil {
		return
	}
	var meta cmdTelemetryMeta
	if len(metaOpt) > 0 {
		meta = metaOpt[0]
	}
	branch := resolveTelemetryBranch(repo)
	changedPaths := make([]string, 0, len(changes))
	for _, ch := range changes {
		changedPaths = append(changedPaths, ch.Path)
	}
	blastNodes := 0
	if g != nil && len(changedPaths) > 0 {
		blastNodes = len(g.BlastRadius(changedPaths, 1))
	}
	cacheHits, cacheMisses, cacheByKind, indexPhases := consumeLastIndexTelemetry()
	mergedPhases := mergePhaseMaps(indexPhases, meta.PhaseMs)
	buildEvent := func(rep *verify.Report, ts time.Time, fixes int, includeMeta bool) model.CommitRunEvent {
		byRule := make(map[string]int)
		advByRule := make(map[string]int)
		overrides := make(map[string]int)
		failClasses := make(map[model.FailureClass]int)
		extByAdapter := make(map[string]int)
		for _, f := range rep.Findings {
			if f.External && f.OverriddenBy == "" {
				adName := strings.TrimPrefix(f.Category, "tool:")
				if adName == "" {
					adName = "external"
				}
				extByAdapter[adName]++
			}
			if f.OverriddenBy != "" {
				overrides[f.RuleID]++
				if f.Severity == model.SevBlocker {
					byRule[f.RuleID]++
				} else {
					advByRule[f.RuleID]++
				}
				continue
			}
			if f.Severity == model.SevBlocker {
				byRule[f.RuleID]++
				failClasses[model.FailIntegrityBlock]++
			} else {
				advByRule[f.RuleID]++
			}
		}
		locChanged := 0
		for _, n := range rep.NumStatByFile {
			locChanged += n
		}
		ev := model.CommitRunEvent{
			SchemaVersion:             1,
			Timestamp:                 ts,
			Branch:                    branch,
			CommitSHA:                 headSHA,
			Passed:                    rep.ExitCode == model.ExitOK,
			Source:                    src,
			Stage:                     string(rep.Stage),
			FailureClasses:            failClasses,
			FindingsByRule:            byRule,
			AdvisoriesByRule:          advByRule,
			OverridesByRule:           overrides,
			SuppressionPressure:       rep.SuppressionPressure,
			LinesChanged:              locChanged,
			BlastRadiusNodes:          blastNodes,
			AutofixesApplied:          fixes,
			ExternalFindingsByAdapter: extByAdapter,
			MemoryStaleCount:          staleMemCount,
		}
		if includeMeta {
			ev.DurationMs = meta.DurationMs
			ev.PhaseMs = mergedPhases
			ev.CacheHits = cacheHits
			ev.CacheMisses = cacheMisses
			ev.CacheStatsByKind = cacheByKind
		}
		return ev
	}

	now := time.Now().UTC()
	runsDir := sharedRunsDir(repo)
	// When --fix applied edits on a failing pre-fix report, emit the pre-fix failure event first
	// followed by the post-fix verification result (1ms later) so PreCICatches, RuleHealth.FiredCount,
	// FixedInNextCommit, FirstGreenRate, AND AutofixesApplied are ALL 100% honest!
	if appliedFixes > 0 && preFixRep != nil && preFixRep.ExitCode != model.ExitOK {
		_ = analytics.AppendRunEvent(runsDir, buildEvent(preFixRep, now.Add(-time.Millisecond), 0, false))
	}
	if wErr := analytics.AppendRunEvent(runsDir, buildEvent(finalRep, now, appliedFixes, true)); wErr != nil && logErrors {
		fmt.Fprintf(os.Stderr, "loup %s --record: %v\n", src, wErr)
	}
	demotePath := runsDir + "/" + model.DemotedAdvisoriesFileName
	staleDemote := false
	if info, sErr := os.Stat(demotePath); sErr == nil && now.Sub(info.ModTime()) > 24*time.Hour {
		staleDemote = true
	}
	if len(finalRep.Findings) > 0 || staleDemote {
		_, _ = analytics.RefreshDemotedAdvisories(runsDir, now)
	}
}

// recordDigestEventFast writes wrap/test/digest telemetry reusing an already-opened repo/cfg/headSHA/branch
// (0 extra git forks!), redacting secret-bearing command targets, and accounting for expansion overhead honestly!
func recordDigestEventFast(
	ctx context.Context,
	repo *gitrepo.Repo,
	cfg *config.Config,
	headSHA string,
	branch string,
	source, cmdClass, cmdTarget string,
	brief *digest.Brief,
	rawBytes int,
	rendered string,
	logErrors bool,
	loopBroken bool,
	secretBearing bool,
	metaOpt ...cmdTelemetryMeta,
) {
	if repo == nil || cfg == nil {
		var err error
		var loaded config.Config
		repo, loaded, err = openRepoAndConfig(ctx)
		if err != nil {
			return
		}
		cfg = &loaded
	}
	if !cfg.Analytics.Enabled {
		return
	}
	var meta cmdTelemetryMeta
	if len(metaOpt) > 0 {
		meta = metaOpt[0]
	}
	if headSHA == "" {
		if _, sha, err := gitrepo.OpenFast(ctx, repo.TopLevel); err == nil {
			headSHA = sha
		}
	}
	if branch == "" {
		branch = resolveTelemetryBranch(repo)
	}
	if secretBearing {
		cmdTarget = ""
	}
	passed := len(brief.Failures) == 0 && len(brief.ToolFindings) == 0
	outLines := max(1, strings.Count(rendered, "\n"))
	tokensSaved := 0
	tokensInjected := 0
	if rawBytes > len(rendered) {
		tokensSaved = (rawBytes - len(rendered)) / 4
	} else if rawBytes > 0 && len(rendered) > rawBytes {
		tokensInjected = (len(rendered) - rawBytes) / 4
	} else if rawBytes == 0 && strings.Count(strings.TrimRight(rendered, "\n"), "\n") > 0 {
		// Single-line status markers on silent exit-0 ("PASS\n") or silent non-zero exits are NOT wrap inflations.
		tokensInjected = len(rendered) / 4
	}
	loopBreaks := 0
	if loopBroken {
		loopBreaks = 1
	}
	var cacheHits, cacheMisses int
	var cacheByKind map[string]model.CacheKindStat
	var indexPhases map[string]int
	if source == "test" {
		cacheHits, cacheMisses, cacheByKind, indexPhases = consumeLastIndexTelemetry()
	}
	if wErr := analytics.AppendRunEvent(sharedRunsDir(repo), model.CommitRunEvent{
		SchemaVersion:     1,
		Timestamp:         time.Now().UTC(),
		Branch:            branch,
		CommitSHA:         headSHA,
		Source:            source,
		CmdClass:          cmdClass,
		CmdTarget:         cmdTarget,
		Passed:            passed,
		LoopBreaks:        loopBreaks,
		FailureClasses:    brief.FailureClasses,
		DigestRawLines:    max(brief.RawLines, 1),
		DigestOutLines:    outLines,
		TokensSavedEst:    tokensSaved,
		TokensInjectedEst: tokensInjected,
		DurationMs:        meta.DurationMs,
		PhaseMs:           mergePhaseMaps(indexPhases, meta.PhaseMs),
		CacheHits:         cacheHits,
		CacheMisses:       cacheMisses,
		CacheStatsByKind:  cacheByKind,
		BudgetTokens:      meta.BudgetTokens,
		Truncated:         meta.Truncated,
	}); wErr != nil && logErrors {
		fmt.Fprintf(os.Stderr, "loup %s: record telemetry: %v\n", source, wErr)
	}
}

// recordContextStatsSavings records honest token savings for `loup ctx` (file/dir, --task, --diff, concept)
// and MCP `loup_context` strictly from the exact files actually selected and skeletonized by ContextSliceMulti!
func recordContextStatsSavings(runsDir, branch, headSHA, source, cmdClass string, stats docs.ContextStats, rendered string, metaOpt ...cmdTelemetryMeta) {
	if runsDir == "" || len(rendered) == 0 || stats.SelectedRawBytes <= 0 {
		return
	}
	var meta cmdTelemetryMeta
	if len(metaOpt) > 0 {
		meta = metaOpt[0]
	}
	cacheHits, cacheMisses, cacheByKind, indexPhases := consumeLastIndexTelemetry()
	rawTok := stats.SelectedRawBytes / 4
	outTok := max(1, (len(rendered)+3)/4)
	saved := max(0, rawTok-outTok)
	_ = analytics.AppendRunEvent(runsDir, model.CommitRunEvent{
		SchemaVersion:    1,
		Timestamp:        time.Now().UTC(),
		Branch:           branch,
		CommitSHA:        headSHA,
		Source:           source,
		CmdClass:         cmdClass,
		Passed:           true,
		DigestRawLines:   stats.SelectedRawLines,
		DigestOutLines:   max(1, strings.Count(rendered, "\n")),
		TokensSavedEst:   saved,
		DurationMs:       meta.DurationMs,
		PhaseMs:          mergePhaseMaps(indexPhases, meta.PhaseMs),
		CacheHits:        cacheHits,
		CacheMisses:      cacheMisses,
		CacheStatsByKind: cacheByKind,
		BudgetTokens:     meta.BudgetTokens,
		Truncated:        meta.Truncated,
	})
}

func countStaleMemories(repoRoot string, files []*astcore.FileFacts) int {
	recs := docindex.LoadMemoryRecords(repoRoot)
	if len(recs) == 0 || len(files) == 0 {
		return 0
	}
	byPath := buildFilesByPathMap(files)
	stale := 0
	for _, r := range recs {
		if r.Status == "superseded" || r.Status == "decayed" {
			continue
		}
		if isStale, _ := docindex.MemoryAnchorDriftStatusWithRaw(r, byPath, diskRawLookup(repoRoot)); isStale {
			stale++
		}
	}
	return stale
}
