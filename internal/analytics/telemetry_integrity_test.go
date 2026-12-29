package analytics

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
)

func TestP0_ScrubCmdTargetAndSecretRedaction(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC()
	err := AppendRunEvent(dir, model.CommitRunEvent{
		Timestamp: now,
		Branch:    "feat/Users/alice/work",
		Source:    "wrap",
		CmdClass:  "pytest /home/bob/proj/tests/test_auth.py",
		CmdTarget: `curl -H "Authorization: Bearer supersecrettoken123" --api-key=sk-1234567890abcdef1234 postgres://admin:hunter2@db.local:5432/app C:\Users\carol\app`,
		Passed:    true,
	})
	if err != nil {
		t.Fatalf("AppendRunEvent: %v", err)
	}
	evs, err := LoadRunEvents(dir)
	if err != nil || len(evs) != 1 {
		t.Fatalf("LoadRunEvents: len=%d err=%v", len(evs), err)
	}
	got := evs[0]
	for _, secret := range []string{"alice", "bob", "carol", "supersecrettoken123", "sk-1234567890abcdef1234", "hunter2"} {
		if strings.Contains(got.Branch+got.CmdClass+got.CmdTarget, secret) {
			t.Fatalf("leaked PII/secret %q into runs.jsonl: %+v", secret, got)
		}
	}
}

func TestP0_OverriddenAndAdvisoryRuleHealthNeverDead(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	old := now.AddDate(0, 0, -100)
	events := []model.CommitRunEvent{
		{Timestamp: old, Branch: "main", CommitSHA: "c0", Source: "check", Passed: true},
		// Overridden blocker (counts in both FindingsByRule & OverridesByRule) + advisory custom rule
		{
			Timestamp:        now.Add(-time.Hour),
			Branch:           "main",
			CommitSHA:        "c1",
			Source:           "check",
			Passed:           true,
			FindingsByRule:   map[string]int{"CUSTOM:noisy-rule": 5},
			OverridesByRule:  map[string]int{"CUSTOM:noisy-rule": 5},
			AdvisoriesByRule: map[string]int{"CUSTOM:tuned-adv": 3},
		},
	}
	m := AggregateRuns(events, []string{"noisy-rule", "tuned-adv"}, now)
	if m.TotalIntegrityBlocks != 5 {
		t.Fatalf("advisories must NOT inflate TotalIntegrityBlocks; want 5, got %d", m.TotalIntegrityBlocks)
	}
	byID := make(map[string]RuleHealth)
	for _, rh := range m.RuleHealth {
		byID[rh.RuleID] = rh
	}
	if rh := byID["CUSTOM:noisy-rule"]; rh.FiredCount != 5 || rh.OverriddenCount != 5 || rh.DeadFor90Days {
		t.Fatalf("overridden rule health broken: %+v", rh)
	}
	if rh := byID["CUSTOM:tuned-adv"]; rh.FiredCount != 3 || rh.DeadFor90Days {
		t.Fatalf("advisory rule health broken (would falsely prune!): %+v", rh)
	}
}

func TestP0_HonestNetTokenBalanceNoLegacyPhantomSavings(t *testing.T) {
	now := time.Now().UTC()
	events := []model.CommitRunEvent{
		// Short wrapped command whose banner expanded output -> TokensSavedEst=0, TokensInjectedEst=15
		{Timestamp: now, Source: "wrap", CmdClass: "go test", DigestRawLines: 20, DigestOutLines: 2, TokensSavedEst: 0, TokensInjectedEst: 15, Passed: true},
		// Real savings from `loup test`
		{Timestamp: now, Source: "test", CmdClass: "test:go test", DigestRawLines: 120, DigestOutLines: 1, TokensSavedEst: 400, Passed: true},
	}
	sum := BuildGainSummary(events)
	if sum.TokensSaved != 400 || sum.TokensInjected != 15 || sum.NetTokenDelta != 385 {
		t.Fatalf("phantom *12 savings leaked or expansion missed: %+v", sum)
	}
	m := AggregateRuns(events, nil, now)
	if m.TotalTokensSaved != 400 || m.TokensInjected != 15 || m.NetTokenDelta != 385 || m.WrapRuns != 2 {
		t.Fatalf("AggregateRuns token balance or WrapRuns mismatch: %+v", m)
	}
}

func TestP0_Digest1ShotFixRateSurvivesInterleavedCommandsAndRequiresPass(t *testing.T) {
	t0 := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	events := []model.CommitRunEvent{
		// 1. `go test ./pkg` FAILS with 2 failures
		{Timestamp: t0, Branch: "feat", CommitSHA: "sha1", Source: "wrap", CmdClass: "go test", CmdTarget: "go test ./pkg", Passed: false, DigestRawLines: 80, FailureClasses: map[model.FailureClass]int{model.FailTestAssertion: 2}},
		// 2. Interleaved `git diff` PASS MUST NOT clobber `go test ./pkg`!
		{Timestamp: t0.Add(5 * time.Second), Branch: "feat", CommitSHA: "sha1", Source: "wrap", CmdClass: "git diff", CmdTarget: "git diff", Passed: true, DigestRawLines: 40},
		// 3. Re-run `go test ./pkg` still FAILS (1 failure left) -> MUST NOT count as 1-Shot Fixed!
		{Timestamp: t0.Add(10 * time.Second), Branch: "feat", CommitSHA: "sha1", Source: "wrap", CmdClass: "go test", CmdTarget: "go test ./pkg", Passed: false, DigestRawLines: 60, FailureClasses: map[model.FailureClass]int{model.FailTestAssertion: 1}},
		// 4. Re-run `go test ./pkg` PASS -> counts as 1-Shot Fixed!
		{Timestamp: t0.Add(20 * time.Second), Branch: "feat", CommitSHA: "sha1", Source: "wrap", CmdClass: "go test", CmdTarget: "go test ./pkg", Passed: true, DigestRawLines: 50},
	}
	m := AggregateRuns(events, nil, t0.Add(time.Minute))
	if m.DigestRuns != 2 || m.Digest1ShotFixed != 1 || m.Digest1ShotFixRate != 0.5 {
		t.Fatalf("expected DigestRuns=2 Fixed=1 (0.50), got %d/%d (%.2f)", m.Digest1ShotFixed, m.DigestRuns, m.Digest1ShotFixRate)
	}
}

func TestP0_HookTraceSubMillisecondAndPerPhasePercentilesAndDaysWindow(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC()
	AppendHookTrace(dir, "pre", "antigravity", "noop", 400)     // 0.4ms (<1ms!)
	AppendHookTrace(dir, "pre", "antigravity", "autowrap", 900) // 0.9ms
	AppendHookTrace(dir, "pre", "claude", "jit", 3500)          // 3.5ms
	AppendHookTrace(dir, "stop", "claude", "block", 42000)      // 42ms
	AppendHookTrace(dir, "session-start", "claude", "restore", 2000)

	trace := LoadHookTrace(dir, time.Time{})
	if trace.TotalCalls != 5 || trace.NoOpCalls != 1 || trace.AutoWraps != 1 || trace.Restores != 1 {
		t.Fatalf("unexpected hook trace summary: %+v", trace)
	}
	if len(trace.ByPhase) != 3 || trace.ByPhase[0].Phase != "pre" || trace.ByPhase[0].Calls != 3 || trace.ByPhase[0].P50Us != 900 || trace.ByPhase[0].P50Ms != 1 {
		t.Fatalf("expected sub-ms pre p50=900us (ceil 1ms) across 3 calls, got %+v", trace.ByPhase)
	}

	oldEv := model.CommitRunEvent{Timestamp: now.AddDate(0, 0, -20), Source: "wrap", CmdClass: "go test", TokensSavedEst: 9000, Passed: true}
	newEv := model.CommitRunEvent{Timestamp: now.Add(-time.Hour), Source: "test", CmdClass: "test:go test", TokensSavedEst: 500, Passed: true}
	filtered := FilterEventsByDays([]model.CommitRunEvent{oldEv, newEv}, 7, now)
	if len(filtered) != 1 || filtered[0].TokensSavedEst != 500 {
		t.Fatalf("FilterEventsByDays(7) failed: %+v", filtered)
	}
	gain := BuildGainSummaryWithTrace(filtered, trace, 7)
	cli := FormatGainSummaryCLI(gain)
	if !strings.Contains(cli, "[last 7d]") || !strings.Contains(cli, "Hook Activity:") || !strings.Contains(cli, "autowrap=1") || !strings.Contains(cli, "restores=1") {
		t.Fatalf("FormatGainSummaryCLI missing window or hook trace details:\n%s", cli)
	}
}

func TestP0_CompactionByteCapPrevents4MiBCliff(t *testing.T) {
	dir := t.TempDir()
	runsPath := filepath.Join(dir, RunsFileName)
	now := time.Now().UTC()
	var b strings.Builder
	pad := strings.Repeat("x", 600)
	// Write 8,000 recent 90d lines (~5.6 MiB > 4 MiB trigger) -> compaction MUST shrink <= 3.1 MiB!
	for i := range 8000 {
		b.WriteString(`{"v":1,"ts":"` + now.Add(-time.Duration(8000-i)*time.Second).Format(time.RFC3339) + `","branch":"main","sha":"abc","passed":true,"src":"wrap","cmd_class":"` + pad[:180] + `","cmd_target":"` + pad[:240] + `"}` + "\n")
	}
	if err := os.WriteFile(runsPath, []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	compactRunsJSONLAt(dir, runsPath, 2000, now)
	info, err := os.Stat(runsPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Size() > 3*1024*1024+4096 {
		t.Fatalf("compacted runs.jsonl still exceeds 3 MiB cap (%d bytes) -> would trigger infinite compaction cliff!", info.Size())
	}
}

func TestP1_DirtyTreeFirstGreenDedupAndHookBlockFixCredit(t *testing.T) {
	t0 := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	events := []model.CommitRunEvent{
		// 1. Hook catches TEST_SKIP_ADDED
		{Timestamp: t0, Branch: "main", CommitSHA: "c1", Source: "hook", Passed: false, HookBlocked: 1, FindingsByRule: map[string]int{"TEST_SKIP_ADDED": 1}},
		// 2. Developer fixes it and runs `loup check` 4 times on the exact same dirty passing tree (LinesChanged=15)
		{Timestamp: t0.Add(1 * time.Minute), Branch: "main", CommitSHA: "c1", Source: "check", Passed: true, LinesChanged: 15, BlastRadiusNodes: 2},
		{Timestamp: t0.Add(2 * time.Minute), Branch: "main", CommitSHA: "c1", Source: "check", Passed: true, LinesChanged: 15, BlastRadiusNodes: 2},
		{Timestamp: t0.Add(3 * time.Minute), Branch: "main", CommitSHA: "c1", Source: "check", Passed: true, LinesChanged: 15, BlastRadiusNodes: 2},
		{Timestamp: t0.Add(4 * time.Minute), Branch: "main", CommitSHA: "c1", Source: "check", Passed: true, LinesChanged: 15, BlastRadiusNodes: 2},
	}
	m := AggregateRuns(events, nil, t0.Add(time.Hour))
	if m.TotalRuns != 1 || m.TotalSessions != 1 {
		t.Fatalf("duplicate dirty-tree PASS checks inflated TotalRuns/TotalSessions: runs=%d sessions=%d", m.TotalRuns, m.TotalSessions)
	}
	foundFixed := false
	for _, rh := range m.RuleHealth {
		if rh.RuleID == "TEST_SKIP_ADDED" && rh.FixedInNextCommit == 1 {
			foundFixed = true
		}
	}
	if !foundFixed {
		t.Fatalf("hook-blocked rule did not receive FixedInNextCommit credit after clean check: %+v", m.RuleHealth)
	}
}

func TestP2_CoChangeSkipsTypeImportsAndDeletedFiles(t *testing.T) {
	files := []*astcore.FileFacts{
		{Path: "src/types.ts", Lang: astcore.LangTypeScript},
		{
			Path: "src/consumer.ts",
			Lang: astcore.LangTypeScript,
			Imports: []astcore.ImportSpec{
				{Target: "./types", TypeOnly: true},
			},
		},
	}
	g := graph.Build("", files)
	if !hasDirectImportEdge(g, "src/consumer.ts", "src/types.ts") {
		t.Fatalf("hasDirectImportEdge missed EdgeTypeImports!")
	}
	commits := []Changeset{
		{Author: "dev", Files: []string{"src/consumer.ts", "src/types.ts", "src/deleted_old.ts"}},
		{Author: "dev", Files: []string{"src/consumer.ts", "src/types.ts", "src/deleted_old.ts"}},
		{Author: "dev", Files: []string{"src/consumer.ts", "src/types.ts", "src/deleted_old.ts"}},
		{Author: "dev", Files: []string{"src/consumer.ts", "src/types.ts", "src/deleted_old.ts"}},
		{Author: "dev", Files: []string{"src/other.ts"}},
		{Author: "dev", Files: []string{"src/other2.ts"}},
		{Author: "dev", Files: []string{"src/other3.ts"}},
		{Author: "dev", Files: []string{"src/other4.ts"}},
	}
	opts := DefaultCoChangeOptions()
	opts.MinHistoryCommits = 5
	opts.MinSharedCommits = 3
	opts.MinFileRevisions = 3
	pairs, _, _ := MineHiddenCoChanges(commits, g, opts)
	if len(pairs) != 0 {
		t.Fatalf("expected 0 hidden co-change pairs (EdgeTypeImports + deleted file must be filtered), got %+v", pairs)
	}
}

func TestHookWallTimeAndHonestROIVerdict(t *testing.T) {
	dir := t.TempDir()
	for range 6 {
		AppendHookTrace(dir, "pre", "claude", "noop", 12000) // 12ms each -> 72ms total
	}
	trace := LoadHookTrace(dir, time.Time{})
	if trace.TotalCalls != 6 || trace.TotalWallUs != 72000 {
		t.Fatalf("expected 6 calls & 72000us total wall time, got calls=%d wallUs=%d", trace.TotalCalls, trace.TotalWallUs)
	}

	// 1. Net negative tokens with >=5 hooks -> OVERHEAD WARNING
	neg := BuildGainSummaryWithTrace([]model.CommitRunEvent{
		{Source: "hook", TokensInjectedEst: 900},
	}, trace, 7)
	if neg.HookTotalWallMs != 72 || !strings.Contains(neg.ROIVerdict, "OVERHEAD WARNING") {
		t.Fatalf("expected wall=72ms & OVERHEAD WARNING, got wall=%dms verdict=%q", neg.HookTotalWallMs, neg.ROIVerdict)
	}
	cli := FormatGainSummaryCLI(neg)
	if !strings.Contains(cli, "ROI Verdict:") || !strings.Contains(cli, "wall=72ms") {
		t.Fatalf("expected ROI Verdict & wall time in CLI output:\n%s", cli)
	}
	md := FormatGainSummaryMarkdown(neg)
	if !strings.Contains(md, "**ROI Verdict**") || !strings.Contains(md, "72ms") {
		t.Fatalf("expected ROI Verdict & wall time in Markdown output:\n%s", md)
	}

	// 2. Multi-turn JIT overhead exceeding compression savings with 0 catches -> OVERHEAD WARNING
	warnMT := BuildGainSummaryWithTrace([]model.CommitRunEvent{
		{Source: "wrap", CmdClass: "test:go", TokensSavedEst: 2500, DigestRawLines: 200, DigestOutLines: 10},
		{Source: "hook", TokensInjectedEst: 300},
	}, trace, 7)
	if !strings.Contains(warnMT.ROIVerdict, "OVERHEAD WARNING") {
		t.Fatalf("expected OVERHEAD WARNING when JITMultiTurnCostEst (3000) > NetCompressionTokens (2500) with 0 catches, got %q", warnMT.ROIVerdict)
	}

	// 3. Net positive tokens exceeding multi-turn JIT cost -> NET POSITIVE
	pos := BuildGainSummaryWithTrace([]model.CommitRunEvent{
		{Source: "wrap", CmdClass: "test:go", TokensSavedEst: 5000, DigestRawLines: 200, DigestOutLines: 10},
		{Source: "hook", TokensInjectedEst: 300},
	}, trace, 7)
	if pos.ROIVerdict != "NET POSITIVE" {
		t.Fatalf("expected NET POSITIVE verdict, got %q", pos.ROIVerdict)
	}
}
