package analytics

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/seaG7/Loup/internal/model"
)

func TestSinglePass14DaySurvivalCoordinateShiftRenameAndDelete(t *testing.T) {
	t0 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	commits := []hunkCommit{
		{
			sha: "c1", author: "dev", ts: t0, fileCnt: 1,
			files: map[string][]lineChange{
				"internal/billing/pay.go": {{oldStart: 0, oldCnt: 0, newStart: 1, newCnt: 10}},
			},
		},
		// Day 1: Insert 20 lines ABOVE line 1 -> shifts original birth [1..10] to [21..30]!
		{
			sha: "c2", author: "dev", ts: t0.Add(24 * time.Hour), fileCnt: 1,
			files: map[string][]lineChange{
				"internal/billing/pay.go": {{oldStart: 0, oldCnt: 0, newStart: 1, newCnt: 20}},
			},
		},
		// Day 3: Rename file + rewrite 5 of the shifted lines [21..25] -> MUST still count as 14d rework!
		{
			sha: "c3", author: "dev", ts: t0.Add(3 * 24 * time.Hour), fileCnt: 1,
			renames: map[string]string{"internal/billing/checkout.go": "internal/billing/pay.go"},
			files: map[string][]lineChange{
				"internal/billing/checkout.go": {{oldStart: 21, oldCnt: 5, newStart: 21, newCnt: 5}},
			},
		},
		// Day 30: Rewrite lines outside 14d window -> MUST NOT count as 14d rework!
		{
			sha: "c4", author: "dev", ts: t0.Add(30 * 24 * time.Hour), fileCnt: 1,
			files: map[string][]lineChange{
				"internal/billing/checkout.go": {{oldStart: 1, oldCnt: 4, newStart: 1, newCnt: 4}},
			},
		},
	}

	rep := EvaluateSurvivalFromCommits(commits, 0, 104)
	if len(rep.Modules) != 1 || rep.Modules[0].RewrittenIn14d != 5 {
		t.Fatalf("expected 5 rewritten lines within 14d (after +20 shift & rename), got %+v", rep.Modules)
	}
}

func TestParseSinglePassLogDeletedFilesAndHeaderProtection(t *testing.T) {
	raw := strings.Join([]string{
		"LOUP_COMMIT\x1fdeadbeef\x1f2026-12-01T10:00:00Z\x1fdev",
		"diff --git a/a.go b/a.go",
		"--- a/a.go",
		"+++ b/a.go",
		"@@ -1,2 +1,3 @@",
		"+++ b/spoofed.go", // body line starting with `+++ b/` MUST NOT hijack curFile!
		"diff --git a/dead.go b/dead.go",
		"deleted file mode 100644",
		"--- a/dead.go",
		"+++ /dev/null",
		"@@ -1,5 +0,0 @@",
		"-line",
	}, "\n")

	commits, err := parseSinglePassLog([]byte(raw))
	if err != nil {
		t.Fatalf("parseSinglePassLog: %v", err)
	}
	if len(commits) != 1 {
		t.Fatalf("expected 1 commit, got %d", len(commits))
	}
	c := commits[0]
	if _, spoofed := c.files["spoofed.go"]; spoofed {
		t.Fatalf("diff body line hijacked curFile: %+v", c.files)
	}
	if len(c.files["dead.go"]) != 1 || c.files["dead.go"][0].oldCnt != 5 {
		t.Fatalf("deleted file hunk not attributed to dead.go: %+v", c.files)
	}
}

func TestRunsSelfAuditPIIScrubbingAnd90DayRuleHealth(t *testing.T) {
	t0 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	_ = AppendRunEvent(dir, model.CommitRunEvent{
		Timestamp:      t0,
		Branch:         "feat/C:/Users/alice/secret",
		CommitSHA:      "aaa1111",
		Passed:         false,
		FindingsByRule: map[string]int{"TEST_DELETED": 1},
		FailureClasses: map[model.FailureClass]int{model.FailTestAssertion: 1},
		DigestRawLines: 800,
		DigestOutLines: 25,
	})
	// Same-SHA retry MUST NOT count as Digest1ShotFixed!
	_ = AppendRunEvent(dir, model.CommitRunEvent{
		Timestamp: t0.Add(2 * time.Minute),
		Branch:    "feat/C:/Users/alice/secret",
		CommitSHA: "aaa1111",
		Passed:    true,
	})
	// Next commit with real fix
	_ = AppendRunEvent(dir, model.CommitRunEvent{
		Timestamp:      t0.Add(5 * time.Minute),
		Branch:         "feat/C:/Users/alice/secret",
		CommitSHA:      "bbb2222",
		Passed:         false,
		FindingsByRule: map[string]int{"TEST_DELETED": 1},
		FailureClasses: map[model.FailureClass]int{model.FailTestAssertion: 1},
		DigestRawLines: 800,
	})
	_ = AppendRunEvent(dir, model.CommitRunEvent{
		Timestamp: t0.Add(10 * time.Minute),
		Branch:    "feat/C:/Users/alice/secret",
		CommitSHA: "ccc3333",
		Passed:    true,
	})

	loaded, err := LoadRunEvents(dir)
	if err != nil || len(loaded) != 4 {
		t.Fatalf("LoadRunEvents failed: len=%d err=%v", len(loaded), err)
	}
	if loaded[0].Branch != "feat/<home>/secret" {
		t.Errorf("forward-slash Windows PII path was not scrubbed: %q", loaded[0].Branch)
	}

	// Only 10 minutes of history -> brand-new custom rule MUST NOT be marked DeadFor90Days!
	m := AggregateRuns(loaded, []string{"brand-new-rule"}, t0.Add(time.Hour))
	if m.DigestRuns != 1 || m.Digest1ShotFixed != 1 || m.Digest1ShotFixRate != 1.0 {
		t.Errorf("expected DigestRuns=1 Fixed=1 (excluding same-SHA retry), got %d/%d", m.Digest1ShotFixed, m.DigestRuns)
	}
	for _, rh := range m.RuleHealth {
		if rh.RuleID == "CUSTOM:brand-new-rule" && rh.DeadFor90Days {
			t.Errorf("brand-new rule with <90d history was falsely marked DeadFor90Days!")
		}
	}

	// Verify XSS-safe dashboard rendering with single quotes in Proposal ID!
	rep := &FullReport{
		RepoName: "demo",
		Proposals: []model.TuningProposal{{
			ID:         "bad'id\"alert(1)",
			Kind:       "test",
			Title:      "Test <script>",
			Applicable: true,
		}},
	}
	p, err := rep.WriteHTMLDashboard(dir)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(filepath.Clean(p))
	if strings.Contains(string(raw), "onclick=\"copyCmd('") {
		t.Errorf("unsafe JS inline string literal detected in dashboard.html")
	}
	if !strings.Contains(string(raw), `onclick="copyCmd(this.dataset.cmd)"`) {
		t.Errorf("expected data-cmd safe handler in dashboard.html")
	}
}

func TestWave5SourcePartitionedMetricsAndROI(t *testing.T) {
	t0 := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	events := []model.CommitRunEvent{
		// Fail on commit 1
		{Timestamp: t0, Branch: "main", CommitSHA: "c1", Source: "check", Passed: false, FailureClasses: map[model.FailureClass]int{model.FailTestAssertion: 1}},
		// Snapshot & hook & wrap events in between MUST NOT break the fail streak or inflate FirstGreenRate!
		{Timestamp: t0.Add(time.Minute), Branch: "main", CommitSHA: "c1", Source: "snapshot", Passed: true},
		{Timestamp: t0.Add(2 * time.Minute), Branch: "main", CommitSHA: "c1", Source: "hook", Passed: false, HookBlocked: 2, FindingsByRule: map[string]int{"TEST_SKIP_ADDED": 1}},
		{Timestamp: t0.Add(3 * time.Minute), Branch: "main", CommitSHA: "c1", Source: "wrap", Passed: true, DigestRawLines: 500, DigestOutLines: 1, TokensSavedEst: 4200},
		{Timestamp: t0.Add(4 * time.Minute), Branch: "main", CommitSHA: "c1", Source: "digest", Passed: false, DigestRawLines: 300, DigestOutLines: 20, TokensSavedEst: 1800},
		// Green on commit 2 (after 1 fail cycle)
		{Timestamp: t0.Add(5 * time.Minute), Branch: "main", CommitSHA: "c2", Source: "ci", Passed: true},
		// First-try green on commit 3
		{Timestamp: t0.Add(10 * time.Minute), Branch: "main", CommitSHA: "c3", Source: "check", Passed: true},
	}

	m := AggregateRuns(events, nil, t0.Add(time.Hour))
	if m.TotalRuns != 3 {
		t.Fatalf("expected 3 check/ci runs (excluding snapshot/hook/wrap/digest), got total=%d", m.TotalRuns)
	}
	// FirstGreenRate: 1 first-try green (c3) out of 2 green resolutions (c2 after fail, c3 clean) = 0.5
	if m.FirstGreenRate != 0.5 {
		t.Fatalf("expected FirstGreenRate=0.5 (snapshot/wrap must not inflate!), got %.2f", m.FirstGreenRate)
	}
	if m.AvgFailToGreenCycles != 0.5 {
		t.Fatalf("expected AvgFailToGreenCycles=0.5 ((1+0)/2), got %.2f", m.AvgFailToGreenCycles)
	}
	if m.PreCICatches != 3 {
		t.Fatalf("expected PreCICatches=3 (2 hook blocks + 1 local check fail), got %d", m.PreCICatches)
	}
	if m.TotalTokensSaved != 6000 {
		t.Fatalf("expected TotalTokensSaved=6000, got %d", m.TotalTokensSaved)
	}

	rep := &FullReport{RepoName: "demo", Runs: m}
	cli := rep.FormatCLI()
	if !strings.Contains(cli, "~6000") || !strings.Contains(cli, "Pre-CI Catches: 3") {
		t.Fatalf("FormatCLI missing ROI metrics:\n%s", cli)
	}
	md := rep.RenderMarkdown()
	if !strings.Contains(md, "~6000") || !strings.Contains(md, "Pre-CI blocker catches") && !strings.Contains(md, "Pre-CI Blocker Catches") {
		t.Fatalf("RenderMarkdown missing ROI metrics:\n%s", md)
	}

	// Red-Team regression: passing `wrap` on commit C2 after failing `check` on C1 MUST NOT credit RuleHealth.FixedInNextCommit!
	crossEvents := []model.CommitRunEvent{
		{Timestamp: t0, Branch: "feat", CommitSHA: "c1", Source: "check", Passed: false, FindingsByRule: map[string]int{"BOUNDARY_DENY": 1}},
		{Timestamp: t0.Add(time.Minute), Branch: "feat", CommitSHA: "c2", Source: "wrap", Passed: true, TokensSavedEst: 900},
	}
	cm := AggregateRuns(crossEvents, nil, t0.Add(time.Hour))
	for _, rh := range cm.RuleHealth {
		if rh.RuleID == "BOUNDARY_DENY" && rh.FixedInNextCommit != 0 {
			t.Fatalf("wrap event falsely incremented RuleHealth.FixedInNextCommit: %+v", rh)
		}
	}

	// Red-Team regression: CLI shows ROI even when TotalRuns == 0 (wrap/hook-only usage)!
	wrapOnly := &FullReport{RepoName: "demo", Runs: AggregateRuns([]model.CommitRunEvent{
		{Timestamp: t0, Branch: "main", Source: "wrap", Passed: true, TokensSavedEst: 1500},
	}, nil, t0.Add(time.Hour))}
	if !strings.Contains(wrapOnly.FormatCLI(), "~1500") {
		t.Fatalf("FormatCLI hid ROI tokens saved when TotalRuns==0:\n%s", wrapOnly.FormatCLI())
	}

	// Wave 8: 8-week WeeklyBuckets + MergeRunFiles dedup + HTML dashboard hides Apply button on non-applicable proposals!
	d1, d2 := t.TempDir(), t.TempDir()
	evW1 := model.CommitRunEvent{Timestamp: t0.AddDate(0, 0, -14), Branch: "main", CommitSHA: "w1", Source: "wrap", Passed: true, TokensSavedEst: 500}
	evW2 := model.CommitRunEvent{Timestamp: t0.AddDate(0, 0, -7), Branch: "main", CommitSHA: "w2", Source: "check", Passed: true}
	_ = AppendRunEvent(d1, evW1)
	_ = AppendRunEvent(d2, evW1) // duplicate!
	_ = AppendRunEvent(d2, evW2)
	added, err := MergeRunFiles(d1, []string{filepath.Join(d2, RunsFileName)})
	if err != nil || added != 1 {
		t.Fatalf("MergeRunFiles expected 1 deduplicated import, got added=%d err=%v", added, err)
	}
	merged, _ := LoadRunEvents(d1)
	wm := AggregateRuns(merged, nil, t0)
	if len(wm.WeeklyBuckets) != 2 {
		t.Fatalf("expected 2 weekly buckets, got %+v", wm.WeeklyBuckets)
	}
	nonAppRep := &FullReport{
		RepoName: "demo",
		Proposals: []model.TuningProposal{
			{ID: "manual-only", Kind: "rework_hotspot", Title: "Manual", Applicable: false},
			{ID: "auto-ok", Kind: "add_boundary", Title: "Auto", Applicable: true},
		},
	}
	htmlPath, err := nonAppRep.WriteHTMLDashboard(d1)
	if err != nil {
		t.Fatal(err)
	}
	rawHTML, _ := os.ReadFile(htmlPath)
	if strings.Contains(string(rawHTML), "loup tune --apply manual-only") {
		t.Fatalf("HTML dashboard rendered Apply button for non-applicable proposal!")
	}
	if !strings.Contains(string(rawHTML), "loup tune --apply auto-ok") {
		t.Fatalf("HTML dashboard missing Apply button for applicable proposal!")
	}
}
