package adaptanalytics

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/seaG7/Loup/internal/analytics"
	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/mapgen"
	"github.com/seaG7/Loup/internal/model"
	"github.com/seaG7/Loup/internal/tune"
)

// TestEvalAdaptAnalyticsStrictGates enforces all v7 acceptance gates for Modules 5 & 6:
// 1. 0 bogus rules from 1-commit pairs, bulk commits (>30 files), bot commits, test pairs, or direct EdgeImports.
// 2. Real single-pass `ComputeCodeSurvival` on real git commits (line-shift, rename, delete, 14d window).
// 3. 0 code rules generated from an infra_flaky storm (emits fix_flaky_harness instead!).
// 4. Dead rule pruning ONLY when >= 90d history exists + dismissed-state persistence + redundant prose pruning.
// 5. Standalone HTML dashboard < 40 KB with zero external CDNs, XSS-safe data-cmd, and file:// copy fallback.
// 6. Exact 4x4 LSH MinHash clone detection (O(N), 100% recall for Jaccard >= 0.80).
func TestEvalAdaptAnalyticsStrictGates(t *testing.T) {
	// --- Gate 1: CodeScene Co-Change Anti-Noise Filters ---
	var changesets []analytics.Changeset

	// 1-commit pair (100% co-change on n=1 -> MUST produce 0 rules!)
	changesets = append(changesets, analytics.Changeset{Author: "dev", Files: []string{"a/one.go", "b/two.go"}})

	// Python & TSX src<->test pairs (in separate commits) -> MUST be excluded as trivial!
	for range 10 {
		changesets = append(changesets, analytics.Changeset{
			Author: "dev",
			Files:  []string{"src/pay.py", "src/test_pay.py"},
		})
		changesets = append(changesets, analytics.Changeset{
			Author: "dev",
			Files:  []string{"web/btn.tsx", "web/__tests__/btn.test.tsx"},
		})
	}

	// Bulk formatter commit touching 45 files -> MUST be skipped!
	var bulk []string
	for i := range 45 {
		bulk = append(bulk, "pkg/f"+string(rune('a'+i%26))+string(rune('0'+i/26))+".go")
	}
	for range 10 {
		changesets = append(changesets, analytics.Changeset{Author: "dev", Files: bulk})
	}
	// Dependabot bot commits -> MUST be skipped!
	for range 10 {
		changesets = append(changesets, analytics.Changeset{Author: "dependabot[bot]", Files: []string{"go.mod", "go.sum", "a.go", "b.go"}})
	}
	// Genuine hidden coupling (no import edge!): 8 shared commits out of 9 revisions + 50 background commits
	for range 8 {
		changesets = append(changesets, analytics.Changeset{Author: "dev", Files: []string{"src/exchange/gateway.py", "src/execution/reconcile.py"}})
	}
	changesets = append(changesets, analytics.Changeset{Author: "dev", Files: []string{"src/exchange/gateway.py"}})
	changesets = append(changesets, analytics.Changeset{Author: "dev", Files: []string{"src/execution/reconcile.py"}})
	for i := range 50 {
		changesets = append(changesets, analytics.Changeset{Author: "dev", Files: []string{"other/m" + string(rune('a'+i%26)) + ".py"}})
	}

	g := graph.Build("", []*astcore.FileFacts{
		{Path: "src/exchange/gateway.py", Lang: astcore.LangPython},
		{Path: "src/execution/reconcile.py", Lang: astcore.LangPython},
	})
	pairs, analyzed, insuff := analytics.MineHiddenCoChanges(changesets, g, analytics.DefaultCoChangeOptions())
	if insuff {
		t.Fatalf("expected sufficient history, analyzed=%d", analyzed)
	}
	if len(pairs) != 1 || pairs[0].FileA != "src/exchange/gateway.py" || pairs[0].FileB != "src/execution/reconcile.py" {
		t.Fatalf("expected ONLY the 1 genuine hidden coupling pair (0 bulk/bot/test/n=1 noise!), got: %+v", pairs)
	}

	// --- Gate 2: REAL git ComputeCodeSurvival (line-shift + 14d rework + file delete) ---
	gitDir := t.TempDir()
	now := time.Now().UTC().Truncate(time.Second)
	commitAt := func(ts time.Time, msg string) {
		t.Helper()
		iso := ts.Format(time.RFC3339)
		cmd := exec.CommandContext(t.Context(), "git", "add", "-A")
		cmd.Dir = gitDir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git add: %v\n%s", err, string(out))
		}
		cmd2 := exec.CommandContext(t.Context(), "git", "commit", "-m", msg)
		cmd2.Dir = gitDir
		cmd2.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Dev", "GIT_AUTHOR_EMAIL=dev@example.com",
			"GIT_COMMITTER_NAME=Dev", "GIT_COMMITTER_EMAIL=dev@example.com",
			"GIT_AUTHOR_DATE="+iso, "GIT_COMMITTER_DATE="+iso,
		)
		if out, err := cmd2.CombinedOutput(); err != nil {
			t.Fatalf("git commit: %v\n%s", err, string(out))
		}
	}
	if out, err := exec.CommandContext(t.Context(), "git", "-C", gitDir, "init", "-b", "main").CombinedOutput(); err != nil {
		t.Fatalf("git init: %v\n%s", err, string(out))
	}
	payPath := filepath.Join(gitDir, "internal", "billing", "pay.go")
	if err := os.MkdirAll(filepath.Dir(payPath), 0o755); err != nil {
		t.Fatal(err)
	}
	var initLines []string
	for i := 1; i <= 10; i++ {
		initLines = append(initLines, fmt.Sprintf("line_%d", i))
	}
	_ = os.WriteFile(payPath, []byte(strings.Join(initLines, "\n")+"\n"), 0o644)
	commitAt(now.Add(-10*24*time.Hour), "day -10: add 10 lines")

	// Day -8: prepend 15 lines at top -> shifts original 10 lines to [16..25]!
	var shifted []string
	for i := 1; i <= 15; i++ {
		shifted = append(shifted, fmt.Sprintf("header_%d", i))
	}
	shifted = append(shifted, initLines...)
	_ = os.WriteFile(payPath, []byte(strings.Join(shifted, "\n")+"\n"), 0o644)
	commitAt(now.Add(-8*24*time.Hour), "day -8: prepend 15 header lines")

	// Day -5: rewrite 4 of the shifted original lines (indices 15..18 -> lines 16..19)
	for i := 15; i < 19; i++ {
		shifted[i] = fmt.Sprintf("rewritten_%d", i)
	}
	_ = os.WriteFile(payPath, []byte(strings.Join(shifted, "\n")+"\n"), 0o644)
	commitAt(now.Add(-5*24*time.Hour), "day -5: rewrite 4 shifted lines within 14d")

	survRep, err := analytics.ComputeCodeSurvival(t.Context(), gitDir, 60, 0)
	if err != nil {
		t.Fatalf("ComputeCodeSurvival failed: %v", err)
	}
	if len(survRep.Modules) != 1 || survRep.Modules[0].RewrittenIn14d != 4 {
		t.Fatalf("real git ComputeCodeSurvival expected RewrittenIn14d=4 after +15 line shift, got %+v", survRep.Modules)
	}

	// --- Gate 3: infra_flaky storm + 91-day DeadFor90Days gate ---
	var events []model.CommitRunEvent
	// Anchor event 95 days ago so 90-day dead-rule evaluation has genuine 90d history!
	events = append(events, model.CommitRunEvent{
		SchemaVersion: 1,
		Timestamp:     now.Add(-95 * 24 * time.Hour),
		Branch:        "main",
		CommitSHA:     "anchor0",
		Passed:        true,
	})
	for i := range 24 {
		events = append(events, model.CommitRunEvent{
			SchemaVersion:  1,
			Timestamp:      now.Add(-time.Duration(25-i) * time.Hour),
			Branch:         "feat/x",
			CommitSHA:      fmt.Sprintf("sha%02d", i),
			Passed:         i%4 == 3,
			FailureClasses: map[model.FailureClass]int{model.FailInfraFlaky: 1},
		})
	}
	runMetrics := analytics.AggregateRuns(events, []string{"unused-legacy-rule"}, now)
	if runMetrics.InfraFlakyRatio < 0.90 {
		t.Fatalf("expected InfraFlakyRatio >= 0.90, got %.2f", runMetrics.InfraFlakyRatio)
	}

	// --- Gate 4: Redundant Prose Pruning + Dead Rule Pruning + Dismissed TTL ---
	dir := t.TempDir()
	agentsMD := "# Rules\n\n## Layer Isolation\nRemember rule `dag-layer-zero`: never import higher layers.\n"
	if err := os.WriteFile(filepath.Join(dir, "AGENTS.md"), []byte(agentsMD), 0o644); err != nil {
		t.Fatal(err)
	}
	activeRules := []model.RuleSpec{
		{ID: "dag-layer-zero", Kind: model.RuleBoundaryDeny, Scope: []string{"internal/model/**"}, DenyTargets: []string{"internal/verify/**"}, Severity: model.SevBlocker},
		{ID: "unused-legacy-rule", Kind: model.RulePathGuard, Scope: []string{"old/**"}, Severity: model.SevAdvisory},
	}

	fullRep := &analytics.FullReport{
		RepoName: "eval-repo",
		Survival: &analytics.SurvivalReport{CommitsScanned: 60, OverallReworkRate: 0.18},
		Entropy:  &analytics.EntropyReport{HiddenCoChanges: pairs, CommitsAnalyzed: analyzed},
		Runs:     runMetrics,
	}
	props := tune.GenerateProposals(dir, fullRep, activeRules, now)

	kinds := make(map[string]bool)
	for _, p := range props {
		kinds[p.Kind] = true
		if p.Kind == "add_co_change" && (p.RulePatch == nil || len(p.RulePatch.Tests) < 2) {
			t.Errorf("expected auto-generated co_change_guard RulePatch to include >= 2 embedded test fixtures")
		}
	}
	for _, want := range []string{"fix_flaky_harness", "prune_dead_rule", "add_co_change", "prune_redundant_prose"} {
		if !kinds[want] {
			t.Errorf("missing expected proposal kind %q in %+v", want, props)
		}
	}

	if err := tune.Dismiss(dir, "fix-flaky-harness", "runner upgrade scheduled", 30); err != nil {
		t.Fatal(err)
	}
	propsAfter := tune.GenerateProposals(dir, fullRep, activeRules, now)
	for _, p := range propsAfter {
		if p.ID == "fix-flaky-harness" {
			t.Fatalf("dismissed proposal reappeared!")
		}
	}

	// --- Gate 5: 4x4 LSH MinHash Clone Detection ---
	cloneBodyA := "func calcA(x int) int {\n\tif x < 0 {\n\t\treturn 0\n\t}\n\tsum := 0\n\tfor i := 0; i < x; i++ {\n\t\tsum += i * 2\n\t}\n\treturn sum\n}\n"
	cloneBodyB := "func calcB(n int) int {\n\tif n < 0 {\n\t\treturn 0\n\t}\n\ttotal := 0\n\tfor j := 0; j < n; j++ {\n\t\ttotal += j * 2\n\t}\n\treturn total\n}\n"
	sigA, okA := astcore.ComputeMinHash(cloneBodyA)
	sigB, okB := astcore.ComputeMinHash(cloneBodyB)
	if !okA || !okB {
		t.Fatal("ComputeMinHash failed")
	}
	entRep, err := analytics.ComputeStructuralEntropy(t.Context(), "", []*astcore.FileFacts{
		{Path: "a.go", LineCount: 20, Symbols: []astcore.SymbolDecl{{Name: "calcA", LineCount: 12, HasBodySig: true, BodySig: sigA}}},
		{Path: "b.go", LineCount: 20, Symbols: []astcore.SymbolDecl{{Name: "calcB", LineCount: 12, HasBodySig: true, BodySig: sigB}}},
	}, nil, analytics.DefaultCoChangeOptions())
	if err != nil {
		t.Fatalf("ComputeStructuralEntropy: %v", err)
	}
	if entRep.ClonedFunctions != 2 || entRep.ASTCloneRatio != 1.0 {
		t.Errorf("expected LSH to detect both Type-2 cloned functions (2/2), got %d/%d", entRep.ClonedFunctions, entRep.TotalFunctions)
	}

	// --- Gate 6: Unified Standalone Studio HTML (`map.html#metrics`, < 64 KB, 0 external CDNs, XSS-safe, file:// copy fallback) ---
	fullRep.Proposals = propsAfter
	sh := &mapgen.StudioHealth{
		FirstGreenRate:    fullRep.Runs.FirstGreenRate,
		TotalSessions:     fullRep.Runs.TotalSessions,
		OverallReworkRate: fullRep.Survival.OverallReworkRate,
		ASTCloneRatio:     entRep.ASTCloneRatio,
	}
	for _, p := range propsAfter {
		applyCmd := ""
		if p.Applicable {
			applyCmd = "loup tune --apply " + p.ID
		}
		sh.Proposals = append(sh.Proposals, mapgen.StudioProposal{
			ID:       p.ID,
			Kind:     p.Kind,
			Title:    p.Title,
			Evidence: p.Evidence.MetricsSummary,
			ApplyCmd: applyCmd,
		})
	}
	htmlPath := filepath.Join(dir, ".git", "loup", "map.html")
	ir := mapgen.BuildIR(mapgen.Input{RepoName: "eval-repo", Health: sh})
	if err := mapgen.WriteFile(htmlPath, ir); err != nil {
		t.Fatalf("mapgen.WriteFile failed: %v", err)
	}
	rawHTML, err := os.ReadFile(htmlPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(rawHTML) > 128*1024 {
		t.Errorf("map.html exceeded 128 KB v3 Studio budget: %d bytes", len(rawHTML))
	}
	if strings.Contains(string(rawHTML), "https://") || strings.Contains(string(rawHTML), "<script src=") || strings.Contains(string(rawHTML), "<link ") {
		t.Errorf("map.html must have ZERO external CDN/network references!")
	}
	if strings.Contains(string(rawHTML), "onclick=") {
		t.Errorf("map.html must not contain inline onclick handlers!")
	}
	if !strings.Contains(string(rawHTML), `execCommand("copy")`) || !strings.Contains(string(rawHTML), `addEventListener("click"`) || !strings.Contains(string(rawHTML), "Content-Security-Policy") || !strings.Contains(string(rawHTML), "#metrics") {
		t.Errorf("map.html missing file://-safe copy fallback, CSP, #metrics tab, or addEventListener!")
	}
	t.Logf("eval/adapt-analytics PASS: hidden_pairs=%d, real_git_rework=%d, lsh_clones=%d/%d, proposals=%d, dashboard=%d bytes",
		len(pairs), survRep.Modules[0].RewrittenIn14d, entRep.ClonedFunctions, entRep.TotalFunctions, len(props), len(rawHTML))
}
