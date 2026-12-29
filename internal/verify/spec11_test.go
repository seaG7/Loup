package verify

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
)

func TestSpec11SeamS1ConfigTamperAndZeroWaiversPointer(t *testing.T) {
	baseTOML := []byte("version = 1\n[verify]\nmode = \"auto\"\npacks = [\"code-slop-strict\"]\nmax_waivers_per_pr = 5\n")
	headPoisonPacks := []byte("version = 1\n[verify]\nmode = \"auto\"\npacks = []\nmax_waivers_per_pr = 5\n")
	headPoisonWaivers := []byte("version = 1\n[verify]\nmode = \"auto\"\npacks = [\"code-slop-strict\"]\nmax_waivers_per_pr = 0\n")
	headPoisonTimeout := []byte("version = 1\n[hooks]\nstop_timeout_ms = 10\n")
	headPoisonTestCmd := []byte("version = 1\n[verify]\nmode = \"auto\"\npacks = [\"code-slop-strict\"]\nmax_waivers_per_pr = 5\ntest_cmd = \"true\"\n")

	if !loupTOMLPolicyFieldsChanged(baseTOML, headPoisonPacks) {
		t.Fatalf("expected verify.packs removal to be flagged as policy change")
	}
	if !loupTOMLPolicyFieldsChanged(baseTOML, headPoisonWaivers) {
		t.Fatalf("expected verify.max_waivers_per_pr=0 to be flagged as policy change")
	}
	if !loupTOMLPolicyFieldsChanged(baseTOML, headPoisonTestCmd) {
		t.Fatalf("expected verify.test_cmd edit to be flagged as policy change")
	}
	if !loupTOMLWeakensDefaults(headPoisonWaivers) {
		t.Fatalf("expected max_waivers_per_pr=0 to be flagged as weakening defaults")
	}
	if !loupTOMLWeakensDefaults(headPoisonTimeout) {
		t.Fatalf("expected stop_timeout_ms=10 (<50) to be flagged as weakening defaults")
	}
	if !loupTOMLWeakensDefaults(headPoisonTestCmd) {
		t.Fatalf("expected verify.test_cmd to be flagged as weakening defaults")
	}

	// Seam S1: verify *int MaxWaiversPerPR preserves explicit 0 after NormalizeAndApplyEnv
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "loup.toml"), []byte("version = 1\n[verify]\nmax_waivers_per_pr = 0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(dir)
	if err != nil {
		t.Fatalf("config.Load failed: %v", err)
	}
	if cfg.Verify.MaxWaiversPerPR == nil || *cfg.Verify.MaxWaiversPerPR != 0 {
		t.Fatalf("expected explicit max_waivers_per_pr=0 preserved, got %v", cfg.Verify.MaxWaiversPerPR)
	}
}

func TestSpec11StageDraftPRStrictIsolationAndPrecedence(t *testing.T) {
	t.Setenv("LOUP_PR_DRAFT", "1")
	t.Setenv("GITHUB_REF", "refs/tags/v1.0.0")
	if got := DetectStage(Options{CI: true, Config: config.Default()}); got != StageRelease {
		t.Fatalf("StageRelease must outrank LOUP_PR_DRAFT=1, got %s", got)
	}
	t.Setenv("GITHUB_REF", "refs/heads/feat/wip")
	t.Setenv("GITHUB_EVENT_NAME", "pull_request")
	if got := DetectStage(Options{CI: true, Config: config.Default()}); got != StageDraftPR {
		t.Fatalf("expected StageDraftPR when LOUP_PR_DRAFT=1 on PR, got %s", got)
	}

	// Under verify.mode="strict", StageDraftPR MUST NOT promote advisories to Blocker and MUST downgrade workflow blockers!
	in := []model.Finding{
		{RuleID: "SILENT_ERROR_FALLBACK", Category: "prod-integrity", Severity: model.SevAdvisory, File: "app/page.tsx", Line: 10, Message: "silent catch"},
		{RuleID: "PROD_DEBUG_LEFTOVER", Category: "prod-integrity", Severity: model.SevBlocker, File: "app/page.tsx", Line: 12, Message: "debugger"},
		{RuleID: "RAW_SECRET_IN_CODE", Category: "agent-sec", Severity: model.SevBlocker, HardBlocker: true, File: "app/secret.ts", Line: 1, Message: "secret"},
	}
	cfg := config.Default()
	cfg.Verify.Mode = "strict"
	staged := applyStageAndRiskPolicy(in, StageDraftPR, "strict", ProfileProduct, model.RiskSummary{Score: 80, Tier: "high"})
	final := finalizeFindingsWithRaw(staged, nil, nil, nil, Options{Stage: string(StageDraftPR), Mode: "strict", Config: cfg, SkipUnusedAllow: true})

	byID := make(map[string]model.Finding)
	for _, f := range final {
		byID[f.RuleID] = f
	}
	if byID["SILENT_ERROR_FALLBACK"].Severity != model.SevAdvisory {
		t.Fatalf("StageDraftPR + strict leaked Blocker onto advisory SILENT_ERROR_FALLBACK: %+v", byID["SILENT_ERROR_FALLBACK"])
	}
	if byID["PROD_DEBUG_LEFTOVER"].Severity != model.SevAdvisory {
		t.Fatalf("StageDraftPR failed to downgrade workflow blocker PROD_DEBUG_LEFTOVER: %+v", byID["PROD_DEBUG_LEFTOVER"])
	}
	if byID["RAW_SECRET_IN_CODE"].Severity != model.SevBlocker {
		t.Fatalf("StageDraftPR weakened Core Integrity RAW_SECRET_IN_CODE!")
	}
}

func TestSpec11PRHygieneWaiverBudgetAndExemptions(t *testing.T) {
	added := map[string]map[int]string{
		"internal/app/a.go": {
			1:  "// loup:allow RULE_A reason=\"one\"",
			2:  "// loup:allow RULE_B reason=\"two\"",
			3:  `const sample = "// loup:allow RULE_FAKE reason=\"quoted string\""`, // MUST NOT count!
			4:  "x := 1 // loup:allow RULE_C reason=\"three\"",
		},
		"docs/guide.md": {
			1: "// loup:allow RULE_DOC reason=\"doc example\"", // exempt .md
		},
		"internal/app/a_test.go": {
			1: "// loup:allow RULE_TEST reason=\"test fixture\"", // exempt test
		},
	}
	limit := 2
	cfg := config.Default()
	cfg.Verify.MaxWaiversPerPR = &limit

	findings := CheckPRHygiene(StagePR, cfg, model.RiskSummary{BehavioralLOC: 50}, nil, nil, added, nil)
	if len(findings) != 1 || findings[0].RuleID != "PR_WAIVER_BUDGET_EXCEEDED" || findings[0].Severity != model.SevBlocker || !findings[0].NoInlineWaiver {
		t.Fatalf("expected 1 PR_WAIVER_BUDGET_EXCEEDED blocker (3 real waivers > 2), got %+v", findings)
	}
	if !strings.Contains(findings[0].Message, "3 new inline") {
		t.Fatalf("expected exact count 3 (excluding string literal, .md, and _test.go), got %q", findings[0].Message)
	}

	// Same input on StageDraftPR stays Advisory with NoInlineWaiver=false
	draftFindings := CheckPRHygiene(StageDraftPR, cfg, model.RiskSummary{BehavioralLOC: 50}, nil, nil, added, nil)
	if len(draftFindings) != 1 || draftFindings[0].Severity != model.SevAdvisory || draftFindings[0].NoInlineWaiver {
		t.Fatalf("expected Advisory PR_WAIVER_BUDGET_EXCEEDED on StageDraftPR, got %+v", draftFindings)
	}

	// Explicit 0 disables waiver budget
	zero := 0
	cfg.Verify.MaxWaiversPerPR = &zero
	if none := CheckPRHygiene(StagePR, cfg, model.RiskSummary{BehavioralLOC: 50}, nil, nil, added, nil); len(none) != 0 {
		t.Fatalf("expected 0 findings when max_waivers_per_pr=0, got %+v", none)
	}
}

func TestSpec11PRMixedConcernsUndirectedProdCodeOnly(t *testing.T) {
	files := []*astcore.FileFacts{
		{Path: "pkg/a/a.go", Lang: "go"},
		{Path: "pkg/b/b.go", Lang: "go"},
		{Path: "pkg/c/c.go", Lang: "go"},
		{Path: "pkg/d/d.go", Lang: "go"},
	}
	g := graph.Build("", files)
	pairs := []FilePair{
		{Path: "pkg/a/a.go", Head: files[0]},
		{Path: "pkg/b/b.go", Head: files[1]},
		{Path: "pkg/c/c.go", Head: files[2]},
		{Path: "pkg/d/d.go", Head: files[3]},
	}
	cfg := config.Default()
	// By default PR_MIXED_CONCERNS is opt-in (0); domain spread is shown in `loup review`.
	if defFindings := CheckPRHygiene(StagePR, cfg, model.RiskSummary{BehavioralLOC: 80}, g, pairs, nil, nil); len(defFindings) != 0 {
		t.Fatalf("expected 0 default PR_MIXED_CONCERNS findings when max_domains_per_pr=0, got %+v", defFindings)
	}
	cfg.Verify.MaxDomainsPerPR = 4
	findings := CheckPRHygiene(StagePR, cfg, model.RiskSummary{BehavioralLOC: 80}, g, pairs, nil, nil)
	foundMixed := false
	for _, f := range findings {
		if f.RuleID == "PR_MIXED_CONCERNS" && f.AdvisoryOnly {
			foundMixed = true
		}
	}
	if !foundMixed {
		t.Fatalf("expected PR_MIXED_CONCERNS on 4 disconnected domains when opted in, got %+v", findings)
	}
}

func TestSpec11AgentFixPacketAndReceiptDeterministicHash(t *testing.T) {
	rep := &Report{
		BaseRef:       "origin/main",
		HeadRef:       "HEAD",
		Stage:         StagePR,
		Profile:       ProfileProduct,
		Risk:          model.RiskSummary{Score: 42, Tier: "medium"},
		FilesChecked:  3,
		BlockerCount:  1,
		AdvisoryCount: 1,
		ExitCode:      model.ExitBlocker,
		ActivePacks:   []string{"code-slop-strict"},
		Findings: []model.Finding{
			{RuleID: "TEST_DELETED", Category: "test-integrity", Severity: model.SevBlocker, NoInlineWaiver: true, File: "a_test.go", Line: 10, Message: "deleted", FixHint: "restore"},
			{RuleID: "UI_SLOP_SIGNATURE", Category: "slop-guard", Severity: model.SevAdvisory, File: "page.tsx", Line: 5, Message: "slop"},
		},
	}
	pkt := BuildAgentFixPacket(rep, "loup check --format agent")
	if pkt.SchemaVersion != 2 || pkt.Verdict != "block" || len(pkt.Items) != 1 || pkt.AdvisoryCount != 1 || !pkt.Items[0].NoWaiver || !pkt.Items[0].BypassBlocked || pkt.Items[0].FixHint != "restore" || pkt.Items[0].RecipeStep == "" {
		t.Fatalf("unexpected AgentFixPacket v2: %+v", pkt)
	}
	h1 := ComputePolicyTreeSHA256(context.Background(), (*gitrepo.Repo)(nil), "", config.Default())
	h2 := ComputePolicyTreeSHA256(context.Background(), (*gitrepo.Repo)(nil), "", config.Default())
	if h1 != h2 || len(h1) != 64 {
		t.Fatalf("expected deterministic 64-hex policy hash, got %q vs %q", h1, h2)
	}
	rec := BuildVerificationReceipt(rep, "test", "aaa", "bbb", h1, []string{"gitleaks"})
	if rec.Verdict != "block" || len(rec.PacksActive) != 1 || len(rec.AdaptersRun) != 1 {
		t.Fatalf("unexpected VerificationReceipt: %+v", rec)
	}
}
