package tune

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/seaG7/Loup/internal/analytics"
	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
)

func TestFailClosedCorruptTOMLAndBlockerFixtureGate(t *testing.T) {
	dir := t.TempDir()

	// 1. Corrupted tuning-state.toml MUST fail closed (never overwrite!)
	statePath := filepath.Join(dir, ".loup", "tuning-state.toml")
	if err := os.MkdirAll(filepath.Dir(statePath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(statePath, []byte("dismissed = [invalid toml"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := Dismiss(dir, "id-1", "reason", 30); err == nil {
		t.Fatalf("expected Dismiss to fail closed on corrupted tuning-state.toml")
	}

	// 2. Blocker RulePatch without >= 2 passing fixtures MUST be rejected!
	propNoTests := model.TuningProposal{
		ID: "bad-blocker",
		RulePatch: &model.RuleSpec{
			ID:       "bad-blocker",
			Kind:     model.RulePathGuard,
			Scope:    []string{"secret/**"},
			Severity: model.SevBlocker,
		},
	}
	if _, err := ApplyRuleProposal(dir, propNoTests); err == nil || !strings.Contains(err.Error(), "at least 2 embedded test fixtures") {
		t.Fatalf("expected blocker fixture gate error, got: %v", err)
	}

	// 3. Valid advisory rule succeeds, then cross-file duplicate ID is rejected!
	validProp := model.TuningProposal{
		ID: "guard-a",
		RulePatch: &model.RuleSpec{
			ID:       "guard-a",
			Kind:     model.RulePathGuard,
			Scope:    []string{"billing/**"},
			Severity: model.SevAdvisory,
			Message:  "check billing",
		},
	}
	if _, err := ApplyRuleProposal(dir, validProp); err != nil {
		t.Fatalf("ApplyRuleProposal failed: %v", err)
	}
	if _, err := ApplyRuleProposal(dir, validProp); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("expected duplicate rule ID rejection, got: %v", err)
	}

	// 4. Corrupted tuned.toml MUST fail closed!
	tunedPath := filepath.Join(dir, ".loup", "rules", "tuned.toml")
	if err := os.WriteFile(tunedPath, []byte("[[rules]\nbroken"), 0o644); err != nil {
		t.Fatal(err)
	}
	validProp2 := validProp
	validProp2.ID = "guard-b"
	r2 := *validProp.RulePatch
	r2.ID = "guard-b"
	validProp2.RulePatch = &r2
	if _, err := ApplyRuleProposal(dir, validProp2); err == nil {
		t.Fatalf("expected ApplyRuleProposal to fail closed on corrupted tuned.toml")
	}
}

func TestDetectRedundantProseWordBoundariesAndLinterConfig(t *testing.T) {
	dir := t.TempDir()
	// "author" MUST NOT trigger rule ID "auth", while `dag-core` and configured linter `errcheck` MUST trigger!
	agents := `# Project Guide

## Authorship
Every file author should sign commits cleanly.

## Architecture
Remember dag-core forbids importing verify from model.

## Error Handling
Always check every returned error in Go functions and never ignore return values because errcheck is enabled in CI for every package in this repository.
`
	if err := os.WriteFile(filepath.Join(dir, "AGENTS.md"), []byte(agents), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".golangci.yml"), []byte("linters:\n  enable:\n    - errcheck\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	props := DetectRedundantProse(dir, []model.RuleSpec{
		{ID: "auth", Kind: model.RulePathGuard, Scope: []string{"auth/**"}},
		{ID: "dag-core", Kind: model.RulePathGuard, Scope: []string{"model/**"}},
	})

	ids := make(map[string]bool)
	for _, p := range props {
		ids[p.ID] = true
	}
	if ids["prune-prose-agents-md-auth"] {
		t.Errorf("substring false positive: rule ID 'auth' matched 'author'!")
	}
	if !ids["prune-prose-agents-md-dag-core"] {
		t.Errorf("expected redundant prose detection for active rule 'dag-core', got %+v", props)
	}
	if !ids["prune-prose-linter-agents-md-errcheck"] {
		t.Errorf("expected redundant prose detection for configured linter 'errcheck', got %+v", props)
	}
}

func TestBacktestRuleHandlesAddedExportsAndContextCancel(t *testing.T) {
	dir := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), "git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Dev", "GIT_AUTHOR_EMAIL=dev@example.com",
			"GIT_COMMITTER_NAME=Dev", "GIT_COMMITTER_EMAIL=dev@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}

	runGit("init", "-b", "main")
	if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("# demo\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", ".")
	runGit("commit", "-m", "init")

	// Commit 2 adds a brand-new exported Go file without touching target!
	if err := os.MkdirAll(filepath.Join(dir, "api"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "api", "handler.go"), []byte("package api\n\nfunc Serve() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", ".")
	runGit("commit", "-m", "add exported handler")

	repo, err := gitrepo.Open(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}

	rule := model.RuleSpec{
		ID:       "api-docs-sync",
		Kind:     model.RuleCoChangeGuard,
		Scope:    []string{"api/**"},
		Target:   []string{"docs/**"},
		Trigger:  "exported_signature",
		Severity: model.SevAdvisory,
	}
	res, err := BacktestRule(t.Context(), repo, nil, rule, 10)
	if err != nil {
		t.Fatalf("BacktestRule failed: %v", err)
	}
	if res.Hits != 1 {
		t.Errorf("expected 1 hit on newly added exported api/handler.go, got %+v", res)
	}

	// Cancelled context MUST return context.Canceled cleanly!
	cctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := BacktestRule(cctx, repo, nil, rule, 10); err == nil {
		t.Errorf("expected error on cancelled context")
	}
}

func TestWave8SafeTuneV2BoundariesDeadRuleGuardAndTunedOnlyMutate(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/tv2\n\ngo 1.24\n"), 0o644)
	imp := func(s string) []astcore.ImportSpec { return []astcore.ImportSpec{{Target: "example.com/tv2/" + s}} }
	files := []*astcore.FileFacts{
		{Path: "internal/core/m.go", Lang: astcore.LangGo},
		{Path: "internal/a/a.go", Lang: astcore.LangGo, Imports: imp("internal/core")},
		{Path: "internal/b/b.go", Lang: astcore.LangGo, Imports: imp("internal/core")},
		{Path: "internal/c/c.go", Lang: astcore.LangGo, Imports: imp("internal/core")},
	}
	g := graph.Build(dir, files)

	// Hand-authored healthy boundary rule with 0 triggers MUST NOT get prune_dead_rule!
	handRule := model.RuleSpec{ID: "hand-dag", Kind: model.RuleBoundaryDeny, Scope: []string{"internal/a/**"}, Origin: "manual", Severity: model.SevBlocker}
	autoRule := model.RuleSpec{ID: "auto-co", Kind: model.RuleCoChangeGuard, Scope: []string{"internal/a/**"}, Target: []string{"internal/b/**"}, Origin: "analytics:co-change", Severity: model.SevBlocker}
	rep := &analytics.FullReport{
		Runs: &analytics.RunMetrics{
			TotalRuns: 30,
			RuleHealth: []analytics.RuleHealth{
				{RuleID: "CUSTOM:hand-dag", DeadFor90Days: true},
				{RuleID: "CUSTOM:auto-co", DeadFor90Days: true, FiredCount: 6, OverriddenCount: 4},
			},
		},
	}

	props := GenerateProposalsWithGraph(dir, rep, []model.RuleSpec{handRule, autoRule}, g, []string{"internal/a/a.go", "internal/core/m.go"}, time.Now().UTC())
	byKind := make(map[string]model.TuningProposal)
	for _, p := range props {
		if p.ID == "prune-dead-hand-dag" {
			t.Fatalf("healthy hand-authored rule must NEVER be proposed for pruning: %+v", p)
		}
		byKind[p.Kind] = p
	}
	if bProp, ok := byKind["add_boundary"]; !ok || !bProp.Applicable || bProp.RulePatch == nil || bProp.RulePatch.Severity != model.SevAdvisory {
		t.Fatalf("expected applicable advisory add_boundary for shared foundation internal/core, got %+v", props)
	}
	if _, ok := byKind["prune_dead_rule"]; !ok {
		t.Fatalf("expected prune_dead_rule for auto-generated analytics rule, got %+v", props)
	}
	if _, ok := byKind["downgrade_noisy_rule"]; !ok {
		t.Fatalf("expected downgrade_noisy_rule for noisy rule (>=50%% override), got %+v", props)
	}

	// ApplyProposal on add_boundary writes to tuned.toml, and refuses auto-deleting human prose!
	if _, err := ApplyProposal(dir, byKind["add_boundary"]); err != nil {
		t.Fatalf("ApplyProposal add_boundary failed: %v", err)
	}
	if _, err := ApplyProposal(dir, model.TuningProposal{Kind: "prune_redundant_prose", DiffPatch: "--- a/AGENTS.md\n"}); err == nil {
		t.Fatalf("ApplyProposal MUST refuse to auto-delete human prose from AGENTS.md!")
	}
}
