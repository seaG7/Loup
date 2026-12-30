package main

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/seaG7/Loup/internal/analytics"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/model"
)

func w28CaptureStdout(fn func() int) (string, int) {
	orig := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		return "", fn()
	}
	os.Stdout = w
	done := make(chan string, 1)
	go func() {
		b, _ := io.ReadAll(r)
		done <- string(b)
	}()
	code := fn()
	_ = w.Close()
	os.Stdout = orig
	out := <-done
	_ = r.Close()
	return out, code
}

func initWave28TestRepo(t *testing.T) (string, *gitrepo.Repo) {
	t.Helper()
	dir := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		c := exec.Command("git", args...)
		c.Dir = dir
		c.Env = append(os.Environ(), "GIT_AUTHOR_NAME=Dev", "GIT_AUTHOR_EMAIL=dev@example.com", "GIT_COMMITTER_NAME=Dev", "GIT_COMMITTER_EMAIL=dev@example.com")
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}
	runGit("init", "-b", "main")
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/w28\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\nfunc main() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "loup.toml"), []byte("version = 1\n[verify]\ntest_cmd = \"go test ./...\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", "-A")
	runGit("commit", "-m", "init")
	repo, err := gitrepo.Open(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	return dir, repo
}

func TestWave28StatsHealthWindowAdaptAndColdContextNotice(t *testing.T) {
	dir, repo := initWave28TestRepo(t)
	origWD, _ := os.Getwd()
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chdir(origWD) }()

	// 1. Verify config.Load accepts verify.test_cmd cleanly
	cfg, err := config.Load(dir)
	if err != nil || cfg.Verify.TestCmd != "go test ./..." {
		t.Fatalf("expected verify.test_cmd loaded cleanly, got cfg=%+v err=%v", cfg.Verify, err)
	}

	// 2. Seed 22 noisy advisory events + 2 stop timeouts in sharedRunsDir
	runsDir := sharedRunsDir(repo)
	now := time.Now().UTC()
	for i := range 22 {
		_ = analytics.AppendRunEvent(runsDir, model.CommitRunEvent{
			SchemaVersion:    1,
			Timestamp:        now.Add(-time.Duration(25-i) * time.Hour),
			Branch:           "main",
			CommitSHA:        "sha" + string(rune('a'+i)),
			Source:           "check",
			Passed:           true,
			AdvisoriesByRule: map[string]int{"NOISY_ADV": 1},
			DurationMs:       90,
		})
	}
	analytics.AppendHookTraceWithReason(runsDir, "stop", "claude", "timeout", "timeout:diff", 1200000)
	analytics.AppendHookTraceWithReason(runsDir, "stop", "claude", "noop", "clean", 40000)

	// 3. `loup stats --health --format json`
	outHealth, code := w28CaptureStdout(func() int {
		return run(context.Background(), []string{"stats", "--health", "--format", "json"})
	})
	if code != model.ExitOK {
		t.Fatalf("stats --health exited %d: %s", code, outHealth)
	}
	var h analytics.HealthReport
	if err := json.Unmarshal([]byte(outHealth), &h); err != nil {
		t.Fatalf("unmarshal health json: %v\n%s", err, outHealth)
	}
	if h.PreBudgetMs != 25 || h.Status != "DEGRADED" || len(h.AutoDemoteRules) != 1 {
		t.Fatalf("unexpected health report: %+v", h)
	}

	// 4. `loup stats --adapt` (read-only default) must NOT write advisory-demoted.json or local.toml!
	outDry, code := w28CaptureStdout(func() int {
		return run(context.Background(), []string{"stats", "--adapt", "--format", "json"})
	})
	if code != model.ExitOK {
		t.Fatalf("stats --adapt dry-run exited %d: %s", code, outDry)
	}
	var dryRep AdaptReport
	if err := json.Unmarshal([]byte(outDry), &dryRep); err != nil {
		t.Fatalf("unmarshal adapt dry-run json: %v\n%s", err, outDry)
	}
	if dryRep.Mode != "dry-run" || len(dryRep.Recommendations) < 2 {
		t.Fatalf("expected >=2 adapt recommendations (demote + stop_timeout), got %+v", dryRep)
	}
	for _, rec := range dryRep.Recommendations {
		if !rec.AdvisoryOnly {
			t.Errorf("SECURITY: adapt recommendation MUST be AdvisoryOnly: %+v", rec)
		}
		if rec.Applied {
			t.Errorf("dry-run adapt MUST NOT apply: %+v", rec)
		}
	}
	if _, err := os.Stat(filepath.Join(runsDir, model.DemotedAdvisoriesFileName)); err == nil {
		t.Fatalf("dry-run adapt must not create advisory-demoted.json")
	}

	// 5. `loup stats --adapt --apply` writes ONLY advisory-demoted.json (never mutates loup.toml or masks slow Stop with 3000ms timeout!)
	origTOML, _ := os.ReadFile(filepath.Join(dir, "loup.toml"))
	outApply, code := w28CaptureStdout(func() int {
		return run(context.Background(), []string{"stats", "--adapt", "--apply", "--format", "json"})
	})
	if code != model.ExitOK {
		t.Fatalf("stats --adapt --apply exited %d: %s", code, outApply)
	}
	var appRep AdaptReport
	if err := json.Unmarshal([]byte(outApply), &appRep); err != nil {
		t.Fatal(err)
	}
	if appRep.AppliedCount < 1 {
		t.Fatalf("expected >=1 applied adapt action (demote_noisy_advisory), got %+v", appRep)
	}
	hasStopDiag := false
	for _, rec := range appRep.Recommendations {
		if rec.Kind == "diagnose_slow_stop" {
			hasStopDiag = true
		}
		if rec.Kind == "raise_stop_timeout" {
			t.Errorf("Wave 39 must NOT blindly mask slow Stop hooks with raise_stop_timeout: %+v", rec)
		}
	}
	if !hasStopDiag {
		t.Errorf("expected diagnose_slow_stop recommendation for Stop timeout, got %+v", appRep.Recommendations)
	}
	afterTOML, _ := os.ReadFile(filepath.Join(dir, "loup.toml"))
	if string(afterTOML) != string(origTOML) {
		t.Fatalf("loup.toml MUST NEVER be mutated by --adapt --apply")
	}
	if _, err := os.Stat(filepath.Join(runsDir, model.DemotedAdvisoriesFileName)); err != nil {
		t.Fatalf("expected advisory-demoted.json written by --adapt --apply: %v", err)
	}

	// 6. Clean-tree guard for `.loup/rules/` write rejects dirty Go edits & glob-metacharacter paths & unique IDs
	if isEligibleAutoCoChangeFile("apps/web/app/[id]/page.tsx") {
		t.Errorf("glob metacharacter path app/[id]/page.tsx must not be eligible for auto co_change_guard")
	}
	if makeUniqueCoChangeRuleID("a/index.ts", "b/index.ts") == makeUniqueCoChangeRuleID("c/index.ts", "d/index.ts") {
		t.Errorf("same-basename pairs in different directories must get distinct rule IDs")
	}
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\nfunc main() { _ = 1 }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if reason := checkWorkingTreeCleanForRuleWrite(context.Background(), repo); !strings.Contains(reason, "main.go") {
		t.Fatalf("expected dirty code edit refusal, got %q", reason)
	}

	// 7. `loup stats --reset-window` resets active window without deleting runs.jsonl (`--all-time` still sees them!)
	_, code = w28CaptureStdout(func() int {
		return run(context.Background(), []string{"stats", "--reset-window"})
	})
	if code != model.ExitOK {
		t.Fatalf("stats --reset-window exited %d", code)
	}
	outAfterReset, _ := w28CaptureStdout(func() int {
		return run(context.Background(), []string{"stats", "--gain", "--format", "json"})
	})
	var gReset analytics.GainSummary
	_ = json.Unmarshal([]byte(outAfterReset), &gReset)
	if gReset.LocalCheckRuns != 0 {
		t.Fatalf("expected 0 runs after --reset-window, got %d", gReset.LocalCheckRuns)
	}
	outAllTime, _ := w28CaptureStdout(func() int {
		return run(context.Background(), []string{"stats", "--gain", "--all-time", "--format", "json"})
	})
	var gAll analytics.GainSummary
	_ = json.Unmarshal([]byte(outAllTime), &gAll)
	if gAll.LocalCheckRuns != 22 {
		t.Fatalf("expected 22 runs with --all-time, got %d", gAll.LocalCheckRuns)
	}

	// 8. `loup doctor --context` emits explicit cold-AST notice when qualified symbol present & facts cache cold
	if err := os.WriteFile(filepath.Join(dir, "AGENTS.md"), []byte("# Rules\nUse `pkg.ExportedThing` carefully.\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	outCtxAudit, code := w28CaptureStdout(func() int {
		return run(context.Background(), []string{"doctor", "--context"})
	})
	if code != model.ExitOK || !strings.Contains(outCtxAudit, "facts.cbor.zst cache is cold") {
		t.Fatalf("expected cold-AST notice in doctor --context (code=%d):\n%s", code, outCtxAudit)
	}
}
