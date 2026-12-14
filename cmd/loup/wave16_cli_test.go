package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seaG7/Loup/internal/model"
	"github.com/seaG7/Loup/internal/verify"
)

func TestWave16AgentFormatAndAdvisoryRollup(t *testing.T) {
	rep := &verify.Report{
		ExitCode:      model.ExitBlocker,
		BlockerCount:  1,
		AdvisoryCount: 2,
		Findings: []model.Finding{
			{RuleID: "SQL_DESTRUCTIVE_DROP", Severity: model.SevBlocker, File: "db/m.sql", Line: 4, Message: "DROP TABLE"},
			{RuleID: "DEEP_NESTING_ADDED", Severity: model.SevAdvisory, File: "pkg/a.go", Line: 12, Message: "nesting 6"},
			{RuleID: "CLONE_CANDIDATE", Severity: model.SevAdvisory, File: "pkg/b.go", Line: 20, Message: "similar"},
		},
	}

	// Capture stdout for --format agent
	old := os.Stdout
	r, w, _ := os.Pipe()
	os.Stdout = w
	err := renderReportWithOpts(rep, "agent", false)
	_ = w.Close()
	os.Stdout = old
	if err != nil {
		t.Fatalf("renderReportWithOpts(agent): %v", err)
	}
	var buf bytes.Buffer
	_, _ = buf.ReadFrom(r)
	out := buf.String()
	if !strings.Contains(out, "FAIL (1 blockers, 2 advisories") || !strings.Contains(out, "BLOCKER SQL_DESTRUCTIVE_DROP db/m.sql:4") {
		t.Fatalf("unexpected agent format output:\n%s", out)
	}
	if strings.Contains(out, "DEEP_NESTING_ADDED") {
		t.Fatalf("agent format should not spam advisory details:\n%s", out)
	}
}

func TestWave16RememberLifecycleAndMCPWarmCache(t *testing.T) {
	dir := t.TempDir()
	runGitCmd := func(args ...string) {
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=test", "GIT_AUTHOR_EMAIL=t@t", "GIT_COMMITTER_NAME=test", "GIT_COMMITTER_EMAIL=t@t")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v (%s)", args, err, out)
		}
	}
	runGitCmd("init")
	_ = os.MkdirAll(filepath.Join(dir, "pkg", "auth"), 0o755)
	_ = os.WriteFile(filepath.Join(dir, "pkg", "auth", "token.go"), []byte("package auth\n// loup:invariant: Rotate tokens strictly on write.\nfunc Rotate() {}\n"), 0o644)
	runGitCmd("add", ".")
	runGitCmd("commit", "-m", "init")

	origWD, _ := os.Getwd()
	defer func() { _ = os.Chdir(origWD) }()
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	// 1. Save + Dedup + Stale entry + Prune!
	if code := cmdRemember(ctx, []string{"Never log raw bearer tokens", "--for", "pkg/auth/**"}); code != model.ExitOK {
		t.Fatalf("cmdRemember failed: %d", code)
	}
	if code := cmdRemember(ctx, []string{"Never log raw bearer tokens", "--for", "pkg/auth/**"}); code != model.ExitOK {
		t.Fatalf("cmdRemember dedup failed: %d", code)
	}
	if code := cmdRemember(ctx, []string{"Old deleted module note", "--for", "pkg/deleted/**"}); code != model.ExitOK {
		t.Fatalf("cmdRemember stale entry failed: %d", code)
	}
	rawBefore, _ := os.ReadFile(filepath.Join(dir, ".loup", "memory.jsonl"))
	if strings.Count(string(rawBefore), "Never log raw bearer tokens") != 1 {
		t.Fatalf("expected deduplication to keep 1 copy, got:\n%s", string(rawBefore))
	}
	if code := cmdRemember(ctx, []string{"--prune"}); code != model.ExitOK {
		t.Fatalf("cmdRemember --prune failed: %d", code)
	}
	rawAfter, _ := os.ReadFile(filepath.Join(dir, ".loup", "memory.jsonl"))
	if strings.Contains(string(rawAfter), "Old deleted module note") || !strings.Contains(string(rawAfter), "Never log raw bearer tokens") {
		t.Fatalf("unexpected memory.jsonl after --prune:\n%s", string(rawAfter))
	}

	// 2. MCP warm session cache + loup_impact surfaces code invariant & memory!
	cache := &mcpSessionCache{}
	rawArgs, _ := json.Marshal(map[string]any{"paths": []string{"pkg/auth/token.go"}})
	impactOut, err := runMCPImpact(ctx, rawArgs, cache)
	if err != nil {
		t.Fatalf("runMCPImpact: %v", err)
	}
	if !strings.Contains(impactOut, "Rotate tokens strictly on write") || !strings.Contains(impactOut, "Never log raw bearer tokens") {
		t.Fatalf("expected loup_impact to surface code invariant and .loup/memory.md, got:\n%s", impactOut)
	}
	// Second call hits warm cache cleanly
	if impactOut2, err := runMCPImpact(ctx, rawArgs, cache); err != nil || impactOut2 != impactOut {
		t.Fatalf("warm cache call mismatch: err=%v out=%s", err, impactOut2)
	}
}
