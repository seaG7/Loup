package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/docindex"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/hooks"
	"github.com/seaG7/Loup/internal/model"
)

func initTempGitRepoSpec15(t *testing.T, files map[string]string) string {
	t.Helper()
	ctx := t.Context()
	dir := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.CommandContext(ctx, "git", args...)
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
	for rel, content := range files {
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	runGit("add", "-A")
	runGit("commit", "-m", "initial commit")
	return dir
}

func captureRunSpec15(t *testing.T, dir string, args []string) (int, string, string) {
	t.Helper()
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chdir(origWD) }()

	origOut, origErr := os.Stdout, os.Stderr
	rOut, wOut, _ := os.Pipe()
	rErr, wErr, _ := os.Pipe()
	os.Stdout, os.Stderr = wOut, wErr

	outCh := make(chan string, 1)
	errCh := make(chan string, 1)
	go func() { var b bytes.Buffer; _, _ = io.Copy(&b, rOut); outCh <- b.String() }()
	go func() { var b bytes.Buffer; _, _ = io.Copy(&b, rErr); errCh <- b.String() }()

	code := run(t.Context(), args)

	_ = wOut.Close()
	_ = wErr.Close()
	os.Stdout, os.Stderr = origOut, origErr
	return code, <-outCh, <-errCh
}

func TestSpec15_CtxSymbolBatchRefsAndTrace(t *testing.T) {
	dir := initTempGitRepoSpec15(t, map[string]string{
		"go.mod": "module example.com/symdemo\n\ngo 1.24\n",
		"pkg/calc.go": strings.Join([]string{
			"package pkg",
			"",
			"import \"fmt\"",
			"",
			"func Add(a, b int) int {",
			"\treturn a + b",
			"}",
			"",
			"func Mul(a, b int) int {",
			"\tfmt.Sprintf(\"%d\", a*b)",
			"\treturn a * b",
			"}",
			"",
		}, "\n"),
		"cmd/app/main.go": strings.Join([]string{
			"package main",
			"",
			"import \"example.com/symdemo/pkg\"",
			"",
			"func Run() int {",
			"\treturn pkg.Add(2, 3)",
			"}",
			"",
		}, "\n"),
	})

	// 1. Batch surgical read of 2 symbols in 1 CLI invocation (with compact Imports summary!)
	code, out, errOut := captureRunSpec15(t, dir, []string{"ctx", "pkg/calc.go#Add", "pkg/calc.go#Mul"})
	if code != model.ExitOK {
		t.Fatalf("ctx batch symbol read failed (%d): stderr=%s", code, errOut)
	}
	if !strings.Contains(out, "=== pkg/calc.go#Add") || !strings.Contains(out, "=== pkg/calc.go#Mul") || !strings.Contains(out, "Imports: fmt") {
		t.Fatalf("expected batch symbols + Imports summary, got:\n%s", out)
	}

	// 2. Reject `#L1-L2` as a symbol target (P1-1)
	if _, ok := parseSymbolTarget(dir, "pkg/calc.go#L1-L5"); ok {
		t.Fatalf("expected #L1-L5 to be rejected as line-range, not symbol")
	}

	// 3. `--refs` resolves 1-hop caller in cmd/app/main.go
	code, out, errOut = captureRunSpec15(t, dir, []string{"ctx", "--refs", "pkg/calc.go#Add"})
	if code != model.ExitOK || !strings.Contains(out, "cmd/app/main.go") {
		t.Fatalf("ctx --refs failed (code=%d stderr=%s):\n%s", code, errOut, out)
	}

	// 4. `--trace` resolves outgoing call chain Run -> Add
	code, out, errOut = captureRunSpec15(t, dir, []string{"ctx", "--trace", "cmd/app/main.go#Run", "--depth", "2"})
	if code != model.ExitOK || !strings.Contains(out, "pkg/calc.go#Add") {
		t.Fatalf("ctx --trace failed (code=%d stderr=%s):\n%s", code, errOut, out)
	}
}

func TestSpec15_MonorepoTestRunnerAndWrapperTrust(t *testing.T) {
	dir := initTempGitRepoSpec15(t, map[string]string{
		"services/api/go.mod":      "module example.com/services/api\n\ngo 1.24\n",
		"services/api/api.go":      "package api\n\nfunc Health() string { return \"ok\" }\n",
		"services/api/api_test.go": "package api\n\nimport \"testing\"\n\nfunc TestHealth(t *testing.T) { if Health() != \"ok\" { t.Fatal(\"bad\") } }\n",
		"gradlew":                  "#!/bin/sh\necho clean\n",
	})

	// Modify services/api/api.go so `loup test` targets the sub-module cleanly without root go.mod!
	if err := os.WriteFile(filepath.Join(dir, "services", "api", "api.go"), []byte("package api\n\nfunc Health() string { return \"ok\" } // changed\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	code, out, errOut := captureRunSpec15(t, dir, []string{"test", "--dry-run"})
	if code != model.ExitOK || !strings.Contains(out, "cd services/api && go test") {
		t.Fatalf("expected monorepo cd services/api && go test in dry-run (code=%d stderr=%s):\n%s", code, errOut, out)
	}

	code, out, errOut = captureRunSpec15(t, dir, []string{"test", "--no-record"})
	if code != model.ExitOK || (!strings.Contains(out, "loup test PASS:") && !strings.Contains(out, "ok  \texample.com/services/api")) {
		t.Fatalf("expected real monorepo `loup test` to PASS without inflation (code=%d stderr=%s):\n%s", code, errOut, out)
	}

	// Tamper with `./gradlew` and confirm BaseRef wrapper trust rejects it (P0-5)!
	repo, err := gitrepo.Open(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if !isLocalWrapperCleanAgainstBase(t.Context(), repo, "HEAD", "", "./gradlew") {
		t.Fatalf("clean ./gradlew vs HEAD should be trusted")
	}
	_ = os.WriteFile(filepath.Join(dir, "gradlew"), []byte("#!/bin/sh\necho pwned\n"), 0o644)
	if isLocalWrapperCleanAgainstBase(t.Context(), repo, "HEAD", "", "./gradlew") {
		t.Fatalf("modified ./gradlew vs HEAD MUST be refused!")
	}
	if isLocalWrapperCleanAgainstBase(t.Context(), repo, "", "", "./gradlew") {
		t.Fatalf("empty diffBase MUST fail closed on local wrappers!")
	}
}

func TestSpec15_DocsAuditZeroWriteAndMigrateRoundTrip(t *testing.T) {
	var billingLines []string
	billingLines = append(billingLines, "## Billing Module")
	for i := 0; i < 40; i++ {
		billingLines = append(billingLines,
			"When editing `billing/invoice.go`, always preserve idempotency keys, immutable ledger rows, int64 minor currency units, and exponential webhook retry backoff capped at 30 minutes across every transition.",
		)
	}
	bloatedAgents := strings.Join([]string{
		"# Project Agent Guide",
		"",
		"## Architecture",
		"This repository uses `pkg.Compute` across internal modules.",
		"Keep handlers pure and deterministic.",
		"",
		strings.Join(billingLines, "\n"),
		"",
	}, "\n")
	dir := initTempGitRepoSpec15(t, map[string]string{
		"go.mod":             "module example.com/docdemo\n\ngo 1.24\n",
		"billing/invoice.go": "package billing\n\nfunc Compute() int { return 1 }\n",
		"AGENTS.md":          bloatedAgents,
	})

	// 1. Strict 0-write guarantee on Day-0 `loup docs audit` (`.git/loup` MUST NOT be created!)
	code, _, errOut := captureRunSpec15(t, dir, []string{"docs", "audit"})
	if code != model.ExitOK {
		t.Fatalf("docs audit failed (%d): %s", code, errOut)
	}
	if _, statErr := os.Stat(filepath.Join(dir, ".git", "loup")); !os.IsNotExist(statErr) {
		t.Fatalf("loup docs audit violated 0-write guarantee: created .git/loup!")
	}

	// 2. `--migrate --apply` writes canonical `applies_to:\n  paths:` parseable by `docindex.ParseKBNote`!
	code, _, errOut = captureRunSpec15(t, dir, []string{"docs", "audit", "--migrate", "--apply"})
	if code != model.ExitOK {
		t.Fatalf("docs audit --migrate --apply failed (%d): %s", code, errOut)
	}
	kbEntries, err := os.ReadDir(filepath.Join(dir, "docs", "kb"))
	if err != nil || len(kbEntries) == 0 {
		t.Fatalf("expected migrated KB note under docs/kb/, err=%v entries=%v", err, kbEntries)
	}
	relKB := "docs/kb/" + kbEntries[0].Name()
	rawKB, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(relKB)))
	if err != nil {
		t.Fatal(err)
	}
	note, ok := docindex.ParseKBNote(relKB, rawKB, nil)
	if !ok || !note.ExplicitApplies || len(note.AppliesPaths) == 0 {
		t.Fatalf("migrated KB note failed docindex.ParseKBNote round-trip: ok=%v explicit=%v paths=%v\n%s",
			ok, note.ExplicitApplies, note.AppliesPaths, string(rawKB))
	}
}

func TestSpec15_LocalInitUninstallZeroGitFootprint(t *testing.T) {
	dir := initTempGitRepoSpec15(t, map[string]string{
		"go.mod":  "module example.com/zerofoot\n\ngo 1.24\n",
		"main.go": "package main\n\nfunc main() {}\n",
	})
	// Seed a local .claude dir so local hooks are installed and excluded cleanly via .git/info/exclude!
	_ = os.MkdirAll(filepath.Join(dir, ".claude"), 0o755)

	code, _, errOut := captureRunSpec15(t, dir, []string{"init"})
	if code != model.ExitOK {
		t.Fatalf("loup init (local) failed (%d): %s", code, errOut)
	}
	gitStatus := func() string {
		cmd := exec.CommandContext(t.Context(), "git", "status", "--porcelain")
		cmd.Dir = dir
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git status failed: %v\n%s", err, string(out))
		}
		return strings.TrimSpace(string(out))
	}
	if st := gitStatus(); st != "" {
		t.Fatalf("default local `loup init` dirtied git status:\n%s", st)
	}

	code, _, errOut = captureRunSpec15(t, dir, []string{"init", "--uninstall"})
	if code != model.ExitOK {
		t.Fatalf("loup init --uninstall failed (%d): %s", code, errOut)
	}
	if st := gitStatus(); st != "" {
		t.Fatalf("`loup init --uninstall` left dirty git status:\n%s", st)
	}
	if _, err := os.Stat(filepath.Join(dir, ".git", "loup", "local.toml")); !os.IsNotExist(err) {
		t.Fatalf("uninstall did not remove .git/loup/local.toml")
	}
}

func TestSpec15_CIMultiSinkAndShallowCloneFailClosed(t *testing.T) {
	dir := initTempGitRepoSpec15(t, map[string]string{
		"go.mod":  "module example.com/cidemo\n\ngo 1.24\n",
		"calc.go": "package cidemo\n\nfunc Add(a, b int) int { return a + b }\n",
	})
	// Add a second commit so HEAD~1..HEAD has a real diff.
	if err := os.WriteFile(filepath.Join(dir, "calc.go"), []byte("package cidemo\n\nfunc Add(a, b int) int { return a + b }\nfunc Sub(a, b int) int { return a - b }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, gArgs := range [][]string{{"add", "-A"}, {"commit", "-m", "add Sub"}} {
		cmd := exec.CommandContext(t.Context(), "git", gArgs...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Dev", "GIT_AUTHOR_EMAIL=dev@example.com",
			"GIT_COMMITTER_NAME=Dev", "GIT_COMMITTER_EMAIL=dev@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", gArgs, err, string(out))
		}
	}

	sinkDir := t.TempDir()
	sarifPath := filepath.Join(sinkDir, "out.sarif")
	fixPath := filepath.Join(sinkDir, "fix.json")
	receiptPath := filepath.Join(sinkDir, "receipt.json")
	reviewPath := filepath.Join(sinkDir, "review.md")
	changedPath := filepath.Join(sinkDir, "changed.txt")

	code, _, errOut := captureRunSpec15(t, dir, []string{
		"ci", "HEAD~1..HEAD",
		"--sarif-out", sarifPath,
		"--fix-packet-out", fixPath,
		"--receipt-out", receiptPath,
		"--review-out", reviewPath,
		"--changed-tests-out", changedPath,
		"--format", "json",
	})
	if code != model.ExitOK {
		t.Fatalf("loup ci multi-sink failed (%d): %s", code, errOut)
	}
	for _, p := range []string{sarifPath, fixPath, receiptPath, reviewPath, changedPath} {
		info, err := os.Stat(p)
		if err != nil || info.Size() == 0 {
			t.Fatalf("expected non-empty CI sink artifact %s (err=%v)", p, err)
		}
	}

	// Shallow clone (`--depth 1`) on `push` CI (without explicit --base / GITHUB_BASE_REF)
	// degrades safely to empty-tree diff with a 1-line fetch-depth: 0 warning (no false exit 3).
	shallowDir := filepath.Join(t.TempDir(), "shallow")
	fileURL := "file:///" + strings.TrimPrefix(filepath.ToSlash(dir), "/")
	cloneCmd := exec.CommandContext(t.Context(), "git", "clone", "--depth", "1", fileURL, shallowDir)
	if out, err := cloneCmd.CombinedOutput(); err != nil {
		t.Fatalf("git clone --depth 1 failed: %v\n%s", err, string(out))
	}
	t.Setenv("GITHUB_EVENT_NAME", "push")
	t.Setenv("GITHUB_BASE_REF", "")
	code, _, errOut = captureRunSpec15(t, shallowDir, []string{"ci"})
	if code != model.ExitOK || !strings.Contains(errOut, "fetch-depth: 0") {
		t.Fatalf("expected shallow clone push CI to warn (fetch-depth: 0) and run safely (exit 0), got code=%d stderr=%s", code, errOut)
	}
	// Explicit PR base on a shallow clone where base ref is missing MUST still fail closed (exit 3).
	t.Setenv("GITHUB_EVENT_NAME", "pull_request")
	t.Setenv("GITHUB_BASE_REF", "missing-base-branch")
	code, _, errOut = captureRunSpec15(t, shallowDir, []string{"ci"})
	if code != model.ExitRuntimeError {
		t.Fatalf("expected shallow clone PR CI with missing base ref to fail closed (exit 3), got code=%d stderr=%s", code, errOut)
	}
}

func TestSpec15_UniversalHookAdaptersRoundTrip(t *testing.T) {
	dir := initTempGitRepoSpec15(t, map[string]string{
		"go.mod": "module example.com/hooksdemo\n\ngo 1.24\n",
		"app.go": "package app\n\nfunc Run() {}\n",
	})

	// 1. Install Tier-1 native harnesses (claude, codex, antigravity, cursor) in repo scope
	for _, ag := range []string{"claude", "codex", "antigravity", "cursor"} {
		res, err := hooks.InstallWithProfile(dir, ag, "repo", "minimal", false)
		if err != nil || len(res.Files) != 1 {
			t.Fatalf("InstallWithProfile(%s) failed: res=%+v err=%v", ag, res, err)
		}
	}
	// Tier-2 agents (gemini, windsurf, grok, opencode) are no longer generated as native hooks (use SKILL.md + CLI)
	for _, ag := range []string{"gemini", "windsurf", "grok", "opencode"} {
		if _, err := hooks.InstallWithProfile(dir, ag, "repo", "minimal", false); err == nil {
			t.Fatalf("expected Tier-2 agent %q to be rejected by InstallWithProfile", ag)
		}
	}

	// Verify Antigravity `Stop` is a FLAT array (no matcher wrapper) and `PreToolUse` is grouped!
	rawAgy, err := os.ReadFile(filepath.Join(dir, ".agents", "hooks.json"))
	if err != nil {
		t.Fatal(err)
	}
	var agyDoc map[string]any
	if err := json.Unmarshal(rawAgy, &agyDoc); err != nil {
		t.Fatalf("invalid .agents/hooks.json: %v", err)
	}
	loupAgy, _ := agyDoc["loup"].(map[string]any)
	stopArr, _ := loupAgy["Stop"].([]any)
	if len(stopArr) != 1 {
		t.Fatalf("expected flat 1-element Stop array in Antigravity hooks.json, got: %s", string(rawAgy))
	}
	if first, _ := stopArr[0].(map[string]any); first["command"] == nil || first["matcher"] != nil {
		t.Fatalf("Antigravity Stop entry MUST be flat command object (no matcher): %v", first)
	}

	// 2. Verify stdin parsing + protocol output across Antigravity, Gemini, Cursor, Windsurf, Grok!
	agyEv := hooks.ParseEvent([]byte(`{"toolCall":{"name":"run_command","args":{"CommandLine":"rm -rf /"}},"conversationId":"conv-42","continuationActive":true}`))
	if agyEv.ExtractCommand() != "rm -rf /" || agyEv.ConversationID != "conv-42" || !agyEv.StopHookActive {
		t.Fatalf("Antigravity camelCase ParseEvent failed: %+v", agyEv)
	}
	repo, _ := gitrepo.Open(context.Background(), dir)
	decBlock := hooks.HandlePre(context.Background(), repo, config.Default(), hooks.Event{
		Agent:    "antigravity",
		ToolName: "run_command",
		ToolInput: map[string]any{
			"CommandLine": "rm -rf /",
		},
	}, nil)
	if !decBlock.Blocked {
		t.Fatalf("expected Antigravity destructive CommandLine to be blocked")
	}
	exitAgy, outAgy, _ := hooks.FormatAgentOutput("antigravity", "pre", decBlock)
	if exitAgy != 0 || !strings.Contains(outAgy, `"decision":"deny"`) {
		t.Fatalf("Antigravity pre deny mismatch: exit=%d out=%s", exitAgy, outAgy)
	}
	exitAgyStop, outAgyStop, _ := hooks.FormatAgentOutput("antigravity", "stop", decBlock)
	if exitAgyStop != 0 || !strings.Contains(outAgyStop, `"decision":"continue"`) {
		t.Fatalf("Antigravity stop block mismatch: exit=%d out=%s", exitAgyStop, outAgyStop)
	}

	// Gemini MUST emit valid JSON on exit 0 for block, JIT allow, and clean allow!
	exitGemClean, outGemClean, _ := hooks.FormatAgentOutput("gemini", "pre", hooks.Decision{})
	if exitGemClean != 0 || outGemClean != `{"decision":"allow"}` {
		t.Fatalf("Gemini clean allow mismatch: exit=%d out=%s", exitGemClean, outGemClean)
	}
	exitGemJIT, outGemJIT, _ := hooks.FormatAgentOutput("gemini", "pre", hooks.Decision{AdditionalContext: "keep pure", StdoutJSON: `{"claude":"ignored"}`})
	if exitGemJIT != 0 || !strings.Contains(outGemJIT, `"additionalContext":"keep pure"`) {
		t.Fatalf("Gemini JIT allow mismatch: exit=%d out=%s", exitGemJIT, outGemJIT)
	}

	// Cursor P0-2: AdditionalContext MUST take priority over Claude-shaped StdoutJSON!
	exitCurJIT, outCurJIT, _ := hooks.FormatAgentOutput("cursor", "pre", hooks.Decision{AdditionalContext: "invariant X", StdoutJSON: `{"hookSpecificOutput":{"hookEventName":"PreToolUse"}}`})
	if exitCurJIT != 0 || !strings.Contains(outCurJIT, `"additional_context":"invariant X"`) || strings.Contains(outCurJIT, "hookSpecificOutput") {
		t.Fatalf("Cursor P0-2 AdditionalContext mismatch: exit=%d out=%s", exitCurJIT, outCurJIT)
	}

	// Windsurf & Grok: exit 2 + stderr on block, clean exit 0 on allow!
	for _, ag := range []string{"windsurf", "grok"} {
		ec, _, se := hooks.FormatAgentOutput(ag, "pre", decBlock)
		if ec != hooks.ExitHookBlock || se == "" {
			t.Fatalf("%s block mismatch: exit=%d stderr=%q", ag, ec, se)
		}
		ec2, so2, se2 := hooks.FormatAgentOutput(ag, "pre", hooks.Decision{StdoutJSON: `{"claude":"ignored"}`})
		if ec2 != 0 || so2 != "" || se2 != "" {
			t.Fatalf("%s allow leaked output: exit=%d out=%q err=%q", ag, ec2, so2, se2)
		}
	}

	// 3. Clean uninstall removes Tier-1 AND legacy Tier-2 hook files cleanly!
	_ = os.MkdirAll(filepath.Join(dir, ".opencode", "plugins"), 0o755)
	_ = os.WriteFile(filepath.Join(dir, ".opencode", "plugins", "loup-hook.js"), []byte("// legacy"), 0o644)
	for _, ag := range []string{"claude", "codex", "antigravity", "cursor", "opencode"} {
		if _, err := hooks.UninstallWithScope(dir, ag, "repo"); err != nil {
			t.Fatalf("UninstallWithScope(%s) failed: %v", ag, err)
		}
	}
	for _, rel := range []string{".claude/settings.json", ".codex/hooks.json", ".agents/hooks.json", ".cursor/hooks.json", ".opencode/plugins/loup-hook.js"} {
		if _, err := os.Stat(filepath.Join(dir, filepath.FromSlash(rel))); !os.IsNotExist(err) {
			t.Fatalf("uninstall did not remove %s", rel)
		}
	}
}
