package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/seaG7/Loup/internal/model"
)

func initTempGoRepo(t *testing.T) string {
	t.Helper()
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
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}

	runGit("init", "-b", "main")
	files := map[string]string{
		"go.mod":                   "module example.com/e2e\n\ngo 1.24\n",
		"internal/core/calc.go":    "package core\n\nfunc Add(a, b int) int { return a + b }\n",
		"internal/core/calc_test.go": "package core\n\nimport \"testing\"\n\nfunc TestAdd(t *testing.T) {\n\tif Add(1, 2) != 3 {\n\t\tt.Fatal(\"bad\")\n\t}\n}\n",
		"internal/app/main.go":     "package app\n\nimport \"example.com/e2e/internal/core\"\n\nfunc Run() int { return core.Add(2, 3) }\n",
		"migrations/001_init.sql":  "CREATE TABLE orders (id INT PRIMARY KEY);\n",
	}
	for rel, content := range files {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	runGit("add", ".")
	runGit("commit", "-m", "initial commit")
	return dir
}

func TestCLIEndToEndWorkflow(t *testing.T) {
	dir := initTempGoRepo(t)
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })

	ctx := t.Context()

	// 1. version & help & unknown command
	if code := run(ctx, []string{"version"}); code != model.ExitOK {
		t.Fatalf("version exit=%d, want 0", code)
	}
	if code := run(ctx, []string{"bogus-cmd"}); code != model.ExitRuntimeError {
		t.Fatalf("unknown cmd exit=%d, want %d", code, model.ExitRuntimeError)
	}
	if code := run(ctx, []string{"check", "--format", "xml"}); code != model.ExitRuntimeError {
		t.Fatalf("invalid format exit=%d, want %d", code, model.ExitRuntimeError)
	}

	// 2. init -> re-run init (must NOT clobber manifest!) -> doctor -> docs update -> docs check (PASS)
	if code := run(ctx, []string{"init", "--ci", "github"}); code != model.ExitOK {
		t.Fatalf("init exit=%d, want 0", code)
	}
	if code := run(ctx, []string{"init", "--ci", "github"}); code != model.ExitOK {
		t.Fatalf("second init exit=%d, want 0", code)
	}
	if code := run(ctx, []string{"doctor", "--format", "json"}); code != model.ExitOK {
		t.Fatalf("doctor exit=%d, want 0", code)
	}
	if code := run(ctx, []string{"docs", "sync"}); code != model.ExitOK {
		t.Fatalf("docs sync exit=%d, want 0", code)
	}
	if code := run(ctx, []string{"docs", "audit"}); code != model.ExitOK {
		t.Fatalf("docs audit after sync exit=%d, want 0", code)
	}

	// Verify LOUP_OFFLINE=1 blocks --from-gh fail-closed!
	t.Setenv("LOUP_OFFLINE", "1")
	if code := run(ctx, []string{"digest", "--from-gh", "owner/repo:123"}); code != model.ExitRuntimeError {
		t.Errorf("LOUP_OFFLINE=1 digest --from-gh exit=%d, want %d", code, model.ExitRuntimeError)
	}
	t.Setenv("LOUP_OFFLINE", "")

	// Verify SQL table was documented in docs/loup/DATA.md!
	dataMD, err := os.ReadFile(filepath.Join(dir, "docs", "loup", "DATA.md"))
	if err != nil {
		t.Fatalf("expected docs/loup/DATA.md: %v", err)
	}
	if len(dataMD) == 0 {
		t.Fatalf("docs/loup/DATA.md is empty")
	}

	// Commit the initial Loup setup so subsequent `loup check` runs evaluate code changes cleanly.
	gitCommit := func(msg string) {
		t.Helper()
		for _, gArgs := range [][]string{{"add", "-A"}, {"commit", "-m", msg}} {
			cmd := exec.CommandContext(ctx, "git", gArgs...)
			cmd.Dir = dir
			cmd.Env = append(os.Environ(),
				"GIT_AUTHOR_NAME=Dev", "GIT_AUTHOR_EMAIL=dev@example.com",
				"GIT_COMMITTER_NAME=Dev", "GIT_COMMITTER_EMAIL=dev@example.com",
			)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("git %v: %v\n%s", gArgs, err, string(out))
			}
		}
	}
	gitCommit("chore: setup loup")

	// 3. view, ctx, check (clean + --record + positional range), review (positional commit), stats --record, tune --proposals, rule test
	for _, cmdArgs := range [][]string{
		{"view", "--format", "ascii"},
		{"view", "--format", "mermaid"},
		{"ctx", "internal/core/calc.go"},
		{"ctx", "--budget", "800", "internal/core"},
		{"wrap", "--budget", "800", "--", "go", "version"},
		{"check", "--record", "--format", "json"},
		{"check", "--format", "json", "HEAD~1..HEAD"},
		{"review", "--format", "json", "HEAD"},
		{"stats", "--record", "--format", "markdown"},
		{"tune", "--proposals", "--format", "json"},
		{"rule", "test"},
	} {
		if code := run(ctx, cmdArgs); code != model.ExitOK {
			t.Errorf("loup %v exited %d, want 0", cmdArgs, code)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, ".git", "loup", "runs.jsonl")); err != nil {
		t.Errorf("expected runs.jsonl to be written by --record: %v", err)
	}

	// 4. Real anti-cheat check: adding t.Skip in a test MUST fail `loup check` with ExitBlocker (1)!
	if err := os.WriteFile(filepath.Join(dir, "internal", "core", "calc_test.go"), []byte("package core\n\nimport \"testing\"\n\nfunc TestAdd(t *testing.T) {\n\tt.Skip(\"later\")\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code := run(ctx, []string{"check", "--format", "json"}); code != model.ExitBlocker {
		t.Errorf("expected t.Skip cheat to exit %d, got %d", model.ExitBlocker, code)
	}

	// 5. Stale docs check MUST exit 1 (ExitBlocker) when a new source file changes the architecture!
	if err := os.WriteFile(filepath.Join(dir, "internal", "core", "extra.go"), []byte("package core\n\nfunc Sub(a, b int) int { return a - b }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code := run(ctx, []string{"docs", "check"}); code != model.ExitBlocker {
		t.Errorf("expected stale docs check to exit %d, got %d", model.ExitBlocker, code)
	}
	// 6. loup wrap MUST preserve non-zero child exit code cleanly
	if code := run(ctx, []string{"wrap", "--budget", "600", "--", "go", "test", "./does-not-exist-pkg"}); code == model.ExitOK {
		t.Errorf("expected failing loup wrap to preserve non-zero exit code, got 0")
	}

	// 5. Clean uninstall (--purge) removes everything Loup created
	if code := run(ctx, []string{"init", "--uninstall", "--purge"}); code != model.ExitOK {
		t.Fatalf("init --uninstall --purge exit=%d, want 0", code)
	}
	if _, err := os.Stat(filepath.Join(dir, "loup.toml")); !os.IsNotExist(err) {
		t.Errorf("expected loup.toml to be removed by --uninstall --purge")
	}
}
