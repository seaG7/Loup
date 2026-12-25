package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/seaG7/Loup/internal/model"
)

func listAllFilesInDir(root string) map[string]int64 {
	out := make(map[string]int64)
	_ = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if info, sErr := d.Info(); sErr == nil {
			rel, _ := filepath.Rel(root, p)
			out[filepath.ToSlash(rel)] = info.Size()
		}
		return nil
	})
	return out
}

func TestWave6C_SterileInitUninstallAndReadOnlyZeroByteContract(t *testing.T) {
	dir := t.TempDir()
	runGit := func(args ...string) string {
		t.Helper()
		c := exec.Command("git", args...)
		c.Dir = dir
		out, err := c.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return string(out)
	}
	runGit("init", "-b", "main")
	runGit("config", "user.email", "dev@example.com")
	runGit("config", "user.name", "Dev")

	mustWrite := func(rel, body string) {
		t.Helper()
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite("go.mod", "module example.com/w6c\n\ngo 1.24\n")
	mustWrite("main.go", "package main\nfunc main() {}\n")
	// Foreign user MCP server must survive init -> uninstall untouched!
	mustWrite(".mcp.json", `{"mcpServers":{"foreign-srv":{"command":"node","args":["srv.js"]}}}`)
	runGit("add", "-A")
	runGit("commit", "-m", "init")

	origWD, _ := os.Getwd()
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })

	// 1. Strict 0-byte read-only contract: `doctor`, `doctor --context`, `init --dry-run` write 0 bytes!
	beforeRepo := listAllFilesInDir(dir)
	for _, cmdArgs := range [][]string{
		{"doctor"},
		{"doctor", "--context"},
		{"init", "--dry-run"},
	} {
		code, _, errOut := captureRunOutput(t, cmdArgs...)
		if code != model.ExitOK {
			t.Fatalf("read-only %v failed: code=%d err=%s", cmdArgs, code, errOut)
		}
	}
	afterRepo := listAllFilesInDir(dir)
	if len(beforeRepo) != len(afterRepo) {
		t.Fatalf("read-only commands wrote files! before=%d after=%d", len(beforeRepo), len(afterRepo))
	}
	if _, err := os.Stat(filepath.Join(dir, ".git", "loup")); !os.IsNotExist(err) {
		t.Fatalf("read-only commands must not create .git/loup/")
	}

	// 2. Day-1 `loup init` completes fast (< 5s) with 0 tracked changes, then `--uninstall` leaves repo sterile!
	t0 := time.Now()
	if code, _, errOut := captureRunOutput(t, "init", "--hooks", "none"); code != model.ExitOK {
		t.Fatalf("loup init failed: code=%d err=%s", code, errOut)
	}
	if elapsed := time.Since(t0); elapsed > 5*time.Second {
		t.Errorf("loup init exceeded 5s Day-1 budget: %v", elapsed)
	}
	if st := strings.TrimSpace(runGit("status", "--porcelain")); st != "" {
		t.Errorf("loup init (local default) polluted git status:\n%s", st)
	}

	// Seed user-owned .git/info/exclude line & runs.jsonl + legacy clutter to verify sterile yet safe uninstall!
	excludePath := filepath.Join(dir, ".git", "info", "exclude")
	_ = os.WriteFile(excludePath, []byte("*.local-user-ignore\n"), 0o644)
	loupCache := filepath.Join(dir, ".git", "loup")
	_ = os.WriteFile(filepath.Join(loupCache, "runs.jsonl"), []byte(`{"cmd":"check"}`+"\n"), 0o644)
	for _, clutter := range []string{
		"stop-clean.json", "stop-clean-abc.json", "session-edits-123.txt",
		"read-symmap.json", "search.cbor.zst", "filters-head-abc.cache", "hook-trace.tsv",
	} {
		_ = os.WriteFile(filepath.Join(loupCache, clutter), []byte("x"), 0o644)
	}

	if code, _, errOut := captureRunOutput(t, "init", "--uninstall"); code != model.ExitOK {
		t.Fatalf("loup init --uninstall failed: code=%d err=%s", code, errOut)
	}
	if st := strings.TrimSpace(runGit("status", "--porcelain")); st != "" {
		t.Errorf("repo not clean after init -> uninstall:\n%s", st)
	}
	if _, err := os.Stat(filepath.Join(dir, ".agents", "skills", "loup")); !os.IsNotExist(err) {
		t.Errorf("empty .agents/skills/loup directory left behind after uninstall")
	}
	if entries, err := os.ReadDir(loupCache); err == nil {
		var unexpected []string
		foundRuns := false
		for _, e := range entries {
			if e.Name() == "runs.jsonl" {
				foundRuns = true
				continue
			}
			unexpected = append(unexpected, e.Name())
		}
		if len(unexpected) > 0 {
			t.Errorf(".git/loup/ not sterile after uninstall, leftover: %v", unexpected)
		}
		if !foundRuns {
			t.Errorf("uninstall without --purge deleted user telemetry runs.jsonl")
		}
	}
	if exRaw, _ := os.ReadFile(excludePath); !strings.Contains(string(exRaw), "*.local-user-ignore") {
		t.Errorf("uninstall clobbered non-Loup line in .git/info/exclude: %s", string(exRaw))
	}
	// Foreign MCP config must still be intact!
	mcpRaw, _ := os.ReadFile(filepath.Join(dir, ".mcp.json"))
	if !strings.Contains(string(mcpRaw), "foreign-srv") {
		t.Errorf("uninstall clobbered foreign MCP server in .mcp.json: %s", string(mcpRaw))
	}
}

func TestWave6C_ZeroCommitRepoAndShallowCICloneGracefulDegradation(t *testing.T) {
	// 1. 0-commit repository (HEAD absent)
	zeroDir := t.TempDir()
	runGit := func(d string, args ...string) {
		t.Helper()
		c := exec.Command("git", args...)
		c.Dir = d
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("git %v in %s: %v\n%s", args, d, err, out)
		}
	}
	runGit(zeroDir, "init", "-b", "main")
	_ = os.WriteFile(filepath.Join(zeroDir, "go.mod"), []byte("module example.com/z0\n\ngo 1.24\n"), 0o644)
	_ = os.WriteFile(filepath.Join(zeroDir, "main.go"), []byte("package main\nfunc main() {}\n"), 0o644)

	origWD, _ := os.Getwd()
	if err := os.Chdir(zeroDir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })

	for _, cmdArgs := range [][]string{
		{"doctor"},
		{"init", "--hooks", "none"},
		{"check", "--no-record"},
		{"ci", "--no-record", "--summary-out="},
	} {
		code, _, errOut := captureRunOutput(t, cmdArgs...)
		if code != model.ExitOK {
			t.Errorf("0-commit repo %v exited %d (stderr=%s)", cmdArgs, code, errOut)
		}
	}

	// 2. Shallow CI clone (`git clone --depth 1` -> 1 commit, no parent, no remote base)
	srcDir := t.TempDir()
	runGit(srcDir, "init", "-b", "main")
	runGit(srcDir, "config", "user.email", "dev@example.com")
	runGit(srcDir, "config", "user.name", "Dev")
	_ = os.WriteFile(filepath.Join(srcDir, "go.mod"), []byte("module example.com/sh\n\ngo 1.24\n"), 0o644)
	_ = os.WriteFile(filepath.Join(srcDir, "a.go"), []byte("package main\nfunc A() int { return 1 }\n"), 0o644)
	runGit(srcDir, "add", "-A")
	runGit(srcDir, "commit", "-m", "c1")
	_ = os.WriteFile(filepath.Join(srcDir, "b.go"), []byte("package main\nfunc B() int { return 2 }\n"), 0o644)
	runGit(srcDir, "add", "-A")
	runGit(srcDir, "commit", "-m", "c2")

	shallowDir := filepath.Join(t.TempDir(), "shallow")
	runGit(srcDir, "clone", "--depth", "1", "file://"+filepath.ToSlash(srcDir), shallowDir)

	if err := os.Chdir(shallowDir); err != nil {
		t.Fatal(err)
	}
	code, _, errOut := captureRunOutput(t, "ci", "--no-record", "--summary-out=")
	if code != model.ExitOK {
		t.Errorf("shallow CI clone (fetch-depth: 1) exited %d instead of graceful PASS (stderr=%s)", code, errOut)
	}
	if !strings.Contains(errOut, "fetch-depth: 0") {
		t.Errorf("expected 1-line shallow clone warning mentioning fetch-depth: 0, got stderr=%q", errOut)
	}
	// Shallow PR with explicit --base (or GITHUB_BASE_REF) pointing to missing base ref MUST still fail closed!
	if codePR, _, _ := captureRunOutput(t, "ci", "--no-record", "--summary-out=", "--base", "nonexistent-pr-base"); codePR != model.ExitRuntimeError {
		t.Errorf("expected shallow PR with unresolvable --base to fail closed (exit 3), got %d", codePR)
	}
}
