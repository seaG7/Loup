package main

import (
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seaG7/Loup/internal/model"
)

func TestWave47_S4_CtxSkeletonPromptMixedBatchAndKBInvariantsRebind(t *testing.T) {
	dir := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		c := exec.Command("git", args...)
		c.Dir = dir
		c.Env = append(os.Environ(), "GIT_AUTHOR_NAME=Dev", "GIT_AUTHOR_EMAIL=d@e.com", "GIT_COMMITTER_NAME=Dev", "GIT_COMMITTER_EMAIL=d@e.com")
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}
	runGit("init", "-b", "main")
	_ = os.MkdirAll(filepath.Join(dir, "pkg"), 0o755)
	_ = os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/w47\ngo 1.24\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "pkg", "calc.go"), []byte("package pkg\n// loup:invariant: never divide by zero\nfunc Add(a, b int) int {\n\treturn a + b\n}\nfunc Mul(a, b int) int {\n\treturn a * b\n}\n"), 0o644)
	runGit("add", ".")
	runGit("commit", "-m", "init")

	origDir, _ := os.Getwd()
	_ = os.Chdir(dir)
	defer func() { _ = os.Chdir(origDir) }()

	capture := func(args ...string) (int, string) {
		t.Helper()
		oldOut := os.Stdout
		r, w, _ := os.Pipe()
		os.Stdout = w
		code := run(context.Background(), args)
		_ = w.Close()
		os.Stdout = oldOut
		var buf bytes.Buffer
		_, _ = io.Copy(&buf, r)
		_ = r.Close()
		return code, buf.String()
	}

	// 1. `loup ctx --skeleton --prompt pkg` (<40ms, zero full-repo graph build!)
	code, skelOut := capture("ctx", "--skeleton", "--prompt", "pkg")
	if code != model.ExitOK || !strings.Contains(skelOut, `<loup_context mode="skeleton">`) || !strings.Contains(skelOut, "Add") {
		t.Fatalf("ctx --skeleton --prompt failed: code=%d out=%q", code, skelOut)
	}

	// 2. Unified mixed surgical batch (`file#Sym` + `file#L1-L4`)
	code, batchOut := capture("ctx", "--prompt", "pkg/calc.go#Add", "pkg/calc.go#L1-L4")
	if code != model.ExitOK || !strings.Contains(batchOut, `<loup_context mode="surgical-batch">`) || !strings.Contains(batchOut, "return a + b") {
		t.Fatalf("unified surgical batch failed: code=%d out=%q", code, batchOut)
	}

	// 3. `loup kb list` & `loup kb check` surface `// loup:invariant:`
	code, kbListOut := capture("kb", "list")
	if code != model.ExitOK || !strings.Contains(kbListOut, "never divide by zero") {
		t.Fatalf("kb list must surface // loup:invariant:, got code=%d out=%q", code, kbListOut)
	}
	code, kbCheckOut := capture("kb", "check")
	if code != model.ExitOK || !strings.Contains(kbCheckOut, "1 code invariant(s) verified") {
		t.Fatalf("kb check must report verified code invariants, got code=%d out=%q", code, kbCheckOut)
	}

	// 4. `loup kb reverify --stale --rebind` re-anchors moved symbol cleanly!
	code, _ = capture("kb", "add", "Add must stay pure", "--for", "pkg/**", "--anchor", "pkg/calc.go#Add")
	if code != model.ExitOK {
		t.Fatalf("kb add failed: %d", code)
	}
	// Move Add to pkg/math.go
	_ = os.WriteFile(filepath.Join(dir, "pkg", "calc.go"), []byte("package pkg\nfunc Mul(a, b int) int { return a * b }\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "pkg", "math.go"), []byte("package pkg\nfunc Add(a, b int) int { return a + b }\n"), 0o644)
	code, rebOut := capture("kb", "reverify", "--stale", "--rebind")
	if code != model.ExitOK || !strings.Contains(rebOut, "rebound: pkg/calc.go#Add -> pkg/math.go#Add") {
		t.Fatalf("kb reverify --stale --rebind failed: code=%d out=%q", code, rebOut)
	}

	// 5. MF-8: `--rebind` refuses to rebind a prod anchor into a `_test.go` file!
	_ = os.WriteFile(filepath.Join(dir, "pkg", "math.go"), []byte("package pkg\nfunc Other() {}\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "pkg", "math_test.go"), []byte("package pkg\nfunc Add(a, b int) int { return a + b }\n"), 0o644)
	code, rebTestOut := capture("kb", "reverify", "--stale", "--rebind")
	if code != model.ExitOK || strings.Contains(rebTestOut, "math_test.go#Add") {
		t.Fatalf("MF-8 --rebind must never rebind a prod anchor into a test file, got code=%d out=%q", code, rebTestOut)
	}

	// 6. MF-1: `ctx --skeleton` rejects outside-repo traversal paths cleanly
	code, _ = capture("ctx", "--skeleton", "../../outside")
	if code == model.ExitOK {
		t.Fatalf("MF-1 ctx --skeleton must reject outside-repo path traversal")
	}

	// 7. MF-13: last-error cache is branch-scoped and cleared cleanly
	stateDir := filepath.Join(dir, ".git", "loup")
	saveLastErrorLogWithBranch(stateDir, "main", []byte("FAIL pkg/calc_test.go:10\n"))
	rawErr, br, rErr := readLastErrorLogWithBranch(stateDir)
	if rErr != nil || br != "main" || !strings.Contains(string(rawErr), "FAIL pkg/calc_test.go:10") {
		t.Fatalf("MF-13 expected branch-tagged last error, got err=%v br=%q raw=%q", rErr, br, string(rawErr))
	}
	clearLastErrorLog(stateDir)
	if _, _, cErr := readLastErrorLogWithBranch(stateDir); cErr == nil {
		t.Fatalf("MF-13 clearLastErrorLog must remove cached error log")
	}
}
