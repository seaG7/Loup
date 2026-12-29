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

func captureRunOutput(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	oldOut, oldErr := os.Stdout, os.Stderr
	rOut, wOut, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	rErr, wErr, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout, os.Stderr = wOut, wErr

	outCh := make(chan string, 1)
	errCh := make(chan string, 1)
	go func() {
		var b bytes.Buffer
		_, _ = io.Copy(&b, rOut)
		outCh <- b.String()
	}()
	go func() {
		var b bytes.Buffer
		_, _ = io.Copy(&b, rErr)
		errCh <- b.String()
	}()

	code := run(context.Background(), args)
	_ = wOut.Close()
	_ = wErr.Close()
	os.Stdout, os.Stderr = oldOut, oldErr
	outStr := <-outCh
	errStr := <-errCh
	_ = rOut.Close()
	_ = rErr.Close()
	return code, outStr, errStr
}

func TestWave6A_HelpAllShowsExact12CanonicalCommands(t *testing.T) {
	code, out, _ := captureRunOutput(t, "help", "--all")
	if code != model.ExitOK {
		t.Fatalf("help --all exited %d", code)
	}
	want := []string{
		"init", "doctor", "check", "ci", "ctx", "test",
		"wrap", "map", "review", "stats", "kb", "hook",
	}
	var found []string
	for _, ln := range strings.Split(out, "\n") {
		if rest, ok := strings.CutPrefix(ln, "  loup "); ok {
			fields := strings.Fields(rest)
			if len(fields) > 0 {
				found = append(found, fields[0])
			}
		}
	}
	if len(found) != 12 {
		t.Fatalf("Wave 6 Exit Gate: expected exactly 12 top-level commands in `loup help --all`, got %d: %v\n%s", len(found), found, out)
	}
	for i, w := range want {
		if found[i] != w {
			t.Errorf("command[%d] = %q, want %q (all=%v)", i, found[i], w, found)
		}
	}
	if strings.Contains(out, "loup mcp") || strings.Contains(out, "docs update") {
		t.Errorf("help --all must hide frozen `mcp` and `docs update`:\n%s", out)
	}
}

func TestWave6A_UnifiedKBAndAll8HiddenAliasesNoNonTTYSideNoise(t *testing.T) {
	dir := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		c := exec.Command("git", args...)
		c.Dir = dir
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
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
	mustWrite("go.mod", "module example.com/w6a\n\ngo 1.24\n")
	mustWrite("internal/auth/token.go", "package auth\n\nfunc Issue(id string) string { return id }\n")
	mustWrite(".loup/memory.md", "- [internal/ghost/**] Legacy stale memory must stay read-only\n")
	runGit("add", "-A")
	runGit("commit", "-m", "init")

	origWD, _ := os.Getwd()
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })

	// 1. Canonical consolidated subcommands
	if code, out, _ := captureRunOutput(t, "doctor", "--context", "--format", "json"); code != model.ExitOK || !strings.Contains(out, "{") {
		t.Errorf("loup doctor --context failed: code=%d out=%s", code, out)
	}
	if code, out, _ := captureRunOutput(t, "ctx", "search", "Issue"); code != model.ExitOK || !strings.Contains(out, "Issue") {
		t.Errorf("loup ctx search failed: code=%d out=%s", code, out)
	}
	if code, _, _ := captureRunOutput(t, "check", "rule", "test"); code != model.ExitOK {
		t.Errorf("loup check rule test failed: code=%d", code)
	}
	if code, _, _ := captureRunOutput(t, "test", "changed", "--format", "json"); code != model.ExitOK {
		t.Errorf("loup test changed failed: code=%d", code)
	}
	if code, out, _ := captureRunOutput(t, "map", "--format", "ascii"); code != model.ExitOK || !strings.Contains(out, "internal/auth") {
		t.Errorf("loup map --format ascii failed: code=%d out=%s", code, out)
	}

	// 2. Unified `loup kb` (add, list, check detecting stale anchor, reverify, prune keeping memory.md read-only)
	if code, out, _ := captureRunOutput(t, "kb", "add", "Always rotate keys", "--for", "internal/auth/**", "--anchor", "internal/auth/token.go#Issue"); code != model.ExitOK || !strings.Contains(out, "internal/auth") {
		t.Fatalf("loup kb add failed: code=%d out=%s", code, out)
	}
	if code, out, _ := captureRunOutput(t, "kb", "list"); code != model.ExitOK || !strings.Contains(out, "Always rotate keys") {
		t.Errorf("loup kb list missing memory record: code=%d out=%s", code, out)
	}
	// Mutate anchored signature -> `loup kb check` must flag MEMORY_ANCHOR_STALE!
	mustWrite("internal/auth/token.go", "package auth\n\nfunc Issue(id string, ttl int) string { return id }\n")
	if code, out, _ := captureRunOutput(t, "kb", "check"); code != model.ExitOK || !strings.Contains(out, "MEMORY_ANCHOR_STALE") {
		t.Errorf("loup kb check must flag stale memory anchor: code=%d out=%s", code, out)
	}
	// Prune stale legacy entry -> `.loup/memory.md` MUST remain untouched (read-only import!)
	beforeMD, _ := os.ReadFile(filepath.Join(dir, ".loup", "memory.md"))
	if code, _, _ := captureRunOutput(t, "kb", "prune"); code != model.ExitOK {
		t.Errorf("loup kb prune failed: code=%d", code)
	}
	afterMD, _ := os.ReadFile(filepath.Join(dir, ".loup", "memory.md"))
	if string(beforeMD) != string(afterMD) {
		t.Errorf("legacy .loup/memory.md was mutated by kb prune; must remain strictly read-only")
	}

	// 2b. Reviewer 6A regressions: tombstone lifecycle (forget -> repeat forget -> prune -> revive),
	// flag-before-id `kb reverify --anchor <p#S> <id>`, `kb list --for <scope> --format json`,
	// `doctor --context=true`, and `map --format mermaid --diff working`.
	mustWrite(".loup/memory.md", "- [internal/auth/**] Legacy auth rule\n- [internal/ghost2/**] Another stale legacy rule\n")
	legacyID := ""
	if code, out, _ := captureRunOutput(t, "kb", "list", "--for", "internal/auth/**", "--format", "json"); code != model.ExitOK || !strings.Contains(out, "Legacy auth rule") {
		t.Fatalf("kb list --for --format json failed: code=%d out=%s", code, out)
	} else {
		// Extract ID of "Legacy auth rule"
		for _, rec := range strings.Split(out, `"id":`) {
			if strings.Contains(rec, "Legacy auth rule") {
				parts := strings.Split(rec, `"`)
				if len(parts) >= 2 {
					legacyID = parts[1]
				}
			}
		}
	}
	if legacyID == "" {
		t.Fatalf("failed to locate legacyID in kb list JSON")
	}
	// Forget once, forget again, then prune stale ghost2 -> Legacy auth rule MUST stay forgotten!
	if code, _, errOut := captureRunOutput(t, "kb", "forget", legacyID); code != model.ExitOK {
		t.Fatalf("first kb forget failed: %d %s", code, errOut)
	}
	if code, _, errOut := captureRunOutput(t, "kb", "forget", legacyID); code != model.ExitOK {
		t.Fatalf("repeat kb forget failed: %d %s", code, errOut)
	}
	if code, _, errOut := captureRunOutput(t, "kb", "prune"); code != model.ExitOK {
		t.Fatalf("kb prune after forget failed: %d %s", code, errOut)
	}
	if _, out, _ := captureRunOutput(t, "kb", "list", "--for", "internal/auth/**", "--format", "json"); strings.Contains(out, "Legacy auth rule") {
		t.Errorf("forgotten legacy memory was resurrected after repeat forget/prune: %s", out)
	}
	// Re-adding the exact same (scope, text) via `kb add` MUST cleanly revive it!
	if code, _, errOut := captureRunOutput(t, "kb", "add", "Legacy auth rule", "--for", "internal/auth/**"); code != model.ExitOK {
		t.Fatalf("reviving legacy memory via kb add failed: %d %s", code, errOut)
	}
	if _, out, _ := captureRunOutput(t, "kb", "list", "--for", "internal/auth/**", "--format", "json"); !strings.Contains(out, "Legacy auth rule") {
		t.Errorf("revived memory did not reappear in kb list: %s", out)
	}
	// Flag-before-id `kb reverify --anchor <p#S> <id>`
	if code, _, errOut := captureRunOutput(t, "kb", "reverify", "--anchor", "internal/auth/token.go#Issue", legacyID); code != model.ExitOK {
		t.Errorf("kb reverify with flag before id failed: %d %s", code, errOut)
	}
	// `doctor --context=true` and `map --format mermaid --diff working`
	if code, out, _ := captureRunOutput(t, "doctor", "--context=true", "--format", "json"); code != model.ExitOK || !strings.Contains(out, "{") {
		t.Errorf("doctor --context=true failed: %d %s", code, out)
	}
	if code, out, errOut := captureRunOutput(t, "map", "--format", "mermaid", "--diff", "working"); code != model.ExitOK || !strings.Contains(out, "mermaid") {
		t.Errorf("map --format mermaid --diff working failed: %d out=%s err=%s", code, out, errOut)
	}

	// 3. All 8 removed legacy aliases fail closed with ExitRuntimeError while canonical commands succeed!
	removedAliases := [][]string{
		{"baseline", "capture", "--allow-dirty"},
		{"rule", "test"},
		{"search", "Issue"},
		{"changed", "--format", "json"},
		{"digest", "--stdin"},
		{"view", "--format", "ascii"},
		{"remember", "--list"},
		{"docs", "audit", "--format", "json"},
	}
	for _, ac := range removedAliases {
		code, _, errOut := captureRunOutput(t, ac...)
		if code != model.ExitRuntimeError || !strings.Contains(errOut, "unknown command") {
			t.Errorf("removed legacy alias %v should fail closed with unknown command, got exit=%d stderr=%q", ac, code, errOut)
		}
	}
	canonicalCases := [][]string{
		{"check", "baseline", "capture", "--allow-dirty"},
		{"check", "rule", "test"},
		{"ctx", "search", "Issue"},
		{"test", "changed", "--format", "json"},
		{"wrap", "--stdin"},
		{"map", "--format", "ascii"},
		{"kb", "list"},
		{"doctor", "--context", "--format", "json"},
	}
	for _, cc := range canonicalCases {
		oldIn := os.Stdin
		if cc[0] == "wrap" {
			rIn, wIn, _ := os.Pipe()
			_ = wIn.Close()
			os.Stdin = rIn
		}
		code, _, errOut := captureRunOutput(t, cc...)
		if cc[0] == "wrap" {
			_ = os.Stdin.Close()
			os.Stdin = oldIn
		}
		if code != model.ExitOK {
			t.Errorf("canonical command %v failed with exit %d (stderr=%q)", cc, code, errOut)
		}
	}
}
