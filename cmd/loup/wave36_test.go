package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
)

func TestWave36_GitInstallRespectsCoreHooksPath(t *testing.T) {
	dir := initTempGitRepoSpec15(t, map[string]string{
		"main.go": "package main\nfunc main() {}\n",
	})
	cmd := exec.CommandContext(t.Context(), "git", "-C", dir, "config", "core.hooksPath", ".husky")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git config core.hooksPath failed: %v\n%s", err, string(out))
	}
	code, out, errOut := captureRunSpec15(t, dir, []string{"hook", "git-install"})
	if code != model.ExitOK {
		t.Fatalf("loup hook git-install failed (%d): %s\n%s", code, errOut, out)
	}
	if !strings.Contains(out, ".husky/pre-commit") {
		t.Fatalf("expected Husky integration guidance in output, got:\n%s", out)
	}
	// Must NOT write an ignored `.git/hooks/pre-commit`!
	if raw, err := os.ReadFile(filepath.Join(dir, ".git", "hooks", "pre-commit")); err == nil && strings.Contains(string(raw), "LOUP-PRE-COMMIT-START") {
		t.Fatalf("expected git-install NOT to write ignored .git/hooks/pre-commit when core.hooksPath is set")
	}
}

func TestWave36_UnifiedKBJSONTombstoneTagStrictAnchorAndHandoff(t *testing.T) {
	dir := initTempGitRepoSpec15(t, map[string]string{
		"internal/auth/token.go": "package auth\nfunc VerifyToken() bool { return true }\n",
		"docs/kb/auth.md":        "---\nid: auth-kb\ntitle: Auth KB\nstatus: active\ntags:\n  - security\napplies_to:\n  paths:\n    - internal/auth/**\n---\nAlways check exp.\n",
	})

	// 1. Strict --anchor validation rejects missing symbol/file!
	if code, _, _ := captureRunSpec15(t, dir, []string{"kb", "add", "Bad anchor test", "--for", "internal/auth/**", "--anchor", "internal/auth/token.go#DoesNotExist"}); code == model.ExitOK {
		t.Fatalf("expected strict --anchor validation to reject missing symbol")
	}

	// 2. Valid --anchor + --tag succeeds!
	if code, _, errOut := captureRunSpec15(t, dir, []string{"kb", "add", "Never skip VerifyToken", "--for", "internal/auth/**", "--tag", "security", "--anchor", "internal/auth/token.go#VerifyToken"}); code != model.ExitOK {
		t.Fatalf("kb add with valid --anchor and --tag failed (%d): %s", code, errOut)
	}

	// 3. Unified `loup kb list --format json` returns BOTH notes and memories in one object!
	code, out, errOut := captureRunSpec15(t, dir, []string{"kb", "list", "--tag", "security", "--format", "json"})
	if code != model.ExitOK {
		t.Fatalf("kb list --format json failed (%d): %s", code, errOut)
	}
	var unified struct {
		Notes    []model.KBNote       `json:"notes"`
		Memories []model.MemoryRecord `json:"memories"`
	}
	if err := json.Unmarshal([]byte(out), &unified); err != nil {
		t.Fatalf("expected unified {notes, memories} JSON object, got err=%v raw:\n%s", err, out)
	}
	if len(unified.Notes) != 1 || len(unified.Memories) != 1 {
		t.Fatalf("expected 1 note and 1 tagged memory, got notes=%d memories=%d", len(unified.Notes), len(unified.Memories))
	}
	memID := unified.Memories[0].ID

	// 4. `loup kb forget <id>` appends a merge-safe tombstone line (preserving original active line above it!)
	if code, _, errOut := captureRunSpec15(t, dir, []string{"kb", "forget", memID}); code != model.ExitOK {
		t.Fatalf("kb forget failed (%d): %s", code, errOut)
	}
	jsonlRaw, err := os.ReadFile(filepath.Join(dir, ".loup", "memory.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(jsonlRaw)), "\n")
	if len(lines) < 2 || !strings.Contains(lines[len(lines)-1], `"status":"decayed"`) {
		t.Fatalf("expected append-only decayed tombstone line in .loup/memory.jsonl, got:\n%s", string(jsonlRaw))
	}

	// 5. `loup kb check` detects corrupt JSONL lines AND dead --for scopes!
	_ = os.WriteFile(filepath.Join(dir, ".loup", "memory.jsonl"),
		append(jsonlRaw, []byte("{corrupt json line\n"+`{"id":"m-dead01","kind":"invariant","scope":"does/not/exist/**","text":"Dead rule","status":"active"}`+"\n")...),
		0o644)
	code, chkOut, _ := captureRunSpec15(t, dir, []string{"kb", "check", "--format", "json"})
	if code != model.ExitOK {
		t.Fatalf("kb check failed (%d): %s", code, chkOut)
	}
	if !strings.Contains(chkOut, "MEMORY_JSONL_CORRUPT") || !strings.Contains(chkOut, "MEMORY_SCOPE_DEAD") {
		t.Fatalf("expected MEMORY_JSONL_CORRUPT and MEMORY_SCOPE_DEAD in kb check output, got:\n%s", chkOut)
	}

	// 6. `loup kb handoff` add / --list / --clear
	if code, _, errOut := captureRunSpec15(t, dir, []string{"kb", "handoff", "Investigating token rotation"}); code != model.ExitOK {
		t.Fatalf("kb handoff add failed (%d): %s", code, errOut)
	}
	if code, out, _ := captureRunSpec15(t, dir, []string{"kb", "handoff", "--list"}); code != model.ExitOK || !strings.Contains(out, "Investigating token rotation") {
		t.Fatalf("kb handoff --list failed (%d): %s", code, out)
	}
	if code, _, errOut := captureRunSpec15(t, dir, []string{"kb", "handoff", "--clear"}); code != model.ExitOK {
		t.Fatalf("kb handoff --clear failed (%d): %s", code, errOut)
	}
	if code, out, _ := captureRunSpec15(t, dir, []string{"kb", "handoff", "--list"}); code != model.ExitOK || !strings.Contains(out, "0 saved handoff") {
		t.Fatalf("expected 0 handoffs after --clear, got (%d): %s", code, out)
	}
}

func TestWave36_CustomTestCmdTemplateAndPolyglotMatrix(t *testing.T) {
	parts := expandCustomTestCmdTemplate("pytest -q {files}", []string{"tests/test_a.py", "tests/test_b.py"})
	if len(parts) != 4 || parts[2] != "tests/test_a.py" || parts[3] != "tests/test_b.py" {
		t.Fatalf("unexpected {files} expansion: %v", parts)
	}
	pkgParts := expandCustomTestCmdTemplate("go test {packages}", []string{"pkg/a/a_test.go", "pkg/a/b_test.go", "pkg/c/c_test.go"})
	if len(pkgParts) != 4 || pkgParts[2] != "./pkg/a" || pkgParts[3] != "./pkg/c" {
		t.Fatalf("unexpected {packages} expansion: %v", pkgParts)
	}
	if nilParts := expandCustomTestCmdTemplate("pytest {files}", nil); nilParts != nil {
		t.Fatalf("expected nil expansion when {files} has 0 paired tests, got %v", nilParts)
	}

	dir := initTempGitRepoSpec15(t, map[string]string{
		"go.mod":                 "module example.com/poly\n",
		"pkg/math/math.go":       "package math\nfunc Add(a, b int) int { return a + b }\n",
		"pkg/math/math_test.go":  "package math\nimport \"testing\"\nfunc TestAdd(t *testing.T) { if Add(1,2) != 3 { t.Fail() } }\n",
		"py/calc.py":             "def mul(a, b): return a * b\n",
		"py/test_calc.py":        "from calc import mul\ndef test_mul(): assert mul(2, 3) == 6\n",
	})
	_ = os.WriteFile(filepath.Join(dir, "pkg", "math", "math.go"), []byte("package math\nfunc Add(a, b int) int { return a + b + 0 }\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "py", "calc.py"), []byte("def mul(a, b): return a * b * 1\n"), 0o644)

	code, out, errOut := captureRunSpec15(t, dir, []string{"test", "changed", "--tests", "--format", "github-matrix"})
	if code != model.ExitOK {
		t.Fatalf("loup test changed --tests --format github-matrix failed (%d): %s", code, errOut)
	}
	var matrix struct {
		HasTests bool `json:"has_tests"`
		Include  []struct {
			Shard     int    `json:"shard"`
			Ecosystem string `json:"ecosystem"`
			Dir       string `json:"dir"`
			Runner    string `json:"runner"`
			Packages  string `json:"packages"`
		} `json:"include"`
	}
	if err := json.Unmarshal([]byte(out), &matrix); err != nil {
		t.Fatalf("failed to parse github-matrix JSON: %v\n%s", err, out)
	}
	if !matrix.HasTests || len(matrix.Include) < 2 {
		t.Fatalf("expected polyglot matrix with >=2 ecosystem shards, got %+v", matrix)
	}
	ecos := map[string]bool{}
	for _, inc := range matrix.Include {
		ecos[inc.Ecosystem] = true
		if inc.Runner == "" || inc.Packages == "" {
			t.Fatalf("expected non-empty runner and packages in shard: %+v", inc)
		}
	}
	if !ecos["go"] || !ecos["python"] {
		t.Fatalf("expected both go and python ecosystems in matrix, got %+v", matrix.Include)
	}

	// MF-6: decomposeTestSpecForMatrix preserves 2-token Node flags (`--import tsx`) inside runner!
	eco, runner, targets := decomposeTestSpecForMatrix(graph.TestCommand{
		Bin:  "node",
		Args: []string{"--import", "tsx", "--test", "tests/a.test.ts", "tests/b.test.ts"},
	})
	if eco != "js" || runner != "node --import tsx --test" || len(targets) != 2 || targets[0] != "tests/a.test.ts" {
		t.Fatalf("expected node 2-token flags preserved in runner, got eco=%q runner=%q targets=%v", eco, runner, targets)
	}
}
