package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seaG7/Loup/internal/model"
)

func TestV2ReorderFlagsAndRemember(t *testing.T) {
	got := reorderFlags([]string{"HEAD~1..HEAD", "--format", "json", "--ci", "--", "--not-a-flag"}, map[string]bool{"format": true})
	want := []string{"--format", "json", "--ci", "HEAD~1..HEAD", "--", "--not-a-flag"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("reorderFlags mismatch: got=%v want=%v", got, want)
	}
	if _, ok := isExplicitWrapDigestMode([]string{"pytest", "--junit=out.xml"}); ok {
		t.Fatal("`loup wrap pytest --junit=out.xml` must NOT route to digest mode")
	}
	if _, ok := isExplicitWrapDigestMode([]string{"cat", "-"}); ok {
		t.Fatal("`loup wrap cat -` must NOT route to digest mode")
	}
	if _, ok := isExplicitWrapDigestMode([]string{"--budget", "1500", "--junit", "out.xml"}); !ok {
		t.Fatal("`loup wrap --budget 1500 --junit out.xml` MUST route to digest mode")
	}

	dir := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=Dev", "GIT_AUTHOR_EMAIL=dev@example.com", "GIT_COMMITTER_NAME=Dev", "GIT_COMMITTER_EMAIL=dev@example.com")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}
	runGit("init")
	_ = os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\nfunc main() {}\n"), 0o644)
	runGit("add", ".")
	runGit("commit", "-m", "init")
	t.Chdir(dir)

	code := cmdRemember(context.Background(), []string{"Never call net/http from internal/graph", "--for", "internal/graph/**"})
	if code != model.ExitOK {
		t.Fatalf("cmdRemember exited %d", code)
	}
	raw, err := os.ReadFile(filepath.Join(dir, ".loup", "memory.jsonl"))
	if err != nil || !strings.Contains(string(raw), "Never call net/http from internal/graph") || !strings.Contains(string(raw), "internal/graph/**") {
		t.Fatalf("unexpected .loup/memory.jsonl content: err=%v content=%q", err, string(raw))
	}
}
