package hooks

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/gitrepo"
)

func TestSpec16AutoWrapExtensionsAndNeutralDelegation(t *testing.T) {
	fakeLookPath := func(name string) (string, error) { return "/usr/local/bin/" + name, nil }

	t.Setenv("LOUP_IN_WRAP", "")
	for _, tc := range []struct {
		cmd  string
		want string
	}{
		{"pnpm -F @app/web test", "loup wrap -- pnpm -F @app/web test"},
		{"pnpm exec vitest run", "loup wrap -- pnpm exec vitest run"},
		{"poetry run pytest tests/", "loup wrap -- poetry run pytest tests/"},
		{"msbuild MyGame.sln", "loup wrap -- msbuild MyGame.sln"},
		{"cd backend; go test ./...", "cd backend; loup wrap -- go test ./..."},
	} {
		got, ok := AutoWrapCommand(tc.cmd, "claude", fakeLookPath)
		if !ok || got != tc.want {
			t.Fatalf("AutoWrapCommand(%q) = (%q, %v), want (%q, true)", tc.cmd, got, ok, tc.want)
		}
	}
	// git diff must NOT auto-wrap (prevents wrap_recall inflation when agents inspect exact hunks!)
	if _, ok := AutoWrapCommand("git diff -w HEAD", "claude", fakeLookPath); ok {
		t.Fatalf("expected git diff -w HEAD to stay unwrapped")
	}

	// Non-git `-w` (watch mode) must STILL be rejected!
	if _, ok := AutoWrapCommand("jest -w", "claude", fakeLookPath); ok {
		t.Fatalf("expected jest -w (watch mode) to stay unwrapped")
	}

	// Antigravity/Windsurf/Grok do not consume AdditionalContext.
	if AgentSupportsAdditionalContext("antigravity") || AgentSupportsAdditionalContext("windsurf") || AgentSupportsAdditionalContext("grok") {
		t.Fatalf("expected antigravity/windsurf/grok to report AgentSupportsAdditionalContext=false")
	}
	if !AgentSupportsAdditionalContext("claude") || !AgentSupportsAdditionalContext("cursor") || !AgentSupportsAdditionalContext("gemini") {
		t.Fatalf("expected claude/cursor/gemini to report AgentSupportsAdditionalContext=true")
	}
}

func TestSpec16StopCleanCacheAndSessionEdits(t *testing.T) {
	dir := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	runGit("init")
	runGit("config", "user.email", "test@example.com")
	runGit("config", "user.name", "Test")
	_ = os.WriteFile(filepath.Join(dir, "app.go"), []byte("package main\nfunc main() {}\n"), 0o644)
	runGit("add", "app.go")
	runGit("commit", "-m", "init")
	ctx := context.Background()
	repo, err := gitrepo.Open(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	headSHA, _ := repo.HeadSHA(ctx)
	cfg := config.Default()

	p := filepath.Join(dir, "app.go")
	_ = os.WriteFile(p, []byte("package main\nfunc main() { println(1) }\n"), 0o644)
	changes := []gitrepo.FileChange{{Path: "app.go", Kind: gitrepo.ChangeModified}}

	fp1 := ComputeStopCleanFingerprint(repo, headSHA, cfg, changes)
	if fp1 == "" {
		t.Fatal("expected non-empty StopCleanFingerprint")
	}
	if IsStopCleanCached(repo.CacheDir(), headSHA, fp1) {
		t.Fatal("cache should be empty before SaveStopCleanCached")
	}
	SaveStopCleanCached(repo.CacheDir(), headSHA, fp1)
	if !IsStopCleanCached(repo.CacheDir(), headSHA, fp1) {
		t.Fatal("expected IsStopCleanCached=true for identical working tree")
	}

	// Any file edit invalidates the fingerprint immediately!
	_ = os.WriteFile(p, []byte("package main\nfunc main() { println(2) }\n"), 0o644)
	fp2 := ComputeStopCleanFingerprint(repo, headSHA, cfg, changes)
	if fp2 == fp1 || IsStopCleanCached(repo.CacheDir(), headSHA, fp2) {
		t.Fatalf("expected file edit to invalidate stop clean cache (fp1=%s fp2=%s)", fp1, fp2)
	}

	// Session edit scoping
	RecordSessionEditedPaths(repo.CacheDir(), "sub-sess-1", []string{"a.go", "sub/b.go"})
	edited := LoadSessionEditedPaths(repo.CacheDir(), "sub-sess-1")
	if !edited["a.go"] || !edited["sub/b.go"] || edited["other.go"] {
		t.Fatalf("unexpected LoadSessionEditedPaths: %+v", edited)
	}
	if snip := buildBlockerSnippet(repo, "app.go", 2); !strings.Contains(snip, "> 2: func main()") {
		t.Fatalf("expected 3-line blocker snippet with marker, got %q", snip)
	}
}
