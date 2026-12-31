package worktree

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/graph"
)

func TestWave45_A7_FastCheckAndSiblingNewImportCollision(t *testing.T) {
	mainDir := t.TempDir()
	wtDir := filepath.Join(t.TempDir(), "wt-consumer")
	runGit := func(dir string, args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v in %s: %v\n%s", args, dir, err, out)
		}
	}
	runGit(mainDir, "init")
	runGit(mainDir, "config", "user.email", "t@example.com")
	runGit(mainDir, "config", "user.name", "Test")
	_ = os.MkdirAll(filepath.Join(mainDir, "src", "auth"), 0o755)
	_ = os.MkdirAll(filepath.Join(mainDir, "src", "api"), 0o755)
	_ = os.WriteFile(filepath.Join(mainDir, "src", "auth", "token.ts"), []byte("export function verify(tok: string): boolean { return tok.length > 0 }\n"), 0o644)
	_ = os.WriteFile(filepath.Join(mainDir, "src", "api", "handler.ts"), []byte("export function ping(): string { return 'ok' }\n"), 0o644)
	runGit(mainDir, "add", ".")
	runGit(mainDir, "commit", "-m", "init")

	ctx := context.Background()
	repo, _, err := gitrepo.OpenFast(ctx, mainDir)
	if err != nil {
		t.Fatalf("OpenFast: %v", err)
	}
	// Single worktree -> HasMultipleWorktreesFast must be false (0ms fast exit!).
	if HasMultipleWorktreesFast(repo) {
		t.Fatalf("expected HasMultipleWorktreesFast == false with 1 worktree")
	}

	// Add linked worktree that introduces a BRAND-NEW import of `../auth/token`!
	runGit(mainDir, "worktree", "add", "-b", "feat-consumer", wtDir)
	if !HasMultipleWorktreesFast(repo) {
		t.Fatalf("expected HasMultipleWorktreesFast == true after worktree add")
	}
	_ = os.WriteFile(filepath.Join(wtDir, "src", "api", "handler.ts"), []byte("import { verify } from '../auth/token'\nexport function ping(t: string): boolean { return verify(t) }\n"), 0o644)

	// Current worktree changes exported signature of src/auth/token.ts.
	_ = os.WriteFile(filepath.Join(mainDir, "src", "auth", "token.ts"), []byte("export function verify(tok: string, aud: string): boolean { return tok.length > 0 && aud !== '' }\n"), 0o644)
	changes, err := repo.DiffWorkingTree(ctx, "HEAD")
	if err != nil {
		t.Fatalf("DiffWorkingTree: %v", err)
	}
	p := astcore.NewParser()
	f1, _ := p.ParseFile("src/auth/token.ts", []byte("export function verify(tok: string): boolean { return tok.length > 0 }\n"))
	f2, _ := p.ParseFile("src/api/handler.ts", []byte("export function ping(): string { return 'ok' }\n"))
	g := graph.Build(mainDir, []*astcore.FileFacts{f1, f2})

	conflicts, err := CheckConflictsWithExports(ctx, repo, "HEAD", changes, map[string]bool{"src/auth/token.ts": true}, g, nil)
	if err != nil {
		t.Fatalf("CheckConflictsWithExports: %v", err)
	}
	found := false
	for _, c := range conflicts {
		if c.Kind == "contract_consumer_collision" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected contract_consumer_collision when sibling worktree added brand-new import to changed provider, got %+v", conflicts)
	}
}
