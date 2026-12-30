package gitrepo

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
)

func initTestRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	run := func(args ...string) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), "git", args...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}
	run("init", "-b", "trunk") // intentionally NOT "main" to prove branch-agnostic design!
	run("config", "user.email", "test@loup.dev")
	run("config", "user.name", "Loup Test")
	return dir
}

func TestOpenBranchAgnosticAndWorkingTreeDiff(t *testing.T) {
	dir := initTestRepo(t)
	ctx := t.Context()

	// Commit 1
	p1 := filepath.Join(dir, "pkg", "hello.go")
	if err := os.MkdirAll(filepath.Dir(p1), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p1, []byte("package pkg\r\nfunc Hello() {}\r\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	mustGit(t, dir, "add", ".")
	mustGit(t, dir, "commit", "-m", "initial")

	repo, err := Open(ctx, dir)
	if err != nil {
		t.Fatalf("Open() failed: %v", err)
	}
	if got := repo.ResolveDefaultBranch(ctx, "", "auto"); got != "trunk" {
		t.Errorf("ResolveDefaultBranch = %q, want trunk", got)
	}

	// Modify tracked file + add untracked file (both must appear in DiffWorkingTree!)
	if err := os.WriteFile(p1, []byte("package pkg\nfunc Hello() int { return 1 }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	p2 := filepath.Join(dir, "pkg", "new_file.go")
	if err := os.WriteFile(p2, []byte("package pkg\nfunc New() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	changes, err := repo.DiffWorkingTree(ctx, "HEAD")
	if err != nil {
		t.Fatalf("DiffWorkingTree failed: %v", err)
	}
	if len(changes) != 2 {
		t.Fatalf("got %d changes, want 2: %+v", len(changes), changes)
	}
	if changes[0].Path != "pkg/hello.go" || changes[0].Kind != ChangeModified {
		t.Errorf("unexpected change[0]: %+v", changes[0])
	}
	if changes[1].Path != "pkg/new_file.go" || changes[1].Kind != ChangeAdded || !changes[1].Untracked {
		t.Errorf("unexpected change[1]: %+v", changes[1])
	}

	// Verify CRLF normalization on ShowFile
	baseBytes, err := repo.ShowFile(ctx, "HEAD", "pkg/hello.go")
	if err != nil {
		t.Fatalf("ShowFile failed: %v", err)
	}
	if string(baseBytes) != "package pkg\nfunc Hello() {}\n" {
		t.Errorf("expected LF-normalized content, got %q", string(baseBytes))
	}

	// Verify blob OID listing
	oids, err := repo.ListBlobOIDs(ctx)
	if err != nil {
		t.Fatalf("ListBlobOIDs failed: %v", err)
	}
	if oids["pkg/hello.go"] == "" {
		t.Errorf("expected non-empty blob OID for pkg/hello.go")
	}
}

func TestCodeownersParsingAndLastMatchWins(t *testing.T) {
	co := ParseCodeowners(".github/CODEOWNERS", `
# Global fallback
* @core-team
/internal/verify/ @sec-team
*.md @docs-team
`)
	if got := co.OwnersFor("internal/verify/engine.go"); !slices.Equal(got, []string{"@sec-team"}) {
		t.Errorf("OwnersFor verify = %v, want [@sec-team]", got)
	}
	if got := co.OwnersFor("internal/verify/README.md"); !slices.Equal(got, []string{"@docs-team"}) {
		t.Errorf("last match must win: got %v, want [@docs-team]", got)
	}
	if got := co.OwnersFor("cmd/loup/main.go"); !slices.Equal(got, []string{"@core-team"}) {
		t.Errorf("OwnersFor main.go = %v, want [@core-team]", got)
	}
}

func TestPorcelainV2WorkingStatusWithSpacesAndUntrackedReuse(t *testing.T) {
	dir := initTestRepo(t)
	ctx := t.Context()

	spaced := filepath.Join(dir, "my dir", "hello world.go")
	if err := os.MkdirAll(filepath.Dir(spaced), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(spaced, []byte("package x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	mustGit(t, dir, "add", ".")
	mustGit(t, dir, "commit", "-m", "init")

	if err := os.WriteFile(spaced, []byte("package x\nfunc A() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	untrackedFile := filepath.Join(dir, "my dir", "new file.go")
	if err := os.WriteFile(untrackedFile, []byte("package x\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	repo, err := Open(ctx, dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	snap, err := repo.ListWorkingSnapshot(ctx)
	if err != nil {
		t.Fatalf("ListWorkingSnapshot: %v", err)
	}
	if snap.HeadSHA == "" || snap.Branch != "trunk" {
		t.Fatalf("expected HeadSHA and Branch=trunk from porcelain v2, got head=%q branch=%q", snap.HeadSHA, snap.Branch)
	}
	if !snap.DirtyMap["my dir/hello world.go"] {
		t.Fatalf("expected spaced path in DirtyMap, got %+v", snap.DirtyMap)
	}
	if !slices.Contains(snap.Untracked, "my dir/new file.go") {
		t.Fatalf("expected spaced untracked path in Untracked, got %+v", snap.Untracked)
	}
	changes, err := repo.DiffWorkingTreeWithUntracked(ctx, "HEAD", snap.Untracked)
	if err != nil {
		t.Fatalf("DiffWorkingTreeWithUntracked: %v", err)
	}
	if len(changes) != 2 {
		t.Fatalf("expected 2 changes, got %+v", changes)
	}
}

func mustGit(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "git", args...)
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
	}
}
