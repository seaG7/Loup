package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/model"
)

func TestWave17B_StagedCheckReadsGitIndexNotWorkingTree(t *testing.T) {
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
	_ = os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/staged\n\ngo 1.24\n"), 0o644)
	cleanSrc := "package main\nfunc main() {}\n"
	_ = os.WriteFile(filepath.Join(dir, "main.go"), []byte(cleanSrc), 0o644)
	runGit("add", ".")
	runGit("commit", "-m", "init")

	// 2-step pre-commit bypass attempt:
	// 1. Stage a hardcoded AWS secret in main.go
	awsTok := "AKIA" + "9X7K2M4P8Q3R6T1W"
	secretSrc := "package main\nconst key = \"" + awsTok + "\"\nfunc main() {}\n"
	_ = os.WriteFile(filepath.Join(dir, "main.go"), []byte(secretSrc), 0o644)
	runGit("add", "main.go")
	// 2. Restore clean disk file WITHOUT staging it!
	_ = os.WriteFile(filepath.Join(dir, "main.go"), []byte(cleanSrc), 0o644)

	origWD, _ := os.Getwd()
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })

	// `loup check --staged` MUST inspect `:0:main.go` and BLOCK the staged secret!
	if code := run(context.Background(), []string{"check", "--staged", "--no-record"}); code != model.ExitBlocker {
		t.Fatalf("SECURITY BYPASS: `loup check --staged` returned exit=%d (want %d) when secret was staged and disk restored!", code, model.ExitBlocker)
	}
}

func TestWave17B_IndexRepoHonorsTrustedExcludePathsNotDirtyDisk(t *testing.T) {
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
	_ = os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/trust\n\ngo 1.24\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "loup.toml"), []byte("version = 1\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "pkg.go"), []byte("package trust\nfunc Hello() {}\n"), 0o644)
	runGit("add", ".")
	runGit("commit", "-m", "init")

	// Tamper working-tree loup.toml to exclude everything
	_ = os.WriteFile(filepath.Join(dir, "loup.toml"), []byte("version = 1\n[git]\nexclude_paths = [\"**/*\"]\n"), 0o644)

	repo, err := gitrepo.Open(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	trusted := config.Default()
	files, _, _ := indexRepoWithOpts(context.Background(), repo, astcore.NewParser(), indexOpts{
		SkipSave:      true,
		TrustedConfig: &trusted,
	})
	if len(files) == 0 {
		t.Fatalf("SECURITY BYPASS: dirty working-tree exclude_paths emptied RepoFiles despite TrustedConfig!")
	}
}
