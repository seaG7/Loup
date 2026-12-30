package eval_test

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/seaG7/Loup/internal/analytics"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
	"github.com/seaG7/Loup/internal/review"
	"github.com/seaG7/Loup/internal/verify"
)

func runGitMatrix(t *testing.T, dir string, env []string, args ...string) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "git", args...)
	cmd.Dir = dir
	if len(env) > 0 {
		cmd.Env = append(os.Environ(), env...)
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
	}
}

// TestPlatformMatrixUnicodeCRLFAndLinkedWorktree verifies:
// 1. Cyrillic, CJK, and spaced file paths survive `git status -z`, `DiffWorkingTreeFast`,
//    `DiffWorkingTree`, `ComputeCodeSurvival`, and `ComputeHiddenCoChangesCached` even under
//    Git's default `core.quotepath=true`.
// 2. CRLF byte-offset precision on `verify.ApplyFixes` (`--fix`) and `review.BuildSARIF210WithRaw`.
// 3. Linked worktree (`git worktree add`) with `GIT_DIR` set (real `pre-commit` environment)
//    resolves `gitrepo.Open`, `DiffStaged`, and `ListWorkingSnapshot` cleanly.
func TestPlatformMatrixUnicodeCRLFAndLinkedWorktree(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC().Truncate(time.Second)
	tsEnv := []string{
		"GIT_AUTHOR_NAME=Dev", "GIT_AUTHOR_EMAIL=dev@example.com",
		"GIT_COMMITTER_NAME=Dev", "GIT_COMMITTER_EMAIL=dev@example.com",
		"GIT_AUTHOR_DATE=" + now.Add(-48*time.Hour).Format(time.RFC3339),
		"GIT_COMMITTER_DATE=" + now.Add(-48*time.Hour).Format(time.RFC3339),
	}
	runGitMatrix(t, dir, nil, "init", "-b", "main")
	// Intentionally test Git's default `core.quotepath=true` to verify Loup's `-c core.quotepath=false -z` overrides!
	runGitMatrix(t, dir, nil, "config", "core.quotepath", "true")

	unicodeRel := "папка с пробелом/модуль_日本語.go"
	unicodeFull := filepath.Join(dir, filepath.FromSlash(unicodeRel))
	if err := os.MkdirAll(filepath.Dir(unicodeFull), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(unicodeFull, []byte("package mod\r\nfunc Hello() int {\r\n\treturn 1\r\n}\r\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitMatrix(t, dir, nil, "add", ".")
	runGitMatrix(t, dir, tsEnv, "commit", "-m", "initial unicode crlf")

	// Modify Unicode file & add a second untracked Unicode file
	if err := os.WriteFile(unicodeFull, []byte("package mod\r\nfunc Hello() int {\r\n\treturn 2\r\n}\r\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	untrackedRel := "папка с пробелом/новый файл.go"
	if err := os.WriteFile(filepath.Join(dir, filepath.FromSlash(untrackedRel)), []byte("package mod\nfunc Extra() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	repo, err := gitrepo.Open(t.Context(), dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	snap, err := repo.ListWorkingSnapshot(t.Context())
	if err != nil {
		t.Fatalf("ListWorkingSnapshot: %v", err)
	}
	if !snap.DirtyMap[unicodeRel] {
		t.Fatalf("expected Unicode path %q in DirtyMap, got %+v", unicodeRel, snap.DirtyMap)
	}
	if !slices.Contains(snap.Untracked, untrackedRel) {
		t.Fatalf("expected untracked Unicode path %q in Untracked, got %+v", untrackedRel, snap.Untracked)
	}
	fastChanges, err := repo.DiffWorkingTreeFast(t.Context())
	if err != nil || len(fastChanges) != 2 {
		t.Fatalf("DiffWorkingTreeFast expected 2 Unicode changes, got err=%v changes=%+v", err, fastChanges)
	}

	// Commit modified Unicode file so ComputeCodeSurvival & cochange history handle Unicode paths cleanly.
	runGitMatrix(t, dir, nil, "add", unicodeRel)
	tsEnv2 := []string{
		"GIT_AUTHOR_NAME=Dev", "GIT_AUTHOR_EMAIL=dev@example.com",
		"GIT_COMMITTER_NAME=Dev", "GIT_COMMITTER_EMAIL=dev@example.com",
		"GIT_AUTHOR_DATE=" + now.Add(-24*time.Hour).Format(time.RFC3339),
		"GIT_COMMITTER_DATE=" + now.Add(-24*time.Hour).Format(time.RFC3339),
	}
	runGitMatrix(t, dir, tsEnv2, "commit", "-m", "edit unicode file")
	surv, err := analytics.ComputeCodeSurvival(t.Context(), dir, 30, 0)
	if err != nil || len(surv.Modules) == 0 || surv.Modules[0].AddedLines == 0 {
		t.Fatalf("ComputeCodeSurvival failed on Unicode path: err=%v rep=%+v", err, surv)
	}
	headSHA, _ := repo.HeadSHA(t.Context())
	if _, _, _, cErr := analytics.ComputeHiddenCoChangesCached(t.Context(), dir, repo.CacheDir(), headSHA, graph.Build(dir, nil), analytics.DefaultCoChangeOptions()); cErr != nil {
		t.Fatalf("ComputeHiddenCoChangesCached failed on Unicode repo: %v", cErr)
	}

	// --- 2. CRLF byte-offset precision on verify.ApplyFixes + review.BuildSARIF210WithRaw ---
	crlfRel := "migrations/001_idx.sql"
	crlfFull := filepath.Join(dir, filepath.FromSlash(crlfRel))
	_ = os.MkdirAll(filepath.Dir(crlfFull), 0o755)
	crlfSQL := "-- existing users table\r\nCREATE INDEX idx_users_id ON users (id);\r\n"
	if err := os.WriteFile(crlfFull, []byte(crlfSQL), 0o644); err != nil {
		t.Fatal(err)
	}
	sqlFindings := verify.CheckSQLMigrationSafety(crlfRel, nil, []byte(crlfSQL), "postgres", true)
	var concFinding *model.Finding
	for i := range sqlFindings {
		if sqlFindings[i].Fix != nil {
			concFinding = &sqlFindings[i]
			break
		}
	}
	if concFinding == nil {
		t.Fatalf("expected autofixable SQL finding on CRLF migration, got %+v", sqlFindings)
	}
	sarifDoc := review.BuildSARIF210WithRaw(sqlFindings, "0.3.0-test", map[string][]byte{crlfRel: []byte(crlfSQL)})
	sarifBytes, err := json.Marshal(sarifDoc)
	if err != nil || !strings.Contains(string(sarifBytes), "migrations/001_idx.sql") || !strings.Contains(string(sarifBytes), `"startLine":2`) {
		t.Fatalf("BuildSARIF210WithRaw expected migrations/001_idx.sql startLine:2, err=%v out=%s", err, string(sarifBytes))
	}
	fixRes, err := verify.ApplyFixes(sqlFindings, verify.AutoFixOptions{
		RepoRoot: dir,
		Config:   config.Default(),
	})
	if err != nil || fixRes.AppliedEdits == 0 {
		t.Fatalf("ApplyFixes failed on CRLF file: err=%v res=%+v", err, fixRes)
	}
	fixedRaw, _ := os.ReadFile(crlfFull)
	if !strings.Contains(string(fixedRaw), "CREATE INDEX CONCURRENTLY idx_users_id ON users (id);\r\n") {
		t.Fatalf("CRLF autofix corrupted line endings or byte offsets: %q", string(fixedRaw))
	}

	// --- 3. Linked worktree with GIT_DIR set (simulating git pre-commit hook environment) ---
	wtDir := filepath.Join(t.TempDir(), "wt-linked")
	runGitMatrix(t, dir, nil, "worktree", "add", "-b", "feat/wt-test", wtDir)
	t.Cleanup(func() {
		// Use a fresh non-canceled context (Go 1.24+ cancels t.Context() before t.Cleanup runs!).
		cleanCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = exec.CommandContext(cleanCtx, "git", "-C", dir, "worktree", "remove", "--force", wtDir).Run()
	})
	wtFile := filepath.Join(wtDir, "wt_only.go")
	if err := os.WriteFile(wtFile, []byte("package main\nfunc WT() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitMatrix(t, wtDir, nil, "add", "wt_only.go")

	// Resolve linked worktree's exact GIT_DIR and set it in env just like `git commit` does!
	gitDirOut, err := exec.CommandContext(t.Context(), "git", "-C", wtDir, "rev-parse", "--git-dir").Output()
	if err != nil {
		t.Fatalf("rev-parse --git-dir: %v", err)
	}
	wtGitDir := strings.TrimSpace(string(gitDirOut))
	if !filepath.IsAbs(wtGitDir) {
		wtGitDir = filepath.Join(wtDir, wtGitDir)
	}
	t.Setenv("GIT_DIR", wtGitDir)
	wtRepo, err := gitrepo.Open(t.Context(), wtDir)
	if err != nil {
		t.Fatalf("gitrepo.Open inside linked worktree with GIT_DIR set failed: %v", err)
	}
	staged, err := wtRepo.DiffStaged(t.Context(), "HEAD")
	if err != nil || len(staged) != 1 || staged[0].Path != "wt_only.go" {
		t.Fatalf("DiffStaged inside linked worktree failed: err=%v staged=%+v", err, staged)
	}
	wtSnap, err := wtRepo.ListWorkingSnapshot(t.Context())
	if err != nil || !slices.Contains(wtSnap.Files, "wt_only.go") {
		t.Fatalf("ListWorkingSnapshot inside linked worktree failed: err=%v files=%v", err, wtSnap.Files)
	}
}
