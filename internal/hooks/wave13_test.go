package hooks

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/verify"
)

func TestWave13PolicyParityAndLightJITUpgrade(t *testing.T) {
	// 1. Policy protection parity between shell_tok and verify.IsPolicyFile.
	for _, p := range []string{
		".agents/hooks.json",
		".claude/settings.json",
		".claude/settings.local.json",
		".codex/hooks.json",
		".cursor/hooks.json",
		".gemini/settings.json",
		".windsurf/hooks.json",
		".grok/hooks/loup.json",
		".opencode/plugins/loup-hook.js",
	} {
		if !isProtectedShellPolicyToken(p, nil) {
			t.Errorf("isProtectedShellPolicyToken(%q) = false, want true", p)
		}
		if !verify.IsPolicyFile(p) {
			t.Errorf("verify.IsPolicyFile(%q) = false, want true", p)
		}
	}

	// 2. WarmHeadJITCacheLight must satisfy IsHeadJITCacheStale (so Stop doesn't repeat)
	//    while IsHeadJITCacheStaleFull stays true so indexRepo upgrades it with full invariants!
	ctx := context.Background()
	dir := t.TempDir()
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	run("init", "-b", "main")
	run("config", "user.email", "t@example.com")
	run("config", "user.name", "T")
	src := "package main\n// loup:invariant: always validate tenant id before writes\nfunc Save() {}\n"
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	run("add", "main.go")
	run("commit", "-m", "init")

	repo, sha, err := gitrepo.OpenFast(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()

	WarmHeadJITCacheLight(ctx, repo, sha, cfg.Docs.KBDirs)
	if IsHeadJITCacheStale(repo.CacheDir(), sha, cfg.Docs.KBDirs) {
		t.Fatalf("expected IsHeadJITCacheStale=false after WarmHeadJITCacheLight")
	}
	if !IsHeadJITCacheStaleFull(repo.CacheDir(), sha, cfg.Docs.KBDirs) {
		t.Fatalf("expected IsHeadJITCacheStaleFull=true after WarmHeadJITCacheLight so indexRepo upgrades invariants")
	}

	ff, err := astcore.NewParser().ParseFile("main.go", []byte(src))
	if err != nil || ff == nil || len(ff.Invariants) == 0 {
		t.Fatalf("expected parsed invariant in main.go, got %+v err=%v", ff, err)
	}
	WarmHeadJITCacheWithFiles(ctx, repo, sha, cfg.Docs.KBDirs, []*astcore.FileFacts{ff})
	if IsHeadJITCacheStaleFull(repo.CacheDir(), sha, cfg.Docs.KBDirs) {
		t.Fatalf("expected IsHeadJITCacheStaleFull=false after WarmHeadJITCacheWithFiles")
	}
	_, _, _, invs, _ := loadHeadJITCacheReadOnly(repo, sha, cfg.Docs.KBDirs)
	if len(invs["main.go"]) == 0 {
		t.Fatalf("expected upgraded kb-cache.json to include main.go invariant, got %+v", invs)
	}
}
