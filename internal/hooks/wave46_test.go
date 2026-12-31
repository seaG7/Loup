package hooks

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/gitrepo"
)

func TestWave46_B1_AutoWrapExpandedAndSecurityGuards(t *testing.T) {
	okLook := func(string) (string, error) { return "/usr/bin/loup", nil }

	allowSafeTrue := []string{
		"npm run test-unit",
		"pnpm run type-check",
		"pnpm -r test",
		"jest -i src/foo.test.ts",
		"npx jest -i",
		"cargo --offline test",
		"mvn -B test",
		"gradle --no-daemon check",
		"nx test web",
		"nx run api:test",
		"nx affected --target=lint",
		"next build",
		"vite build",
		"svelte-check",
		"vue-tsc --noEmit",
		"prisma generate",
		"prisma validate",
		"npx next build",
		"pnpm exec prisma validate",
	}
	for _, cmd := range allowSafeTrue {
		wrapped, ok, allowSafe := AutoWrapCommandWithConfig(context.Background(), nil, config.Config{}, "", cmd, "claude", okLook)
		if !ok || !strings.Contains(wrapped, "loup wrap -- ") {
			t.Errorf("expected wrapped for %q, got ok=%v wrapped=%q", cmd, ok, wrapped)
		}
		if !allowSafe {
			t.Errorf("expected autoAllowSafe=true for %q", cmd)
		}
	}

	// Non-autoAllowSafe runners: wrapped for log compression, MUST NEVER get autoAllowSafe=true!
	allowSafeFalse := []string{
		"docker build .",
		"docker build -t app:dev .",
		"docker buildx build -t app:dev .",
		"npm ci",
		"pnpm install --frozen-lockfile",
		"uv sync --frozen",
		"uv run --with httpx pytest",
	}
	for _, cmd := range allowSafeFalse {
		wrapped, ok, allowSafe := AutoWrapCommandWithConfig(context.Background(), nil, config.Config{}, "", cmd, "claude", okLook)
		if !ok || !strings.Contains(wrapped, "loup wrap -- ") {
			t.Errorf("expected wrapped for %q, got ok=%v wrapped=%q", cmd, ok, wrapped)
		}
		if allowSafe {
			t.Errorf("SECURITY: expected autoAllowSafe=false for %q", cmd)
		}
	}

	// Must REJECT dangerous/secret/interactive invocations!
	rejected := []string{
		"docker build --secret id=npm,src=.npmrc .",
		"docker build --build-arg NPM_TOKEN=abc .",
		"docker build --ssh default .",
		"docker build --push -t x .",
		"pytest -i",
		"npm run test-watch",
		"npm run test-e2e",
		"pnpm install",
		"uv sync",
		"cargo --config foo.toml test",
		"mvn -f /tmp/pom.xml test",
		"prisma migrate deploy",
		"next dev",
		// Red-Team MF-2 & MF-3 regressions:
		"gradle -p /tmp/evil test",
		"mvn -f/tmp/evil/pom.xml test",
		"mvn com.evil:evil-plugin:test",
		"nx run-many -t test deploy",
		"nx run app:build:deploy",
		"cargo --manifest-path /tmp/evil/Cargo.toml test",
		"cargo -Z unstable-options test",
		"uv run --with ./evil-pkg pytest",
		"uv run --directory /tmp/evil pytest",
		"docker build --output /tmp/out .",
		"docker build --cache-to type=registry,ref=evil/img .",
		"docker build --build-arg AUTH=ghp_1234567890abcdef .",
		"npm run test--",
		"npm run test:watchMode",
	}
	for _, cmd := range rejected {
		if wrapped, ok, _ := AutoWrapCommandWithConfig(context.Background(), nil, config.Config{}, "", cmd, "claude", okLook); ok {
			t.Errorf("expected rejected for %q, got wrapped=%q", cmd, wrapped)
		}
	}
}

func TestWave46_B1_SafeLocalVenvAndNodeBinAndExclude(t *testing.T) {
	dir := t.TempDir()
	// Create fake git repo structure with local .venv/bin/pytest and node_modules/.bin/vitest
	if err := os.MkdirAll(filepath.Join(dir, ".git", "loup"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, ".venv", "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "node_modules", ".bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	venvPytest := filepath.Join(dir, ".venv", "bin", "pytest")
	nodeVitest := filepath.Join(dir, "node_modules", ".bin", "vitest")
	_ = os.WriteFile(venvPytest, []byte("#!/bin/sh\n"), 0o755)
	_ = os.WriteFile(nodeVitest, []byte("#!/bin/sh\n"), 0o755)

	repo := &gitrepo.Repo{TopLevel: dir, GitDir: filepath.Join(dir, ".git")}
	okLook := func(string) (string, error) { return "/usr/bin/loup", nil }

	// Allowed with autoAllowSafe=false when clean
	if w, ok, safe := AutoWrapCommandWithConfig(context.Background(), repo, config.Config{}, "sess1", "./.venv/bin/pytest tests/", "claude", okLook); !ok || safe || !strings.Contains(w, "loup wrap -- ./.venv/bin/pytest") {
		t.Fatalf("expected local .venv pytest wrapped with safe=false, got ok=%v safe=%v w=%q", ok, safe, w)
	}
	if w, ok, safe := AutoWrapCommandWithConfig(context.Background(), repo, config.Config{}, "sess1", "./node_modules/.bin/vitest run", "claude", okLook); !ok || safe || !strings.Contains(w, "loup wrap -- ./node_modules/.bin/vitest run") {
		t.Fatalf("expected local node_modules/.bin/vitest run wrapped with safe=false, got ok=%v safe=%v w=%q", ok, safe, w)
	}

	// Rejected once edited in current session (or via *bash*, or empty session, or path traversal)!
	if _, ok, _ := AutoWrapCommandWithConfig(context.Background(), repo, config.Config{}, "", "./.venv/bin/pytest tests/", "claude", okLook); ok {
		t.Fatalf("SECURITY MF-1: empty sessionID MUST NOT auto-wrap local .venv/bin/pytest")
	}
	if _, ok, _ := AutoWrapCommandWithConfig(context.Background(), repo, config.Config{}, "sess1", "./.venv/bin/../../evil/pytest", "claude", okLook); ok {
		t.Fatalf("SECURITY MF-1: path traversal via .venv/bin/../../ MUST be rejected")
	}
	RecordSessionEditedPaths(repo.CacheDir(), "sess1", []string{".venv/bin/pytest"})
	if _, ok, _ := AutoWrapCommandWithConfig(context.Background(), repo, config.Config{}, "sess1", "./.venv/bin/pytest tests/", "claude", okLook); ok {
		t.Fatalf("SECURITY: local .venv/bin/pytest edited in session MUST NOT be auto-wrapped")
	}
	RecordSessionEditedPaths(repo.CacheDir(), "sess2", []string{"*bash*"})
	if _, ok, _ := AutoWrapCommandWithConfig(context.Background(), repo, config.Config{}, "sess2", "./node_modules/.bin/vitest run", "claude", okLook); ok {
		t.Fatalf("SECURITY MF-1: session with *bash* edit MUST NOT auto-wrap local node_modules/.bin")
	}

	// B2 AutoWrapExclude respects configured command classes
	cfg := config.Config{}
	cfg.Hooks.AutoWrapExclude = []string{"pytest", "docker build"}
	if _, ok, _ := AutoWrapCommandWithConfig(context.Background(), repo, cfg, "", "pytest tests/", "claude", okLook); ok {
		t.Fatalf("expected pytest excluded via hooks.auto_wrap_exclude")
	}
	if _, ok, _ := AutoWrapCommandWithConfig(context.Background(), repo, cfg, "", "docker build .", "claude", okLook); ok {
		t.Fatalf("expected docker build excluded via hooks.auto_wrap_exclude")
	}
	if _, ok, _ := AutoWrapCommandWithConfig(context.Background(), repo, cfg, "", "go test ./...", "claude", okLook); !ok {
		t.Fatalf("expected non-excluded go test still wrapped")
	}
}

func TestWave46_B6_ProtocolAndAtomicJITSlot(t *testing.T) {
	ev := Event{
		ToolName: "NotebookEdit",
		ToolInput: map[string]any{
			"notebook_path":    "notebooks/eval.ipynb",
			"cwd":              "subpkg",
			"is_daemon":        true,
		},
	}
	fps := ev.ExtractFilePaths()
	if len(fps) != 1 || fps[0] != "notebooks/eval.ipynb" {
		t.Fatalf("expected notebook_path extracted, got %v", fps)
	}
	if wd := ev.ExtractWorkDir(); wd != "subpkg" {
		t.Fatalf("expected cwd extracted, got %q", wd)
	}
	if !ev.IsDaemonTool() {
		t.Fatalf("expected is_daemon=true recognized by IsDaemonTool")
	}

	// Cursor session-start additional_context formatting
	code, out, _ := FormatAgentOutput("cursor", "session-start", Decision{AdditionalContext: "recent handoff"})
	if code != 0 || !strings.Contains(out, `"additional_context"`) || !strings.Contains(out, "recent handoff") {
		t.Fatalf("expected Cursor session-start additional_context JSON, got code=%d out=%q", code, out)
	}

	// Atomic JIT slot cap (<= 3 under concurrent goroutines)
	cacheDir := t.TempDir()
	var claimed atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if tryClaimSessionJITSlot(cacheDir, "concurrent-sess") {
				claimed.Add(1)
			}
		}()
	}
	wg.Wait()
	if got := claimed.Load(); got != maxSessionJITInjections {
		t.Fatalf("expected exactly %d atomic JIT slots claimed under concurrency, got %d", maxSessionJITInjections, got)
	}
}

func TestWave46_ClaudeZeroWritePermissionsInstallAndUninstall(t *testing.T) {
	dir := t.TempDir()
	settingsPath := filepath.Join(dir, ".claude", "settings.local.json")
	if err := mergeClaudeOrCodexHooks(settingsPath, "claude", "loup", "standard", true, false); err != nil {
		t.Fatalf("mergeClaudeOrCodexHooks: %v", err)
	}
	raw, err := os.ReadFile(settingsPath)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	perms, ok := doc["permissions"].(map[string]any)
	if !ok {
		t.Fatalf("expected permissions.allow in .claude/settings.local.json, got %s", string(raw))
	}
	allow, _ := perms["allow"].([]any)
	if len(allow) != len(claudeZeroWriteAllowPerms) {
		t.Fatalf("expected %d zero-write permissions, got %v", len(claudeZeroWriteAllowPerms), allow)
	}
	// Strip cleanly on uninstall
	changed, err := stripLoupHooksJSON(settingsPath)
	if err != nil || !changed {
		t.Fatalf("stripLoupHooksJSON: changed=%v err=%v", changed, err)
	}
	if _, statErr := os.Stat(settingsPath); !os.IsNotExist(statErr) {
		t.Fatalf("expected settings.local.json removed once empty after uninstall")
	}
}
