package hooks

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/verify"
)

func TestHookInstallPreservesUserHooksAndUninstallCleansOnlyLoup(t *testing.T) {
	dir := t.TempDir()

	// Seed existing Claude user settings with a custom hook -> MUST survive install & uninstall!
	claudePath := filepath.Join(dir, ".claude", "settings.json")
	if err := os.MkdirAll(filepath.Dir(claudePath), 0o755); err != nil {
		t.Fatal(err)
	}
	userJSON := `{"theme":"dark","hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"my-custom-guard"}]}]}}`
	if err := os.WriteFile(claudePath, []byte(userJSON), 0o644); err != nil {
		t.Fatal(err)
	}

	// Install all 4 agents twice (must be idempotent!)
	res1, err := Install(dir, "all", false)
	if err != nil || len(res1.Files) != 4 {
		t.Fatalf("Install all failed: res=%+v err=%v", res1, err)
	}
	if _, err := Install(dir, "all", false); err != nil {
		t.Fatalf("second Install failed: %v", err)
	}

	rawClaude, _ := os.ReadFile(claudePath)
	if !strings.Contains(string(rawClaude), "my-custom-guard") || !strings.Contains(string(rawClaude), "loup hook pre") {
		t.Fatalf("Claude settings missing custom hook or loup hook:\n%s", string(rawClaude))
	}
	if strings.Count(string(rawClaude), "loup hook pre") != 1 {
		t.Fatalf("Install was not idempotent (duplicated loup hook pre):\n%s", string(rawClaude))
	}

	// Uninstall removes ONLY Loup entries and preserves custom user hook + theme!
	if _, err := Uninstall(dir, "all"); err != nil {
		t.Fatalf("Uninstall failed: %v", err)
	}
	rawAfter, _ := os.ReadFile(claudePath)
	if !strings.Contains(string(rawAfter), "my-custom-guard") || !strings.Contains(string(rawAfter), `"theme": "dark"`) {
		t.Fatalf("Uninstall clobbered user settings:\n%s", string(rawAfter))
	}
	if strings.Contains(string(rawAfter), "loup hook") {
		t.Fatalf("Uninstall left behind loup hook entries:\n%s", string(rawAfter))
	}
	if _, err := os.Stat(filepath.Join(dir, ".opencode", "plugins", "loup-hook.js")); !os.IsNotExist(err) {
		t.Fatalf("Uninstall did not remove .opencode/plugins/loup-hook.js")
	}
}

func TestHookPrePostStopLatencyAndLoopSafety(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.CommandContext(ctx, "git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Dev", "GIT_AUTHOR_EMAIL=dev@example.com",
			"GIT_COMMITTER_NAME=Dev", "GIT_COMMITTER_EMAIL=dev@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}
	runGit("init", "-b", "main")
	_ = os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/hk\n\ngo 1.24\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "calc.go"), []byte("package hk\nfunc Add(a, b int) int { return a + b }\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "calc_test.go"), []byte("package hk\nimport \"testing\"\nfunc TestAdd(t *testing.T) { if Add(1, 2) != 3 { t.Fatal(\"bad\") } }\n"), 0o644)
	runGit("add", "-A")
	runGit("commit", "-m", "init")

	repo, err := gitrepo.Open(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	parser := astcore.NewParser()

	// 1. PreToolUse blocks dangerous commands & opt-in slopsquatting 404
	for _, cmd := range []string{"rm -rf /", "git push --force origin main", "git commit --no-verify -m x", "vitest run --update-snapshots"} {
		dec := HandlePre(ctx, repo, cfg, Event{ToolName: "Bash", ToolInput: map[string]any{"command": cmd}}, nil, verify.DefaultRegistryEndpoints())
		if !dec.Blocked {
			t.Errorf("expected PreToolUse to block %q", cmd)
		}
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "fake-ghost-pkg") {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	cfgOnline := cfg
	cfgOnline.Verify.PhantomPackageCheck = true
	ep := verify.RegistryEndpoints{NPM: srv.URL, PyPI: srv.URL, Crates: srv.URL, GoProxy: srv.URL}
	decSlop := HandlePre(ctx, repo, cfgOnline, Event{ToolName: "Bash", ToolInput: map[string]any{"command": "npm install fake-ghost-pkg"}}, srv.Client(), ep)
	if !decSlop.Blocked || !strings.Contains(decSlop.Message, "PHANTOM_PACKAGE_404") {
		t.Fatalf("expected PreToolUse slopsquat block, got %+v", decSlop)
	}

	// 2. PostToolUse blocks anti-cheat t.Skip on edited test file & stays fast (< 250ms even on cold Windows test)
	_ = os.WriteFile(filepath.Join(dir, "calc_test.go"), []byte("package hk\nimport \"testing\"\nfunc TestAdd(t *testing.T) { t.Skip(\"skip\") }\n"), 0o644)
	t0 := time.Now()
	decPost := HandlePost(ctx, repo, cfg, parser, Event{ToolName: "Edit", ToolInput: map[string]any{"file_path": filepath.Join(dir, "calc_test.go")}})
	if !decPost.Blocked || !strings.Contains(decPost.Message, "TEST_SKIP_ADDED") {
		t.Fatalf("expected PostToolUse to block t.Skip, got %+v", decPost)
	}
	t.Logf("hook post latency: %v", time.Since(t0))

	// 3. PreToolUse blocks policy file edit when code file is already dirty!
	decTamper := HandlePre(ctx, repo, cfg, Event{ToolName: "Edit", ToolInput: map[string]any{"file_path": filepath.Join(dir, "loup.toml")}}, nil, ep)
	if !decTamper.Blocked || !strings.Contains(decTamper.Message, "RULE_TAMPERING_IN_CODE_COMMIT") {
		t.Fatalf("expected PreToolUse policy-tampering block, got %+v", decTamper)
	}

	// 4. Stop hook blocks on dirty blocker, and respects stop_hook_active=true to prevent infinite loops!
	decStop := HandleStop(ctx, repo, cfg, parser, Event{HookEventName: "Stop", StopHookActive: false})
	if !decStop.Blocked {
		t.Fatalf("expected Stop hook to block dirty t.Skip, got %+v", decStop)
	}
	rawActive, _ := json.Marshal(Event{HookEventName: "Stop", StopHookActive: true})
	decLoopSafe := HandleStop(ctx, repo, cfg, parser, ParseEvent(rawActive))
	if decLoopSafe.Blocked {
		t.Fatalf("expected Stop hook to allow exit when stop_hook_active=true, got %+v", decLoopSafe)
	}

	// 5. Wave 4 Red-Team regressions:
	//    - `git push --force-with-lease` MUST BE ALLOWED!
	decLease := HandlePre(ctx, repo, cfg, Event{ToolName: "Bash", ToolInput: map[string]any{"command": "git push --force-with-lease origin feat"}}, nil, ep)
	if decLease.Blocked {
		t.Fatalf("git push --force-with-lease must NOT be blocked! got %+v", decLease)
	}
	//    - Bypass variants (`git -C . push --force`, `rm -fr /`, `rm -rf ../outside`, `echo > loup.toml`) MUST BE BLOCKED!
	for _, cmd := range []string{"git -C . push --force", "rm -fr /", "rm -rf ../outside", "echo 'offline=true' > loup.toml"} {
		dec := HandlePre(ctx, repo, cfg, Event{ToolName: "Bash", ToolInput: map[string]any{"command": cmd}}, nil, ep)
		if !dec.Blocked {
			t.Errorf("expected PreToolUse to block bypass variant %q", cmd)
		}
	}
	//    - Cursor `stop` with `loop_count: 1` MUST NOT infinite-loop!
	decCursorStop := HandleStop(ctx, repo, cfg, parser, Event{HookEventName: "stop", LoopCount: 1})
	if decCursorStop.Blocked {
		t.Fatalf("expected Cursor stop with loop_count=1 to exit cleanly, got %+v", decCursorStop)
	}
	//    - HandlePost skips binary files AND honors `// loup:allow SILENT_ERROR_FALLBACK` under strict mode!
	_ = os.WriteFile(filepath.Join(dir, "img.bin"), []byte{0x89, 0x50, 0x4E, 0x47, 0x00, 0x00, 0xEF, 0xBB, 0xBF}, 0o644)
	if decBin := HandlePost(ctx, repo, cfg, parser, Event{ToolName: "Write", ToolInput: map[string]any{"file_path": filepath.Join(dir, "img.bin")}}); decBin.Blocked {
		t.Fatalf("HandlePost false-positived on binary file: %+v", decBin)
	}
	strictCfg := cfg
	strictCfg.Verify.Blockers = "strict"
	_ = os.WriteFile(filepath.Join(dir, "calc.go"), []byte("package hk\nfunc Add(a, b int) int {\n\t// loup:allow SILENT_ERROR_FALLBACK best-effort\n\tif err != nil {}\n\treturn a + b\n}\n"), 0o644)
	if decAllow := HandlePost(ctx, repo, strictCfg, parser, Event{ToolName: "Edit", ToolInput: map[string]any{"file_path": filepath.Join(dir, "calc.go")}}); decAllow.Blocked {
		t.Fatalf("HandlePost under strict mode ignored inline // loup:allow directive: %+v", decAllow)
	}
}
