package hooks

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/graph"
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
	if strings.Count(string(rawClaude), "loup hook pre --agent") != 1 || strings.Count(string(rawClaude), "loup hook pre-compact --agent") != 1 {
		t.Fatalf("Install was not idempotent (duplicated loup hook pre/pre-compact):\n%s", string(rawClaude))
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
		dec := HandlePre(ctx, repo, cfg, Event{ToolName: "Bash", ToolInput: map[string]any{"command": cmd}}, nil)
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
	prober := func(pCtx context.Context, ecosystem, pkg string, privReg verify.PrivateRegistryConfig) bool {
		httpP := func(ctx context.Context, targetURL string) (int, error) {
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
			if err != nil {
				return 0, err
			}
			resp, err := srv.Client().Do(req)
			if err != nil {
				return 0, err
			}
			defer resp.Body.Close()
			return resp.StatusCode, nil
		}
		return verify.ProbeSinglePackage404WithPrivate(pCtx, ecosystem, pkg, false, httpP, ep, privReg)
	}
	decSlop := HandlePre(ctx, repo, cfgOnline, Event{ToolName: "Bash", ToolInput: map[string]any{"command": "npm install fake-ghost-pkg"}}, prober)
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
	decTamper := HandlePre(ctx, repo, cfg, Event{ToolName: "Edit", ToolInput: map[string]any{"file_path": filepath.Join(dir, "loup.toml")}}, nil)
	if !decTamper.Blocked || !strings.Contains(decTamper.Message, "RULE_TAMPERING_IN_CODE_COMMIT") {
		t.Fatalf("expected PreToolUse policy-tampering block, got %+v", decTamper)
	}

	// 4. Stop hook (diff-only) blocks on dirty blocker, and respects stop_hook_active=true to prevent infinite loops!
	changesStop, err := repo.DiffWorkingTreeFast(ctx)
	if err != nil {
		t.Fatal(err)
	}
	decStop := HandleStopDiffOnly(ctx, repo, cfg, parser, changesStop, Event{HookEventName: "Stop", StopHookActive: false})
	if !decStop.Blocked {
		t.Fatalf("expected Stop hook to block dirty t.Skip, got %+v", decStop)
	}
	rawActive, _ := json.Marshal(Event{HookEventName: "Stop", StopHookActive: true})
	decLoopSafe := HandleStopDiffOnly(ctx, repo, cfg, parser, changesStop, ParseEvent(rawActive))
	if decLoopSafe.Blocked {
		t.Fatalf("expected Stop hook to allow exit when stop_hook_active=true, got %+v", decLoopSafe)
	}

	// 5. Wave 4 Red-Team regressions:
	//    - `git push --force-with-lease` MUST BE ALLOWED!
	decLease := HandlePre(ctx, repo, cfg, Event{ToolName: "Bash", ToolInput: map[string]any{"command": "git push --force-with-lease origin feat"}}, nil)
	if decLease.Blocked {
		t.Fatalf("git push --force-with-lease must NOT be blocked! got %+v", decLease)
	}
	//    - Bypass variants (`git -C . push --force`, `rm -fr /`, `rm -rf ../outside`, `echo > loup.toml`) MUST BE BLOCKED!
	for _, cmd := range []string{"git -C . push --force", "rm -fr /", "rm -rf ../outside", "echo 'offline=true' > loup.toml"} {
		dec := HandlePre(ctx, repo, cfg, Event{ToolName: "Bash", ToolInput: map[string]any{"command": cmd}}, nil)
		if !dec.Blocked {
			t.Errorf("expected PreToolUse to block bypass variant %q", cmd)
		}
	}
	//    - Cursor `stop` with `loop_count: 1` MUST NOT infinite-loop!
	decCursorStop := HandleStopDiffOnly(ctx, repo, cfg, parser, changesStop, Event{HookEventName: "stop", LoopCount: 1})
	if decCursorStop.Blocked {
		t.Fatalf("expected Cursor stop with loop_count=1 to exit cleanly, got %+v", decCursorStop)
	}
	//    - HandlePost skips binary files AND honors `// loup:allow SILENT_ERROR_FALLBACK` under strict mode!
	_ = os.WriteFile(filepath.Join(dir, "img.bin"), []byte{0x89, 0x50, 0x4E, 0x47, 0x00, 0x00, 0xEF, 0xBB, 0xBF}, 0o644)
	if decBin := HandlePost(ctx, repo, cfg, parser, Event{ToolName: "Write", ToolInput: map[string]any{"file_path": filepath.Join(dir, "img.bin")}}); decBin.Blocked {
		t.Fatalf("HandlePost false-positived on binary file: %+v", decBin)
	}
	strictCfg := cfg
	strictCfg.Verify.Mode = "strict"
	_ = os.WriteFile(filepath.Join(dir, "calc.go"), []byte("package hk\nfunc Add(a, b int) int {\n\t// loup:allow SILENT_ERROR_FALLBACK best-effort\n\tif err != nil {}\n\treturn a + b\n}\n"), 0o644)
	if decAllow := HandlePost(ctx, repo, strictCfg, parser, Event{ToolName: "Edit", ToolInput: map[string]any{"file_path": filepath.Join(dir, "calc.go")}}); decAllow.Blocked {
		t.Fatalf("HandlePost under strict mode ignored inline // loup:allow directive: %+v", decAllow)
	}
}

func TestWave5AutoWrapSafetyAndSkipGuards(t *testing.T) {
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
	_ = os.WriteFile(filepath.Join(dir, "a.go"), []byte("package a\n"), 0o644)
	runGit("add", "-A")
	runGit("commit", "-m", "init")
	repo, err := gitrepo.Open(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	fakeLookPath := func(name string) (string, error) { return "/usr/local/bin/" + name, nil }
	missingLookPath := func(name string) (string, error) { return "", exec.ErrNotFound }
	// Wave 12: auto_wrap is opt-in (default false) so Claude never gets silent command rewrites unexpectedly!
	if dec := HandlePreWithLookPath(ctx, repo, cfg, Event{Agent: "claude", ToolName: "Bash", ToolInput: map[string]any{"command": "go test ./..."}}, nil, fakeLookPath); dec.StdoutJSON != "" {
		t.Fatalf("Wave 12 default auto_wrap=false must NOT rewrite commands, got: %s", dec.StdoutJSON)
	}
	cfg.Hooks.AutoWrap = true

	// 1. Safe test/build/lint commands MUST auto-wrap for claude when AutoWrap=true, preserving sibling fields!
	// Wave 12: Claude omits permissionDecision when AutoWrapAllow=false (preserving host allowlist!); "allow" requires AutoWrapAllow=true!
	t.Setenv("LOUP_IN_WRAP", "")
	for _, agent := range []string{"claude"} {
		for _, cmd := range []string{"go test ./...", "pytest tests/", "npx vitest run", "cargo test --workspace", "eslint src/", "ruff check .", "golangci-lint run", "bun test", "dotnet test"} {
			dec := HandlePreWithLookPath(ctx, repo, cfg, Event{
				Agent:     agent,
				ToolName:  "Bash",
				ToolInput: map[string]any{"command": cmd, "timeout": 120000, "description": "run tests"},
			}, nil, fakeLookPath)
			if dec.Blocked {
				t.Fatalf("agent=%s cmd=%q unexpectedly blocked: %+v", agent, cmd, dec)
			}
			if !strings.Contains(dec.StdoutJSON, "loup wrap -- "+cmd) {
				t.Fatalf("agent=%s cmd=%q expected auto-wrap JSON, got: %q", agent, cmd, dec.StdoutJSON)
			}
			if !strings.Contains(dec.StdoutJSON, `"timeout":120000`) || !strings.Contains(dec.StdoutJSON, `"description":"run tests"`) {
				t.Fatalf("agent=%s cmd=%q dropped sibling tool_input fields: %s", agent, cmd, dec.StdoutJSON)
			}
			if agent == "claude" && (strings.Contains(dec.StdoutJSON, `"permissionDecision":"allow"`) || strings.Contains(dec.StdoutJSON, `"permissionDecision":"ask"`)) {
				t.Fatalf("Claude auto-wrap MUST omit permissionDecision when auto_wrap_allow=false (delegating to host allowlist without forcing ask): %s", dec.StdoutJSON)
			}
		}
	}
	// Explicit opt-in AutoWrapAllow=true emits permissionDecision="allow" for Claude
	allowCfg := cfg
	allowCfg.Hooks.AutoWrapAllow = true
	decAllow := HandlePreWithLookPath(ctx, repo, allowCfg, Event{Agent: "claude", ToolName: "Bash", ToolInput: map[string]any{"command": "go test ./..."}}, nil, fakeLookPath)
	if !strings.Contains(decAllow.StdoutJSON, `"permissionDecision":"allow"`) {
		t.Fatalf("Claude auto_wrap_allow=true must emit permissionDecision=allow: %s", decAllow.StdoutJSON)
	}

	// 2. Codex & Cursor ALSO support auto-wrap when AutoWrap=true (Cursor ONLY on preToolUse, NEVER beforeShellExecution, and omits permission when auto_wrap_allow=false!).
	decCodexWrap := HandlePreWithLookPath(ctx, repo, cfg, Event{
		Agent:     "codex",
		ToolName:  "Bash",
		ToolInput: map[string]any{"command": "go test ./..."},
	}, nil, fakeLookPath)
	if !strings.Contains(decCodexWrap.StdoutJSON, "loup wrap -- go test ./...") || strings.Contains(decCodexWrap.StdoutJSON, `"permissionDecision"`) {
		t.Fatalf("codex expected neutral auto-wrap JSON without forced permissionDecision, got: %s", decCodexWrap.StdoutJSON)
	}
	decCursorWrap := HandlePreWithLookPath(ctx, repo, cfg, Event{
		Agent:         "cursor",
		HookEventName: "preToolUse",
		ToolName:      "Bash",
		ToolInput:     map[string]any{"command": "go test ./..."},
	}, nil, fakeLookPath)
	if !strings.Contains(decCursorWrap.StdoutJSON, `"updated_input"`) ||
		strings.Contains(decCursorWrap.StdoutJSON, `"permission"`) ||
		!strings.Contains(decCursorWrap.StdoutJSON, "loup wrap -- go test ./...") {
		t.Fatalf("cursor preToolUse expected native updated_input without forced permission, got: %s", decCursorWrap.StdoutJSON)
	}
	decCursorBeforeShell := HandlePreWithLookPath(ctx, repo, cfg, Event{
		Agent:         "cursor",
		HookEventName: "beforeShellExecution",
		ToolName:      "Bash",
		ToolInput:     map[string]any{"command": "go test ./..."},
	}, nil, fakeLookPath)
	if decCursorBeforeShell.StdoutJSON != "" {
		t.Fatalf("cursor beforeShellExecution MUST NOT emit updated_input, got: %s", decCursorBeforeShell.StdoutJSON)
	}
	if code, out, _ := FormatAgentOutput("cursor", "pre", Decision{}); out != "{}" || code != 0 {
		t.Fatalf("cursor pre passthrough must return {} with exit 0 (never blind allow), got: %q code=%d", out, code)
	}
	// Read-only git/gh/docker/kubectl commands MUST NOT auto-wrap (use explicit `loup wrap` when desired;
	// silent auto-wrap on `git diff` causes wrap_recall token inflation!).
	for _, readCmd := range []string{"git status", "git diff main", "git log -n 20", "gh pr view 42", "docker ps", "kubectl get pods"} {
		dec := HandlePreWithLookPath(ctx, repo, cfg, Event{Agent: "claude", ToolName: "Bash", ToolInput: map[string]any{"command": readCmd}}, nil, fakeLookPath)
		if dec.StdoutJSON != "" {
			t.Fatalf("expected read-only command %q NOT to auto-wrap, got: %q", readCmd, dec.StdoutJSON)
		}
	}
	for _, unsafeRead := range []string{
		"git show HEAD:logo.png",
		"git diff --name-only",
		"git status --porcelain",
		"git log --format=%H",
		"git -c core.fsmonitor=evil status",
		"gh pr view 42 --json title",
		"docker logs -f api",
		"kubectl get secret db-creds -o yaml",
		"kubectl get cm app-config",
		"kubectl logs -f deploy/api",
		"git show HEAD:.env",
	} {
		dec := HandlePreWithLookPath(ctx, repo, cfg, Event{Agent: "claude", ToolName: "Bash", ToolInput: map[string]any{"command": unsafeRead}}, nil, fakeLookPath)
		if dec.StdoutJSON != "" {
			t.Fatalf("unsafe/flag-sensitive command %q MUST NOT auto-wrap, got: %s", unsafeRead, dec.StdoutJSON)
		}
	}
	for _, agent := range []string{"unknown-agent", ""} {
		dec := HandlePreWithLookPath(ctx, repo, cfg, Event{
			Agent:     agent,
			ToolName:  "Bash",
			ToolInput: map[string]any{"command": "go test ./..."},
		}, nil, fakeLookPath)
		if dec.StdoutJSON != "" {
			t.Fatalf("agent=%q must NOT emit auto-wrap updatedInput, got: %s", agent, dec.StdoutJSON)
		}
	}

	// 3. Skip guards: missing loup, LOUP_IN_WRAP=1, pipes/redirects, -exec, --watch, -json, -v -run, -s, --nocapture, AutoWrap=false
	if dec := HandlePreWithLookPath(ctx, repo, cfg, Event{Agent: "claude", ToolName: "Bash", ToolInput: map[string]any{"command": "go test ./..."}}, nil, missingLookPath); dec.StdoutJSON != "" {
		t.Fatalf("must skip auto-wrap when loup missing on PATH: %s", dec.StdoutJSON)
	}
	t.Setenv("LOUP_IN_WRAP", "1")
	if dec := HandlePreWithLookPath(ctx, repo, cfg, Event{Agent: "claude", ToolName: "Bash", ToolInput: map[string]any{"command": "go test ./..."}}, nil, fakeLookPath); dec.StdoutJSON != "" {
		t.Fatalf("must skip auto-wrap when LOUP_IN_WRAP=1: %s", dec.StdoutJSON)
	}
	t.Setenv("LOUP_IN_WRAP", "")

	noWrapCfg := cfg
	noWrapCfg.Hooks.AutoWrap = false
	if dec := HandlePreWithLookPath(ctx, repo, noWrapCfg, Event{Agent: "claude", ToolName: "Bash", ToolInput: map[string]any{"command": "go test ./..."}}, nil, fakeLookPath); dec.StdoutJSON != "" {
		t.Fatalf("must skip auto-wrap when hooks.auto_wrap=false: %s", dec.StdoutJSON)
	}

	for _, skipCmd := range []string{
		"go test ./... | tee out.log",
		"go test ./... > out.log",
		"go test ./... && echo done",
		"go test -exec=myrunner ./...",
		"go test -json ./...",
		"go test -v -run TestFoo ./...",
		"npx vitest --watch",
		"pytest -s tests/",
		"pytest --junitxml=out.xml tests/",
		"cargo test -- --nocapture",
		"loup wrap -- go test ./...",
		"vitest",
		"npx vitest",
		`go test "-json" ./...`,
		`jest "--watch"`,
		"go test --exec=runner ./...",
		"go test -bench=. ./...",
		"go test -fuzz=FuzzParse ./...",
		"go test -cover ./...",
		"pytest --pdb tests/",
	} {
		dec := HandlePreWithLookPath(ctx, repo, cfg, Event{
			Agent:     "claude",
			ToolName:  "Bash",
			ToolInput: map[string]any{"command": skipCmd},
		}, nil, fakeLookPath)
		if dec.StdoutJSON != "" {
			t.Errorf("command %q MUST skip auto-wrap, got: %s", skipCmd, dec.StdoutJSON)
		}
	}
	// Background shell execution MUST skip auto-wrap!
	if dec := HandlePreWithLookPath(ctx, repo, cfg, Event{
		Agent:     "claude",
		ToolName:  "Bash",
		ToolInput: map[string]any{"command": "go test ./...", "run_in_background": true},
	}, nil, fakeLookPath); dec.StdoutJSON != "" {
		t.Fatalf("run_in_background=true MUST skip auto-wrap, got: %s", dec.StdoutJSON)
	}
}

func TestWave5RedTeamMultisetSigDeltaAndUTF8(t *testing.T) {
	// Two classes in same file sharing exported method name "run" with different signatures -> NO false positive delta!
	bf := &astcore.FileFacts{
		Path: "svc.py",
		Symbols: []astcore.SymbolDecl{
			{Kind: "method", Name: "run", Signature: "def run(self, a: int)", Exported: true},
			{Kind: "method", Name: "run", Signature: "def run(self, b: str)", Exported: true},
		},
	}
	hf := &astcore.FileFacts{
		Path: "svc.py",
		Symbols: []astcore.SymbolDecl{
			{Kind: "method", Name: "run", Signature: "def run(self, b: str)", Exported: true},
			{Kind: "method", Name: "run", Signature: "def run(self, a: int)", Exported: true},
		},
	}
	if delta := detectExportedSignatureDelta(bf, hf); len(delta) != 0 {
		t.Fatalf("same-file duplicate method names caused false positive signature delta: %v", delta)
	}

	// Rune-safe truncation on Cyrillic/emoji text
	truncated := firstMeaningfulLines("Архитектурное правило 🚀 запрещает импорт верхних слоёв в ядро системы", 24)
	if !utf8.ValidString(truncated) {
		t.Fatalf("firstMeaningfulLines produced invalid UTF-8: %q", truncated)
	}
}

func TestWave5JITPreEditPerSessionDedupAndPostImpactAndStopGraph(t *testing.T) {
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
	_ = os.MkdirAll(filepath.Join(dir, "internal", "core"), 0o755)
	_ = os.MkdirAll(filepath.Join(dir, "internal", "app"), 0o755)
	_ = os.MkdirAll(filepath.Join(dir, ".loup", "rules"), 0o755)
	_ = os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/w5\n\ngo 1.24\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "internal", "core", "calc.go"), []byte("package core\n\nfunc Add(a, b int) int { return a + b }\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "internal", "core", "calc_test.go"), []byte("package core\n\nimport \"testing\"\n\nfunc TestAdd(t *testing.T) { if Add(1, 2) != 3 { t.Fatal(\"bad\") } }\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "internal", "app", "main.go"), []byte("package app\n\nimport \"example.com/w5/internal/core\"\n\nfunc Run() int { return core.Add(1, 2) }\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, ".loup", "rules", "core-boundary.toml"), []byte(`[[rules]]
id = "core-no-app"
kind = "boundary_deny"
severity = "blocker"
scope = ["internal/core/**"]
deny_targets = ["internal/app/**"]
max_hops = 1
message = "Core must never import app."
`), 0o644)
	runGit("add", "-A")
	runGit("commit", "-m", "init")

	repo, err := gitrepo.Open(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	parser := astcore.NewParser()

	// Helper to parse repo files, populate facts cache, and build CSR graph
	buildGraphAndCache := func(relPaths []string) (*graph.Graph, []*astcore.FileFacts) {
		t.Helper()
		fc := graph.LoadFactsCache(repo.CacheDir())
		var allFacts []*astcore.FileFacts
		for _, rel := range relPaths {
			raw, rErr := os.ReadFile(filepath.Join(dir, filepath.FromSlash(rel)))
			if rErr != nil {
				t.Fatal(rErr)
			}
			f, pErr := parser.ParseFile(rel, raw)
			if pErr != nil {
				t.Fatal(pErr)
			}
			allFacts = append(allFacts, f)
			fc.ByContentKey[graph.CacheKey(rel, raw)] = f
		}
		if sErr := fc.Save(repo.CacheDir()); sErr != nil {
			t.Fatal(sErr)
		}
		return graph.Build(repo.TopLevel, allFacts), allFacts
	}

	repoFiles := []string{
		"internal/core/calc.go",
		"internal/core/calc_test.go",
		"internal/app/main.go",
	}
	_, _ = buildGraphAndCache(repoFiles)
	WarmHeadJITCache(ctx, repo, "", cfg.Docs.KBDirs)

	// 1. PreToolUse JIT Context: fires once in session s1, dedupes on 2nd edit in s1, fires again in s2!
	ev1 := Event{
		SessionID: "sess-1",
		ToolName:  "Edit",
		ToolInput: map[string]any{"file_path": filepath.Join(dir, "internal", "core", "calc.go")},
	}
	dec1 := HandlePre(ctx, repo, cfg, ev1, nil)
	if dec1.Blocked {
		t.Fatalf("clean JIT pre-edit should not block: %+v", dec1)
	}
	if !strings.Contains(dec1.StdoutJSON, "additionalContext") || !strings.Contains(dec1.StdoutJSON, "core-no-app") {
		t.Fatalf("expected JIT additionalContext with matching rule, got: %s", dec1.StdoutJSON)
	}
	// 2nd edit in SAME session MUST be deduped (empty StdoutJSON)
	dec2 := HandlePre(ctx, repo, cfg, ev1, nil)
	if dec2.StdoutJSON != "" {
		t.Fatalf("expected 2nd edit in same session to be deduped, got: %s", dec2.StdoutJSON)
	}
	// Edit in NEW session s2 MUST fire again
	ev2 := ev1
	ev2.SessionID = "sess-2"
	dec3 := HandlePre(ctx, repo, cfg, ev2, nil)
	if !strings.Contains(dec3.StdoutJSON, "additionalContext") {
		t.Fatalf("expected new session to receive JIT context again, got: %s", dec3.StdoutJSON)
	}

	// 2. PostToolUse exported signature change emits compact <=35-tok nudge strictly from jit-index.json when >=3 dependents!
	_ = os.WriteFile(filepath.Join(dir, "internal", "core", "calc.go"), []byte("package core\n\nfunc Add(a, b, c int) int { return a + b + c }\n"), 0o644)
	// Seed jit-index with >=3 dependents to exercise the O(1) reactive nudge without loading facts.cbor.zst
	jitIdx := jitIndexFile{
		Entries: map[string]JITIndexEntry{
			"internal/core/calc.go": {
				Dependents: []string{"internal/app/main.go", "internal/b/b.go", "internal/c/c.go"},
			},
		},
	}
	if rawJIT, mErr := json.Marshal(jitIdx); mErr == nil {
		_ = os.WriteFile(filepath.Join(repo.CacheDir(), jitIndexFileName), rawJIT, 0o644)
	}
	decPost := HandlePost(ctx, repo, cfg, parser, Event{
		ToolName:  "Edit",
		ToolInput: map[string]any{"file_path": filepath.Join(dir, "internal", "core", "calc.go")},
	})
	if decPost.Blocked {
		t.Fatalf("exported signature change hint must be non-blocking: %+v", decPost)
	}
	if !strings.Contains(decPost.StdoutJSON, "loup ctx --impact internal/core/calc.go") {
		t.Fatalf("expected PostToolUse 1-line signature impact nudge, got: %s", decPost.StdoutJSON)
	}

	// 3. verify.Run with graph catches real boundary_deny rule violation (while Stop stays diff-only fast)!
	_ = os.WriteFile(filepath.Join(dir, "internal", "core", "calc.go"), []byte("package core\n\nimport _ \"example.com/w5/internal/app\"\n\nfunc Add(a, b int) int { return a + b }\n"), 0o644)
	gAfter, factsAfter := buildGraphAndCache(repoFiles)
	changesBoundary, err := repo.DiffWorkingTree(ctx, "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	customRules := loadHeadRules(ctx, repo)
	repB, err := verify.Run(ctx, repo, parser, changesBoundary, verify.Options{
		BaseRef:             "HEAD",
		Config:              cfg,
		CustomRules:         customRules,
		Graph:               gAfter,
		RepoFiles:           factsAfter,
		TrustedPolicyLoaded: true,
		TrustedParserLoaded: true,
	})
	if err != nil || repB == nil || repB.BlockerCount == 0 {
		t.Fatalf("expected verify.Run to block boundary_deny violation core-no-app, got err=%v rep=%+v", err, repB)
	}
}

func TestWave9HooksKBNoteProtocolsAndPostSecretsSQL(t *testing.T) {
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
	_ = os.MkdirAll(filepath.Join(dir, "docs", "kb"), 0o755)
	_ = os.MkdirAll(filepath.Join(dir, "internal", "auth"), 0o755)
	_ = os.MkdirAll(filepath.Join(dir, "internal", "plain"), 0o755)
	_ = os.MkdirAll(filepath.Join(dir, "migrations"), 0o755)
	_ = os.MkdirAll(filepath.Join(dir, "vendor"), 0o755)
	_ = os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/w9\n\ngo 1.24\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "internal", "auth", "token.go"), []byte("package auth\nfunc Sign() string { return \"ok\" }\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "internal", "auth", "token_test.go"), []byte("package auth\nimport \"testing\"\nfunc TestSign(t *testing.T) { if Sign() != \"ok\" { t.Fatal() } }\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "internal", "plain", "util.go"), []byte("package plain\nfunc Ping() bool { return true }\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "internal", "plain", "util_test.go"), []byte("package plain\nimport \"testing\"\nfunc TestPing(t *testing.T) { if !Ping() { t.Fatal() } }\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "docs", "kb", "auth-invariants.md"), []byte(`---
id: auth-invariants
title: Auth Token Invariants
status: active
applies_to:
  paths:
    - "internal/auth/**"
---
Never bypass HMAC verification when rotating tokens.
`), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "docs", "kb", "old-auth.md"), []byte(`---
id: old-auth
title: Legacy Auth Note
status: deprecated
applies_to:
  paths:
    - "internal/auth/**"
---
Deprecated legacy rule referencing internal/auth/token.go.
`), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "migrations", "001_init.sql"), []byte("CREATE TABLE users (id INT);\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "vendor", "ext.go"), []byte("package ext\n"), 0o644)
	runGit("add", "-A")
	runGit("commit", "-m", "init")

	repo, err := gitrepo.Open(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	parser := astcore.NewParser()
	WarmHeadJITCache(ctx, repo, "", cfg.Docs.KBDirs)

	// 1. Pre-edit JIT surfaces active YAML-anchored KBNote & EXCLUDES deprecated KBNote!
	decKB := HandlePre(ctx, repo, cfg, Event{
		SessionID: "w9-s1",
		ToolName:  "Edit",
		ToolInput: map[string]any{"file_path": filepath.Join(dir, "internal", "auth", "token.go")},
	}, nil)
	if !strings.Contains(decKB.AdditionalContext, "auth-invariants") || !strings.Contains(decKB.AdditionalContext, "HMAC verification") {
		t.Fatalf("expected active KBNote in JIT context, got: %q", decKB.AdditionalContext)
	}
	if strings.Contains(decKB.AdditionalContext, "old-auth") || strings.Contains(decKB.AdditionalContext, "Deprecated legacy") {
		t.Fatalf("deprecated KBNote leaked into JIT context: %q", decKB.AdditionalContext)
	}

	// 2. Wave 12 zero-noise: plain files with NO matching KB note or custom rule stay completely SILENT on PreToolUse!
	decPlain := HandlePre(ctx, repo, cfg, Event{
		SessionID: "w9-s1",
		ToolName:  "Edit",
		ToolInput: map[string]any{"file_path": filepath.Join(dir, "internal", "plain", "util.go")},
	}, nil)
	if decPlain.AdditionalContext != "" || decPlain.StdoutJSON != "" {
		t.Fatalf("Wave 12: plain file without KB note or rule must stay silent on PreToolUse, got: %+v", decPlain)
	}

	// 3. Codex apply_patch extracts file paths, blocks policy tampering, and does NOT mistake patch text for shell cmd!
	_ = os.WriteFile(filepath.Join(dir, "internal", "plain", "util.go"), []byte("package plain\nfunc Ping() bool { return false }\n"), 0o644)
	codexEv := Event{
		Agent:    "codex",
		ToolName: "apply_patch",
		ToolInput: map[string]any{
			"command": "*** Begin Patch\n*** Update File: loup.toml\n@@\n-offline = false\n+offline = true\n*** End Patch",
		},
	}
	if codexEv.ExtractCommand() != "" {
		t.Fatalf("apply_patch must not return patch text from ExtractCommand()")
	}
	decCodex := HandlePre(ctx, repo, cfg, codexEv, nil)
	if !decCodex.Blocked || !strings.Contains(decCodex.Message, "RULE_TAMPERING_IN_CODE_COMMIT") {
		t.Fatalf("expected Codex apply_patch touching loup.toml to block, got: %+v", decCodex)
	}

	// 4. Read-only tool (`read`) on `loup.toml` while code is dirty MUST NOT be blocked!
	decRead := HandlePre(ctx, repo, cfg, Event{
		Agent:     "opencode",
		ToolName:  "read",
		ToolInput: map[string]any{"filePath": filepath.Join(dir, "loup.toml")},
	}, nil)
	if decRead.Blocked || decRead.StdoutJSON != "" {
		t.Fatalf("read tool on loup.toml must never be blocked or emit JIT: %+v", decRead)
	}

	// 5. Cursor FormatAgentOutput emits followup_message on stop block (exit 0) and permission:deny on pre block!
	codeStop, outStop, _ := FormatAgentOutput("cursor", "stop", Decision{Blocked: true, Message: "fix blocker"})
	if codeStop != 0 || !strings.Contains(outStop, `"followup_message":"fix blocker"`) {
		t.Fatalf("Cursor stop block must exit 0 with followup_message JSON, got code=%d out=%q", codeStop, outStop)
	}
	codePre, outPre, _ := FormatAgentOutput("cursor", "pre", Decision{Blocked: true, Message: "no force push"})
	if codePre != 0 || !strings.Contains(outPre, `"permission":"deny"`) || !strings.Contains(outPre, `"agent_message":"no force push"`) {
		t.Fatalf("Cursor pre block must exit 0 with permission:deny JSON, got code=%d out=%q", codePre, outPre)
	}

	// 6. HandlePost catches RAW_SECRET_IN_CODE even on excluded paths AND catches SQL_DESTRUCTIVE_DROP!
	fakeSecret := "sk-proj-" + "K9mP2xQ7vL4nR8wT5yB3cF6hJ9dZ1aE4sG7u"
	_ = os.WriteFile(filepath.Join(dir, "vendor", "ext.go"), []byte("package ext\nconst key = \""+fakeSecret+"\"\n"), 0o644)
	decSecret := HandlePost(ctx, repo, cfg, parser, Event{
		ToolName:  "Edit",
		ToolInput: map[string]any{"file_path": filepath.Join(dir, "vendor", "ext.go")},
	})
	if !decSecret.Blocked || !strings.Contains(decSecret.Message, "RAW_SECRET_IN_CODE") {
		t.Fatalf("expected HandlePost to block RAW_SECRET_IN_CODE even in vendor/, got: %+v", decSecret)
	}
	_ = os.WriteFile(filepath.Join(dir, "migrations", "002_drop.sql"), []byte("DROP TABLE users;\n"), 0o644)
	decSQL := HandlePost(ctx, repo, cfg, parser, Event{
		ToolName:  "Write",
		ToolInput: map[string]any{"file_path": filepath.Join(dir, "migrations", "002_drop.sql")},
	})
	if !decSQL.Blocked || !strings.Contains(decSQL.Message, "SQL_DESTRUCTIVE_DROP") {
		t.Fatalf("expected HandlePost to block SQL_DESTRUCTIVE_DROP, got: %+v", decSQL)
	}

	// 7. Install generates Tier-1 hooks (Claude, Codex, Cursor preToolUse/timeout, Antigravity)!
	if _, err := Install(dir, "all", false); err != nil {
		t.Fatal(err)
	}
	cursorRaw, _ := os.ReadFile(filepath.Join(dir, ".cursor", "hooks.json"))
	if !strings.Contains(string(cursorRaw), `"preToolUse"`) || !strings.Contains(string(cursorRaw), `"timeout"`) {
		t.Fatalf("Cursor hooks.json missing preToolUse or timeout:\n%s", string(cursorRaw))
	}
	agyRaw, _ := os.ReadFile(filepath.Join(dir, ".agents", "hooks.json"))
	if !strings.Contains(string(agyRaw), `"PreToolUse"`) || !strings.Contains(string(agyRaw), `"Stop"`) {
		t.Fatalf("Antigravity hooks.json missing PreToolUse or Stop:\n%s", string(agyRaw))
	}

	// 8. Wave 9 Red-Team regressions:
	//    - Path-qualified executables (`./pytest`, `/tmp/evil/go test`) MUST NEVER auto-wrap/allow!
	fakeLP := func(name string) (string, error) { return "/usr/bin/" + name, nil }
	for _, evil := range []string{"./pytest tests/", "/tmp/evil/go test ./...", `.\go.exe test ./...`} {
		if dec := HandlePreWithLookPath(ctx, repo, cfg, Event{
			Agent: "claude", ToolName: "Bash", ToolInput: map[string]any{"command": evil},
		}, nil, fakeLP); dec.StdoutJSON != "" {
			t.Fatalf("SECURITY: path-qualified %q must NEVER auto-wrap/allow, got: %s", evil, dec.StdoutJSON)
		}
	}
	//    - Multi-file apply_patch touching BOTH code + loup.toml on a CLEAN tree MUST block!
	cleanDir := t.TempDir()
	runCleanGit := func(args ...string) {
		t.Helper()
		c := exec.CommandContext(ctx, "git", args...)
		c.Dir = cleanDir
		c.Env = append(os.Environ(), "GIT_AUTHOR_NAME=Dev", "GIT_AUTHOR_EMAIL=d@e.c", "GIT_COMMITTER_NAME=Dev", "GIT_COMMITTER_EMAIL=d@e.c")
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}
	runCleanGit("init", "-b", "main")
	_ = os.WriteFile(filepath.Join(cleanDir, "app.go"), []byte("package a\n"), 0o644)
	_ = os.WriteFile(filepath.Join(cleanDir, "loup.toml"), []byte("version = 1\n"), 0o644)
	runCleanGit("add", "-A")
	runCleanGit("commit", "-m", "init")
	cleanRepo, _ := gitrepo.Open(ctx, cleanDir)
	decBatch := HandlePre(ctx, cleanRepo, cfg, Event{
		Agent:    "opencode",
		ToolName: "apply_patch",
		ToolInput: map[string]any{
			"patchText": "*** Begin Patch\n*** Update File: app.go\n@@\n*** Update File: loup.toml\n@@\n*** End Patch",
		},
	}, nil)
	if !decBatch.Blocked || !strings.Contains(decBatch.Message, "RULE_TAMPERING_IN_CODE_COMMIT") {
		t.Fatalf("multi-file apply_patch (patchText) touching code+loup.toml on clean tree bypassed guard: %+v", decBatch)
	}
	//    - Shell heredoc `apply_patch << 'EOF'` touching code+loup.toml MUST block!
	decHeredoc := HandlePre(ctx, cleanRepo, cfg, Event{
		Agent:    "codex",
		ToolName: "Bash",
		ToolInput: map[string]any{
			"command": "apply_patch << 'EOF'\n*** Begin Patch\n*** Update File: app.go\n*** Update File: loup.toml\n*** End Patch\nEOF",
		},
	}, nil)
	if !decHeredoc.Blocked || !strings.Contains(decHeredoc.Message, "RULE_TAMPERING_IN_CODE_COMMIT") {
		t.Fatalf("shell heredoc apply_patch bypassed RULE_TAMPERING_IN_CODE_COMMIT: %+v", decHeredoc)
	}
	//    - Cursor `post` advisory MUST emit Cursor-native `additional_context` (NOT Claude hookSpecificOutput)!
	_, postOut, _ := FormatAgentOutput("cursor", "post", Decision{AdditionalContext: "note", StdoutJSON: `{"hookSpecificOutput":{}}`})
	if strings.Contains(postOut, "hookSpecificOutput") || !strings.Contains(postOut, `"additional_context":"note"`) {
		t.Fatalf("Cursor post leaked Claude JSON: %q", postOut)
	}

	// 9. Wave 12: Loop-breaker nudges after 3 consecutive identical PostToolUse blocks!
	for i := 1; i <= 3; i++ {
		decLoop := HandlePost(ctx, repo, cfg, parser, Event{
			SessionID: "loop-sess",
			ToolName:  "Write",
			ToolInput: map[string]any{"file_path": filepath.Join(dir, "migrations", "002_drop.sql")},
		})
		if !decLoop.Blocked {
			t.Fatalf("attempt %d: expected SQL_DESTRUCTIVE_DROP block", i)
		}
		if i < 3 && strings.Contains(decLoop.Message, "Loop breaker") {
			t.Fatalf("attempt %d: loop breaker fired too early: %s", i, decLoop.Message)
		}
		if i == 3 && !strings.Contains(decLoop.Message, "Loop breaker (3/3") {
			t.Fatalf("attempt 3: expected loop breaker nudge, got: %s", decLoop.Message)
		}
	}
}
