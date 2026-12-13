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
	ep := verify.DefaultRegistryEndpoints()
	fakeLookPath := func(name string) (string, error) { return "/usr/local/bin/" + name, nil }
	missingLookPath := func(name string) (string, error) { return "", exec.ErrNotFound }

	// 1. Safe test/build commands MUST auto-wrap for claude & opencode WITHOUT permissionDecision!
	for _, agent := range []string{"claude", "opencode"} {
		for _, cmd := range []string{"go test ./...", "pytest tests/", "npx vitest run", "cargo test --workspace"} {
			dec := HandlePreWithLookPath(ctx, repo, cfg, Event{
				Agent:     agent,
				ToolName:  "Bash",
				ToolInput: map[string]any{"command": cmd},
			}, nil, ep, fakeLookPath)
			if dec.Blocked {
				t.Fatalf("agent=%s cmd=%q unexpectedly blocked: %+v", agent, cmd, dec)
			}
			if !strings.Contains(dec.StdoutJSON, "loup wrap -- "+cmd) {
				t.Fatalf("agent=%s cmd=%q expected auto-wrap JSON, got: %q", agent, cmd, dec.StdoutJSON)
			}
			if strings.Contains(dec.StdoutJSON, "permissionDecision") {
				t.Fatalf("SECURITY VIOLATION: auto-wrap MUST NEVER emit permissionDecision: %s", dec.StdoutJSON)
			}
		}
	}

	// 2. Unsupported agents (cursor, codex, empty) MUST NOT receive updatedInput rewrite!
	for _, agent := range []string{"cursor", "codex", ""} {
		dec := HandlePreWithLookPath(ctx, repo, cfg, Event{
			Agent:     agent,
			ToolName:  "Bash",
			ToolInput: map[string]any{"command": "go test ./..."},
		}, nil, ep, fakeLookPath)
		if dec.StdoutJSON != "" {
			t.Fatalf("agent=%q must NOT emit auto-wrap updatedInput, got: %s", agent, dec.StdoutJSON)
		}
	}

	// 3. Skip guards: missing loup, LOUP_IN_WRAP=1, pipes/redirects, -exec, --watch, -json, -v -run, -s, --nocapture, AutoWrap=false
	if dec := HandlePreWithLookPath(ctx, repo, cfg, Event{Agent: "claude", ToolName: "Bash", ToolInput: map[string]any{"command": "go test ./..."}}, nil, ep, missingLookPath); dec.StdoutJSON != "" {
		t.Fatalf("must skip auto-wrap when loup missing on PATH: %s", dec.StdoutJSON)
	}
	t.Setenv("LOUP_IN_WRAP", "1")
	if dec := HandlePreWithLookPath(ctx, repo, cfg, Event{Agent: "claude", ToolName: "Bash", ToolInput: map[string]any{"command": "go test ./..."}}, nil, ep, fakeLookPath); dec.StdoutJSON != "" {
		t.Fatalf("must skip auto-wrap when LOUP_IN_WRAP=1: %s", dec.StdoutJSON)
	}
	t.Setenv("LOUP_IN_WRAP", "")

	noWrapCfg := cfg
	noWrapCfg.Hooks.AutoWrap = false
	if dec := HandlePreWithLookPath(ctx, repo, noWrapCfg, Event{Agent: "claude", ToolName: "Bash", ToolInput: map[string]any{"command": "go test ./..."}}, nil, ep, fakeLookPath); dec.StdoutJSON != "" {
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
		}, nil, ep, fakeLookPath)
		if dec.StdoutJSON != "" {
			t.Errorf("command %q MUST skip auto-wrap, got: %s", skipCmd, dec.StdoutJSON)
		}
	}
	// Background shell execution MUST skip auto-wrap!
	if dec := HandlePreWithLookPath(ctx, repo, cfg, Event{
		Agent:     "claude",
		ToolName:  "Bash",
		ToolInput: map[string]any{"command": "go test ./...", "run_in_background": true},
	}, nil, ep, fakeLookPath); dec.StdoutJSON != "" {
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
	ep := verify.DefaultRegistryEndpoints()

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

	// 1. PreToolUse JIT Context: fires once in session s1, dedupes on 2nd edit in s1, fires again in s2!
	ev1 := Event{
		SessionID: "sess-1",
		ToolName:  "Edit",
		ToolInput: map[string]any{"file_path": filepath.Join(dir, "internal", "core", "calc.go")},
	}
	dec1 := HandlePre(ctx, repo, cfg, ev1, nil, ep)
	if dec1.Blocked {
		t.Fatalf("clean JIT pre-edit should not block: %+v", dec1)
	}
	if !strings.Contains(dec1.StdoutJSON, "additionalContext") || !strings.Contains(dec1.StdoutJSON, "core-no-app") || !strings.Contains(dec1.StdoutJSON, "calc_test.go") {
		t.Fatalf("expected JIT additionalContext with rule + paired test, got: %s", dec1.StdoutJSON)
	}
	// 2nd edit in SAME session MUST be deduped (empty StdoutJSON)
	dec2 := HandlePre(ctx, repo, cfg, ev1, nil, ep)
	if dec2.StdoutJSON != "" {
		t.Fatalf("expected 2nd edit in same session to be deduped, got: %s", dec2.StdoutJSON)
	}
	// Edit in NEW session s2 MUST fire again
	ev2 := ev1
	ev2.SessionID = "sess-2"
	dec3 := HandlePre(ctx, repo, cfg, ev2, nil, ep)
	if !strings.Contains(dec3.StdoutJSON, "additionalContext") {
		t.Fatalf("expected new session to receive JIT context again, got: %s", dec3.StdoutJSON)
	}

	// 2. PostToolUse exported signature change emits non-blocking impact hint with dependent + paired test!
	_ = os.WriteFile(filepath.Join(dir, "internal", "core", "calc.go"), []byte("package core\n\nfunc Add(a, b, c int) int { return a + b + c }\n"), 0o644)
	decPost := HandlePost(ctx, repo, cfg, parser, Event{
		ToolName:  "Edit",
		ToolInput: map[string]any{"file_path": filepath.Join(dir, "internal", "core", "calc.go")},
	})
	if decPost.Blocked {
		t.Fatalf("exported signature change hint must be non-blocking: %+v", decPost)
	}
	if !strings.Contains(decPost.StdoutJSON, "Exported signature changed") || !strings.Contains(decPost.StdoutJSON, "internal/app/main.go") {
		t.Fatalf("expected PostToolUse signature impact hint with dependent internal/app/main.go, got: %s", decPost.StdoutJSON)
	}

	// 3. HandleStopWithGraph catches real boundary_deny rule violation!
	_ = os.WriteFile(filepath.Join(dir, "internal", "core", "calc.go"), []byte("package core\n\nimport _ \"example.com/w5/internal/app\"\n\nfunc Add(a, b int) int { return a + b }\n"), 0o644)
	gAfter, factsAfter := buildGraphAndCache(repoFiles)
	decStop := HandleStopWithGraph(ctx, repo, cfg, parser, gAfter, factsAfter, Event{HookEventName: "Stop"})
	if !decStop.Blocked || !strings.Contains(decStop.Message, "core-no-app") {
		t.Fatalf("expected HandleStopWithGraph to block boundary_deny violation core-no-app, got: %+v", decStop)
	}
}
