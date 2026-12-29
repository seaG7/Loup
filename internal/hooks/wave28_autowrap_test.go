package hooks

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWave28AutoWrapQuotedEnvAndWrapperGuards(t *testing.T) {
	fakeLP := func(name string) (string, error) { return "/usr/bin/" + name, nil }

	// Quoted env var with spaces MUST preserve exact quotes via byte spans!
	got, ok := AutoWrapCommand(`FOO="a b" BAR='c d' go test ./...`, "claude", fakeLP)
	if !ok {
		t.Fatalf("expected quoted env + go test to auto-wrap")
	}
	want := `FOO="a b" BAR='c d' loup wrap -- go test ./...`
	if got != want {
		t.Fatalf("quoted env corrupted:\n got: %s\nwant: %s", got, want)
	}

	// NEVER rewrite privilege/process wrappers, quoted command names, or dangerous POSIX env hijacks!
	for _, cmd := range []string{
		"sudo go test ./...",
		"sudo -u root pytest",
		"nohup go test ./...",
		"time cargo test",
		"nice -n 5 pytest",
		"env FOO=1 go test ./...",
		"LOUP_IN_WRAP=1 go test ./...",
		`"FOO=1" go test ./...`,
		"PATH=/tmp/evil go test ./...",
		"LD_PRELOAD=/tmp/evil.so go test ./...",
		"NODE_OPTIONS=--require=/tmp/evil.js jest",
		"PYTHONPATH=/tmp/evil pytest",
		"RUSTC_WRAPPER=/tmp/evil cargo test",
		"GIT_EXTERNAL_DIFF=/tmp/evil git diff",
		"GOFLAGS=-toolexec=/tmp/evil go test ./...",
	} {
		if w, ok := AutoWrapCommand(cmd, "claude", fakeLP); ok {
			t.Errorf("wrapper/hijack command %q must NOT be auto-wrapped, got: %q", cmd, w)
		}
	}

	// Windows double-quoted backslash path MUST NOT strip `\` and bypass hook-config write protection!
	if !checkShellHookConfigWrite(`rm ".claude\settings.json"`) {
		t.Errorf("expected Windows double-quoted .claude\\settings.json delete to be blocked")
	}
	if !checkShellHookConfigWrite(`Set-Content ".\.claude\settings.json" "{}"`) {
		t.Errorf("expected Windows double-quoted Set-Content .claude\\settings.json to be blocked")
	}
}

func TestWave28AutoWrapGlobalFlagsScopedSAndModernRunners(t *testing.T) {
	fakeLP := func(name string) (string, error) { return "/usr/bin/" + name, nil }

	// Global non-wrapping flags & ruff/biome/make/turbo/dotnet/npm/git bypass attempts MUST NOT wrap!
	shouldNotWrap := []string{
		"pytest -h",
		"pytest --help",
		"go test --version",
		"pytest -V",
		"pytest --collect-only",
		"pytest --co",
		"jest --listTests",
		"go test -list . ./...",
		"cargo test --list-tests",
		"jest --showConfig",
		"eslint --print-config src/a.ts",
		"ruff check --fix .",
		"biome check --write .",
		"biome check --apply .",
		"biome format src/",
		"oxlint --fix-suggestions src/",
		"ruff format .",
		"ruff --config ruff.toml format .",
		"uv run ruff --target-version py311 format .",
		"python -m ruff --line-length 120 format .",
		"ruff rule F401",
		"ruff linter",
		"uv run ruff format .",
		"python -m ruff format .",
		"pytest -s tests/",
		"git status -s",
		"git -C -evil diff",
		"git -C /tmp/evil diff",
		"git -C ../evil diff",
		"git -c core.pager=cat diff",
		"bunx vitest",
		"cargo nextest list",
		"pnpm turbo run deploy",
		"pnpm turbo --cwd /tmp/evil test",
		"npx turbo run --config=/tmp/evil.json test",
		"pnpm --filter -bad test",
		"npm --prefix -bad test",
		"npm --prefix /tmp/evil test",
		"npm --prefix ../evil test",
		"npm test --prefix /tmp/evil",
		"npm test --script-shell=/tmp/evil",
		"dotnet format",
		"dotnet format --include --verify-no-changes",
		"dotnet format --report out.json --verify-no-changes",
		"make test deploy",
		"make test SHELL=/tmp/evil",
		"make test -f /tmp/evil.mk",
		`make test --eval="all:;id"`,
		"make -jabc test",
	}
	for _, cmd := range shouldNotWrap {
		if w, ok := AutoWrapCommand(cmd, "claude", fakeLP); ok {
			t.Errorf("command %q MUST NOT auto-wrap, got: %q", cmd, w)
		}
	}

	// Allowed modern runners & scoped `-s` outside pytest (git diff/status/log stay unwrapped to prevent wrap_recall waste!)
	shouldWrap := []string{
		"make -s test",
		"cargo nextest run",
		"uv run python -m pytest tests/",
		"uv run python3 -m mypy src/",
		"bunx vitest run",
		"bunx tsc --noEmit",
		"bunx biome check .",
		"bunx eslint src/",
		"deno test",
		"deno check main.ts",
		"deno lint",
		"oxlint src/",
		"basedpyright src/",
		"pnpm --filter @app/web test",
		"pnpm --filter=web build",
		"pnpm --filter web lint",
		"pnpm turbo run test",
		"npx turbo lint",
		"pnpm turbo typecheck",
		"npm --prefix apps/api test",
		"npm --prefix=apps/api run lint",
		"dotnet format --verify-no-changes",
	}
	for _, cmd := range shouldWrap {
		w, ok := AutoWrapCommand(cmd, "claude", fakeLP)
		if !ok || !strings.HasPrefix(w, "loup wrap -- ") {
			t.Errorf("expected %q to auto-wrap, got ok=%v wrapped=%q", cmd, ok, w)
		}
	}
}

func TestWave28CursorEventNameAndCompactionHooks(t *testing.T) {
	orig := map[string]any{"command": "go test ./..."}
	// Cursor: only reject beforeShellExecution; allow empty event name AND preToolUse!
	if got := buildPreAutoWrapJSON("loup wrap -- go test ./...", orig, "cursor", "beforeShellExecution", false); got != "" {
		t.Fatalf("cursor beforeShellExecution must return empty JSON, got %s", got)
	}
	if got := buildPreAutoWrapJSON("loup wrap -- go test ./...", orig, "cursor", "", false); !strings.Contains(got, `"updated_input"`) {
		t.Fatalf("cursor empty hookEventName must emit updated_input, got %q", got)
	}
	if got := buildPreAutoWrapJSON("loup wrap -- go test ./...", orig, "cursor", "preToolUse", false); !strings.Contains(got, `"updated_input"`) {
		t.Fatalf("cursor preToolUse must emit updated_input, got %q", got)
	}

	// Verify Cursor & Antigravity minimal installers keep only PreToolUse + Stop (zero unscoped SessionStart stalls)!
	dir := t.TempDir()
	if _, err := InstallWithProfile(dir, "cursor", "repo", "minimal", false); err != nil {
		t.Fatalf("install cursor: %v", err)
	}
	cRaw, err := os.ReadFile(filepath.Join(dir, ".cursor", "hooks.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cDoc map[string]any
	if err := json.Unmarshal(cRaw, &cDoc); err != nil {
		t.Fatal(err)
	}
	cHooks := cDoc["hooks"].(map[string]any)
	if _, ok := cHooks["preToolUse"]; !ok {
		t.Fatalf("cursor hooks missing preToolUse: %s", string(cRaw))
	}
	if _, ok := cHooks["sessionStart"]; ok {
		t.Fatalf("cursor minimal hooks must omit unscoped sessionStart: %s", string(cRaw))
	}

	if _, err := InstallWithProfile(dir, "antigravity", "repo", "minimal", false); err != nil {
		t.Fatalf("install antigravity: %v", err)
	}
	aRaw, err := os.ReadFile(filepath.Join(dir, ".agents", "hooks.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(aRaw), `"SessionStart"`) || strings.Contains(string(aRaw), `"PreCompact"`) {
		t.Fatalf("antigravity minimal hooks must omit unscoped SessionStart/PreCompact: %s", string(aRaw))
	}
}
