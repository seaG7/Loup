package hooks

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/gitrepo"
)

func TestWave31_P0C1_PreToolUse24hCachedConfig(t *testing.T) {
	tmp := t.TempDir()
	cacheDir := filepath.Join(tmp, ".git", "loup")
	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		t.Fatal(err)
	}
	repo := &gitrepo.Repo{TopLevel: tmp, GitDir: filepath.Join(tmp, ".git")}
	cfg := config.Default()
	cfg.Hooks.AutoWrap = true
	raw, _ := json.Marshal(struct {
		HeadSHA string        `json:"head_sha"`
		Config  config.Config `json:"config"`
	}{HeadSHA: "aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111", Config: cfg})
	if err := os.WriteFile(filepath.Join(cacheDir, "head-config.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}

	// Exact SHA miss after a new commit (`bbbb2222...`) MUST STILL HIT in PreToolUse (0 git.exe forks)!
	if _, exactHit := TryLoadHeadConfigFromCache(repo, "bbbb2222bbbb2222bbbb2222bbbb2222bbbb2222"); exactHit {
		t.Fatalf("expected exact SHA cache check to miss on new commit")
	}
	preCfg, preHit := TryLoadHeadConfigForPre(repo, "bbbb2222bbbb2222bbbb2222bbbb2222bbbb2222")
	if !preHit || !preCfg.Hooks.AutoWrap {
		t.Fatalf("expected PreToolUse 24h cache fallback to hit with AutoWrap=true, got hit=%v cfg=%+v", preHit, preCfg.Hooks)
	}
}

func TestWave31_P0C2_PureReadOnlyCore3BashCommands(t *testing.T) {
	readOnly := []string{
		"go vet ./...",
		"tsc --noEmit",
		"ruff check src/",
		"pyright app/",
		"gh pr view 42",
		"docker ps",
		"docker logs api --tail 50",
		"kubectl get pods",
	}
	for _, cmd := range readOnly {
		if !isPureReadOnlyShellCommand(cmd) {
			t.Fatalf("expected read-only classification for %q", cmd)
		}
	}
	mutating := []string{
		"ruff check --fix src/",
		"tsc --outDir dist",
		"go vet -vettool=evil ./...",
		"docker logs -f api",
		"kubectl get secrets",
		"go vet ./... > out.txt",
	}
	for _, cmd := range mutating {
		if isPureReadOnlyShellCommand(cmd) {
			t.Fatalf("expected mutating/unsafe classification for %q", cmd)
		}
	}
}

func TestWave31_P0C3_AntigravitySessionStartAndCommandLine(t *testing.T) {
	code, out, _ := FormatAgentOutput("antigravity", "session-start", Decision{
		AdditionalContext: "[loup session-restore]\nBranch: main",
	})
	if code != 0 || !strings.Contains(out, `"additionalContext"`) || !strings.Contains(out, "Branch: main") {
		t.Fatalf("expected Antigravity session-start to preserve additionalContext, got code=%d out=%s", code, out)
	}

	wrapped := buildPreAutoWrapJSON("loup wrap -- pytest", map[string]any{"command_line": "pytest"}, "antigravity", "pre", false)
	if !strings.Contains(wrapped, `"command_line":"loup wrap -- pytest"`) {
		t.Fatalf("expected Antigravity overwrite to preserve command_line key, got %s", wrapped)
	}
}

func TestWave31_MonorepoAutoWrapMatrix(t *testing.T) {
	okLook := func(string) (string, error) { return "/usr/bin/loup", nil }
	cases := []string{
		"pnpm -F @app/web test",
		"pnpm vitest run",
		"pnpm tsc --noEmit",
		"pnpm biome check .",
		"yarn workspace @app/web test",
		"yarn vitest run",
		"npm -w packages/api test",
		"uv run --frozen --package api pytest",
		"CI=1 vitest",
		"npx playwright test",
	}
	for _, cmd := range cases {
		out, ok := AutoWrapCommand(cmd, "claude", okLook)
		if !ok || !strings.Contains(out, "loup wrap -- ") {
			t.Fatalf("expected auto-wrap for %q, got ok=%v out=%q", cmd, ok, out)
		}
	}
	// Interactive Playwright UI must NOT be wrapped!
	if out, ok := AutoWrapCommand("npx playwright test --ui", "claude", okLook); ok {
		t.Fatalf("expected --ui playwright to be rejected, got %q", out)
	}
	// Reviewer 31 MUST-FIX regressions:
	rejected := []string{
		"pnpm -f @app/web test", // lowercase -f is --force, NOT -F --filter
		"npm test -- -w",        // post-subcommand -w watch hang
		"pnpm test --dir /tmp/evil",
		"yarn test --cwd /tmp/evil",
		"npx playwright test --update-snapshots",
		"npx playwright test --reporter=json",
		"uv run --frozen pytest -s", // -s capture-disabled debug flag must NOT wrap!
	}
	for _, cmd := range rejected {
		if out, ok := AutoWrapCommand(cmd, "claude", okLook); ok {
			t.Fatalf("expected %q to be rejected from auto-wrap, got %q", cmd, out)
		}
	}
	// CI=1 with bunx/pnpm exec vitest should wrap cleanly
	for _, cmd := range []string{"CI=1 bunx vitest", "CI=1 pnpm exec vitest"} {
		if _, ok := AutoWrapCommand(cmd, "claude", okLook); !ok {
			t.Fatalf("expected %q to auto-wrap with CI=1", cmd)
		}
	}
	// Reviewer 31 MUST-FIX #2 read-only bypass rejections
	unsafeRO := []string{
		"go vet --vettool=/tmp/evil ./...",
		"go vet -mod=mod ./...",
		"tsc --noEmit --tsBuildInfoFile /tmp/a",
		"tsc --noEmit=false",
		"tsc --noEmit --incremental",
		"ruff check --fix=true src/",
		"ruff check -oout.txt src/",
		"pyright --createstub=foo",
		"pyright --writebaseline",
		"kubectl cluster-info dump",
		"kubectl get secret,pods",
		"kubectl get --raw /api/v1/secrets",
	}
	for _, cmd := range unsafeRO {
		if isPureReadOnlyShellCommand(cmd) {
			t.Fatalf("expected %q NOT to be classified as pure read-only", cmd)
		}
	}
}
