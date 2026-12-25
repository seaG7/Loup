package hooks

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/graph"
)

func initWave6BRepo(t *testing.T) (string, *gitrepo.Repo) {
	t.Helper()
	dir := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		c := exec.Command("git", args...)
		c.Dir = dir
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	runGit("init", "-b", "main")
	runGit("config", "user.email", "dev@example.com")
	runGit("config", "user.name", "Dev")

	mustWrite := func(rel, body string) {
		t.Helper()
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite("go.mod", "module example.com/w6b\n\ngo 1.24\n")
	mustWrite("internal/core/api.go", "package core\n\nfunc Compute(x int) int { return x }\n")
	for _, caller := range []string{"internal/a/a.go", "internal/b/b.go", "internal/c/c.go"} {
		mustWrite(caller, "package p\nimport \"example.com/w6b/internal/core\"\nfunc Use() int { return core.Compute(1) }\n")
	}
	runGit("add", "-A")
	runGit("commit", "-m", "init")

	repo, err := gitrepo.Open(context.Background(), dir)
	if err != nil {
		t.Fatalf("gitrepo.Open: %v", err)
	}
	return dir, repo
}

func TestWave6B_All4Tier1HarnessContracts(t *testing.T) {
	tier1 := []struct {
		agent          string
		configRel      string
		foreignSeed    string
		foreignNeedle  string
		preToolName    string
		preSafeInput   map[string]any
		preDangerInput map[string]any
	}{
		{
			agent:          "claude",
			configRel:      ".claude/settings.local.json",
			foreignSeed:    `{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"echo custom-claude"}]}]}}`,
			foreignNeedle:  "custom-claude",
			preToolName:    "Bash",
			preSafeInput:   map[string]any{"command": "go test ./..."},
			preDangerInput: map[string]any{"command": "git commit --no-verify -m x"},
		},
		{
			agent:          "codex",
			configRel:      ".codex/hooks.json",
			foreignSeed:    `{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"echo custom-codex"}]}]}}`,
			foreignNeedle:  "custom-codex",
			preToolName:    "Bash",
			preSafeInput:   map[string]any{"command": "go vet ./..."},
			preDangerInput: map[string]any{"command": "git push --force origin main"},
		},
		{
			agent:          "cursor",
			configRel:      ".cursor/hooks.json",
			foreignSeed:    `{"version":1,"hooks":{"beforeShellExecution":[{"command":"echo custom-cursor"}]}}`,
			foreignNeedle:  "custom-cursor",
			preToolName:    "beforeShellExecution",
			preSafeInput:   map[string]any{"command": "npm test"},
			preDangerInput: map[string]any{"command": "git commit --no-verify -m x"},
		},
		{
			agent:          "antigravity",
			configRel:      ".agents/hooks.json",
			foreignSeed:    `{"hooks":{"PreToolUse":[{"matcher":"run_command","hooks":[{"type":"command","command":"echo custom-agy"}]}]}}`,
			foreignNeedle:  "custom-agy",
			preToolName:    "run_command",
			preSafeInput:   map[string]any{"CommandLine": "go test ./..."},
			preDangerInput: map[string]any{"CommandLine": "git commit --no-verify -m x"},
		},
	}

	for _, tc := range tier1 {
		t.Run(tc.agent, func(t *testing.T) {
			dir, repo := initWave6BRepo(t)
			cfg := config.Default()

			// Seed foreign user hook before install
			cfgFull := filepath.Join(dir, filepath.FromSlash(tc.configRel))
			if err := os.MkdirAll(filepath.Dir(cfgFull), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(cfgFull, []byte(tc.foreignSeed), 0o644); err != nil {
				t.Fatal(err)
			}

			// 1. Install minimal profile
			res, err := InstallWithProfile(dir, tc.agent, "local", "minimal", false)
			if err != nil {
				t.Fatalf("InstallWithProfile(%s): %v", tc.agent, err)
			}
			if len(res.Files) == 0 {
				t.Fatalf("expected installed hook config for %s", tc.agent)
			}
			installedRaw, err := os.ReadFile(cfgFull)
			if err != nil {
				t.Fatalf("read installed config %s: %v", cfgFull, err)
			}
			installedStr := string(installedRaw)
			if !strings.Contains(installedStr, tc.foreignNeedle) {
				t.Errorf("%s install clobbered foreign user hook", tc.agent)
			}
			if strings.Contains(installedStr, "hook post") || strings.Contains(installedStr, "Read") {
				t.Errorf("%s minimal profile must not register PostToolUse or Read hook:\n%s", tc.agent, installedStr)
			}

			// 2. PreToolUse: safe command allowed, dangerous command blocked
			safeDec := HandlePre(context.Background(), repo, cfg, Event{
				Agent:     tc.agent,
				ToolName:  tc.preToolName,
				ToolInput: tc.preSafeInput,
			}, nil)
			if safeDec.Blocked {
				t.Errorf("%s HandlePre blocked safe command: %+v", tc.agent, safeDec)
			}
			dangerDec := HandlePre(context.Background(), repo, cfg, Event{
				Agent:     tc.agent,
				ToolName:  tc.preToolName,
				ToolInput: tc.preDangerInput,
			}, nil)
			if !dangerDec.Blocked {
				t.Errorf("%s HandlePre failed to block dangerous command", tc.agent)
			}

			// 3. Production Diff-Only Stop: clean tree allowed; blocker on dirty file blocked
			parser := astcore.NewParserWithRepo(dir)
			cleanStop := HandleStopDiffOnly(context.Background(), repo, cfg, parser, nil, Event{Agent: tc.agent})
			if cleanStop.Blocked {
				t.Errorf("%s HandleStopDiffOnly blocked clean tree: %+v", tc.agent, cleanStop)
			}
			secretFile := filepath.Join(dir, "internal", "core", "api.go")
			fakeAWSKey := "AKIA" + "9X7K2M4P8Q3R6T1W"
			_ = os.WriteFile(secretFile, []byte("package core\nconst key = \""+fakeAWSKey+"\"\nfunc Compute(x int) int { return x }\n"), 0o644)
			dirtyChanges, _ := repo.DiffWorkingTreeFast(context.Background())
			dirtyStop := HandleStopDiffOnly(context.Background(), repo, cfg, parser, dirtyChanges, Event{Agent: tc.agent})
			if !dirtyStop.Blocked {
				t.Errorf("%s HandleStopDiffOnly failed to block hardcoded secret on dirty working tree", tc.agent)
			}

			// 4. Fail-open on malformed JSON & nil repo
			badEv := ParseEvent([]byte("{not-json"))
			badEv.Agent = tc.agent
			if badDec := HandlePre(context.Background(), repo, cfg, badEv, nil); badDec.Blocked {
				t.Errorf("%s HandlePre failed closed on malformed JSON event", tc.agent)
			}
			if emptyDec := HandlePre(context.Background(), nil, cfg, Event{Agent: tc.agent}, nil); emptyDec.Blocked {
				t.Errorf("%s HandlePre failed closed on nil repo", tc.agent)
			}

			// 5. Uninstall removes Loup hooks while preserving foreign user hook!
			removed, uErr := UninstallWithScope(dir, tc.agent, "local")
			if uErr != nil {
				t.Fatalf("Uninstall(%s): %v", tc.agent, uErr)
			}
			if removed == nil || len(removed.Files) == 0 {
				t.Errorf("Uninstall(%s) reported 0 removed entries", tc.agent)
			}
			afterRaw, err := os.ReadFile(cfgFull)
			if err != nil {
				t.Fatalf("foreign hook file deleted on uninstall (%s): %v", tc.agent, err)
			}
			afterStr := string(afterRaw)
			if !strings.Contains(afterStr, tc.foreignNeedle) {
				t.Errorf("%s uninstall deleted foreign user hook:\n%s", tc.agent, afterStr)
			}
			if strings.Contains(afterStr, "loup") {
				t.Errorf("%s uninstall left Loup hook residue:\n%s", tc.agent, afterStr)
			}
		})
	}
}

func TestWave6B_PostToolUseNudgeUsesJITIndexAndRequires3Dependents(t *testing.T) {
	dir, repo := initWave6BRepo(t)
	cfg := config.Default()
	cfg.Hooks.JITContext = true
	parser := astcore.NewParserWithRepo(dir)

	// Build & save jit-index.json (3 dependents on internal/core/api.go)
	var files []*astcore.FileFacts
	for _, rel := range []string{"internal/core/api.go", "internal/a/a.go", "internal/b/b.go", "internal/c/c.go"} {
		raw, _ := os.ReadFile(filepath.Join(dir, filepath.FromSlash(rel)))
		if ff, err := parser.ParseFile(rel, raw); err == nil && ff != nil {
			files = append(files, ff)
		}
	}
	g := graph.Build(dir, files)
	_ = WriteJITIndex(repo.CacheDir(), g, files, nil)

	// Change exported signature on internal/core/api.go (has 3 dependents -> must emit <=35-tok nudge!)
	apiPath := filepath.Join(dir, "internal", "core", "api.go")
	_ = os.WriteFile(apiPath, []byte("package core\n\nfunc Compute(x int, scale int) int { return x * scale }\n"), 0o644)

	dec := HandlePost(context.Background(), repo, cfg, parser, Event{
		Agent:     "claude",
		SessionID: "sess-nudge",
		ToolName:  "Edit",
		ToolInput: map[string]any{"file_path": apiPath},
	})
	if dec.Blocked {
		t.Fatalf("signature change nudge must not block: %+v", dec)
	}
	if !strings.Contains(dec.AdditionalContext, "loup ctx --impact internal/core/api.go") {
		t.Fatalf("expected 1-line reactive nudge in PostToolUse AdditionalContext, got: %q", dec.AdditionalContext)
	}
	if strings.Contains(dec.AdditionalContext, "\n") {
		t.Errorf("PostToolUse nudge must be strictly 1 line, got: %q", dec.AdditionalContext)
	}
	if dec.TokensInjectedEst > 35 {
		t.Errorf("PostToolUse nudge exceeded <=35-tok budget: %d tok (%q)", dec.TokensInjectedEst, dec.AdditionalContext)
	}

	// Negative check: file with < 3 dependents must emit ZERO nudge!
	leafPath := filepath.Join(dir, "internal", "a", "a.go")
	_ = os.WriteFile(leafPath, []byte("package p\nimport \"example.com/w6b/internal/core\"\nfunc Use(v int) int { return core.Compute(v, 1) }\n"), 0o644)
	leafDec := HandlePost(context.Background(), repo, cfg, parser, Event{
		Agent:     "claude",
		SessionID: "sess-nudge-leaf",
		ToolName:  "Edit",
		ToolInput: map[string]any{"file_path": leafPath},
	})
	if leafDec.AdditionalContext != "" {
		t.Errorf("expected 0 PostToolUse nudge on file with <3 dependents, got: %q", leafDec.AdditionalContext)
	}
}
