package hooks

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/model"
)

func TestStage1_NativeAgentSynergyAndZeroGitStopFastPath(t *testing.T) {
	t.Setenv("LOUP_IN_WRAP", "")
	okLook := func(string) (string, error) { return "/usr/bin/loup", nil }

	// 1. auto_wrap MUST NOT rewrite `git diff` / `git log` / `gh pr view` / `docker logs` / `kubectl get`
	// (eliminates 100% of wrap_recall token waste on explicit git diff requests!).
	for _, cmd := range []string{"git diff", "git status", "git log -n 5", "gh pr view 1", "docker logs api", "kubectl get pods"} {
		if out, ok := AutoWrapCommand(cmd, "claude", okLook); ok {
			t.Fatalf("expected auto_wrap NOT to silently rewrite %q, got %q", cmd, out)
		}
	}
	// Still wraps noisy test runners cleanly!
	if _, ok := AutoWrapCommand("go test ./...", "claude", okLook); !ok {
		t.Fatalf("expected auto_wrap to still wrap `go test ./...`")
	}

	// 2. Cursor `pre` with AdditionalContext MUST NOT emit `"permission":"allow"` (preserves user edit approval!).
	code, out, _ := FormatAgentOutput("cursor", "pre", Decision{AdditionalContext: "keep invariant"})
	if code != model.ExitOK || strings.Contains(out, `"permission"`) || !strings.Contains(out, `"additional_context"`) {
		t.Fatalf("Cursor pre AdditionalContext must omit permission:allow, got code=%d out=%s", code, out)
	}
	// Cursor `post` block returns exit 0 with `additional_context` (not unsupported exit 2).
	codePost, outPost, _ := FormatAgentOutput("cursor", "post", Decision{Blocked: true, Message: "blocker msg"})
	if codePost != model.ExitOK || !strings.Contains(outPost, "blocker msg") {
		t.Fatalf("Cursor post block must return exit 0 additional_context, got code=%d out=%s", codePost, outPost)
	}

	// 3. Claude Code `pre` block emits structured exit-0 `permissionDecision: "deny"`.
	codeCl, outCl, _ := FormatAgentOutput("claude", "pre", Decision{Blocked: true, Message: "blocked rule"})
	if codeCl != model.ExitOK || !strings.Contains(outCl, `"permissionDecision":"deny"`) || !strings.Contains(outCl, "blocked rule") {
		t.Fatalf("Claude pre block must emit structured permissionDecision=deny, got code=%d out=%s", codeCl, outCl)
	}

	// 4. Default Install() uses minimal profile: NO PostToolUse/SubagentStop, NO SessionStart on Antigravity/Cursor!
	installDir := t.TempDir()
	if _, err := Install(installDir, "all", false); err != nil {
		t.Fatal(err)
	}
	claudeRaw, _ := os.ReadFile(filepath.Join(installDir, ".claude", "settings.json"))
	if strings.Contains(string(claudeRaw), `"PostToolUse"`) || strings.Contains(string(claudeRaw), `"SubagentStop"`) {
		t.Fatalf("default minimal install must not wire PostToolUse/SubagentStop:\n%s", string(claudeRaw))
	}
	agyRaw, _ := os.ReadFile(filepath.Join(installDir, ".agents", "hooks.json"))
	if strings.Contains(string(agyRaw), `"SessionStart"`) || strings.Contains(string(agyRaw), `"PostToolUse"`) {
		t.Fatalf("Antigravity minimal install must not wire SessionStart/PostToolUse:\n%s", string(agyRaw))
	}
	cursorRaw, _ := os.ReadFile(filepath.Join(installDir, ".cursor", "hooks.json"))
	if strings.Contains(string(cursorRaw), `"sessionStart"`) || strings.Contains(string(cursorRaw), `"afterFileEdit"`) {
		t.Fatalf("Cursor minimal install must not wire sessionStart/afterFileEdit:\n%s", string(cursorRaw))
	}

	// 5. TryStopCleanFastNoGit: hits with 0 git forks when unchanged, invalidates on file edit or `*bash*`!
	ctx := t.Context()
	repoDir := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		c := exec.CommandContext(ctx, "git", args...)
		c.Dir = repoDir
		c.Env = append(os.Environ(), "GIT_AUTHOR_NAME=Dev", "GIT_AUTHOR_EMAIL=d@e.com", "GIT_COMMITTER_NAME=Dev", "GIT_COMMITTER_EMAIL=d@e.com")
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}
	runGit("init", "-b", "main")
	_ = os.WriteFile(filepath.Join(repoDir, "a.go"), []byte("package a\nfunc F() {}\n"), 0o644)
	runGit("add", ".")
	runGit("commit", "-m", "init")
	repo, err := gitrepo.Open(ctx, repoDir)
	if err != nil {
		t.Fatal(err)
	}
	headSHA, _ := repo.HeadSHA(ctx)
	cfg := config.Default()
	_ = os.WriteFile(filepath.Join(repoDir, "a.go"), []byte("package a\nfunc F() {}\nfunc G() {}\n"), 0o644)
	changes := []gitrepo.FileChange{{Path: "a.go", Kind: gitrepo.ChangeModified}}
	fp := ComputeStopCleanFingerprint(repo, headSHA, cfg, changes)
	SaveStopCleanCachedWithMeta(repo, repo.CacheDir(), headSHA, fp, changes, "sess-1")
	RecordSessionEditedPaths(repo.CacheDir(), "sess-1", []string{"a.go"})

	if !TryStopCleanFastNoGit(repo, headSHA, cfg, "sess-1") {
		t.Fatalf("expected TryStopCleanFastNoGit to hit on unchanged verified file")
	}
	// Different session MUST NOT inherit sess-1's clean cache!
	if TryStopCleanFastNoGit(repo, headSHA, cfg, "sess-other") {
		t.Fatalf("expected TryStopCleanFastNoGit to miss on mismatched session ID")
	}
	// Editing a.go invalidates the pure-Go hash check immediately!
	_ = os.WriteFile(filepath.Join(repoDir, "a.go"), []byte("package a\nfunc F() {}\nfunc G() {}\nfunc H() {}\n"), 0o644)
	if TryStopCleanFastNoGit(repo, headSHA, cfg, "sess-1") {
		t.Fatalf("expected TryStopCleanFastNoGit to miss after file content changed")
	}
	// Restore file & verify sibling subagent edit invalidates parent fast-path!
	_ = os.WriteFile(filepath.Join(repoDir, "a.go"), []byte("package a\nfunc F() {}\nfunc G() {}\n"), 0o644)
	RecordSessionEditedPaths(repo.CacheDir(), "sess-subagent", []string{"sub.go"})
	if TryStopCleanFastNoGit(repo, headSHA, cfg, "sess-1") {
		t.Fatalf("expected TryStopCleanFastNoGit to miss when sibling subagent recorded edits")
	}
	_ = os.Remove(filepath.Join(repo.CacheDir(), "session-edits-"+sessionHashKey("sess-subagent")+".txt"))

	// Reviewer MUST-FIX #1: re-creating a previously deleted file MUST invalidate cached fingerprint!
	_ = os.Remove(filepath.Join(repoDir, "a.go"))
	delChanges := []gitrepo.FileChange{{Path: "a.go", Kind: gitrepo.ChangeDeleted}}
	delFP := ComputeStopCleanFingerprint(repo, headSHA, cfg, delChanges)
	if delFP == "" {
		t.Fatalf("expected non-empty fingerprint for actually deleted a.go")
	}
	SaveStopCleanCachedWithMeta(repo, repo.CacheDir(), headSHA, delFP, delChanges, "sess-1")
	_ = os.WriteFile(filepath.Join(repoDir, "a.go"), []byte("package a\nconst Secret = \"x\"\n"), 0o644)
	if TryStopCleanFastNoGit(repo, headSHA, cfg, "sess-1") {
		t.Fatalf("expected re-created deleted file to invalidate TryStopCleanFastNoGit")
	}

	// Restore file & verify `*bash*` forces full git diff!
	_ = os.WriteFile(filepath.Join(repoDir, "a.go"), []byte("package a\nfunc F() {}\nfunc G() {}\n"), 0o644)
	SaveStopCleanCachedWithMeta(repo, repo.CacheDir(), headSHA, fp, changes, "sess-1")
	RecordSessionEditedPaths(repo.CacheDir(), "sess-1", []string{"*bash*"})
	if TryStopCleanFastNoGit(repo, headSHA, cfg, "sess-1") {
		t.Fatalf("expected TryStopCleanFastNoGit to miss when session ran non-readonly Bash")
	}

	// 6. RecordSessionEditedPaths stays strictly append-only (0 renames on PreToolUse hot path!),
	// CompactSessionEdits lazily compacts bloated (>8 KiB) duplicate files below 512B, and >256 paths fail closed to `*bash*`!
	bloatPath := filepath.Join(repo.CacheDir(), "session-edits-"+sessionHashKey("sess-bloat")+".txt")
	_ = os.WriteFile(bloatPath, []byte(strings.Repeat("a.go\n", 2000)), 0o600)
	RecordSessionEditedPaths(repo.CacheDir(), "sess-bloat", []string{"b.go"})
	CompactSessionEdits(repo.CacheDir(), "sess-bloat")
	st, err := os.Stat(bloatPath)
	if err != nil || st.Size() > 512 {
		t.Fatalf("expected bloated session-edits file to compact below 512B, got err=%v size=%d", err, st.Size())
	}
	many := make([]string, 0, 260)
	for i := range 260 {
		many = append(many, filepath.ToSlash(filepath.Join("pkg", "f"+string(rune('a'+(i%26)))+string(rune('0'+(i/26)%10))+string(rune('0'+i%10))+".go")))
	}
	RecordSessionEditedPaths(repo.CacheDir(), "sess-overflow", many)
	if !LoadSessionEditedPaths(repo.CacheDir(), "sess-overflow")["*bash*"] {
		t.Fatalf("expected >256 edited paths to fail closed to *bash*")
	}

	// 7. IsPolicyOrHookRelPath covers sgconfig.yml, .git/hooks/*, and custom baseline_path!
	for _, rel := range []string{"sgconfig.yml", ".git/hooks/pre-commit", "security/custom-baseline.json", ".agents/hooks.json"} {
		if !IsPolicyOrHookRelPath(rel, "security/custom-baseline.json") {
			t.Fatalf("expected IsPolicyOrHookRelPath(%q) = true", rel)
		}
	}
}
