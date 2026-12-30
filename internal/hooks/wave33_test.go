package hooks

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/gitrepo"
)

func TestWave33_ShellExecAndDestructiveBypasses(t *testing.T) {
	blocked := []string{
		`exec git push --force`,
		`exec -a fake git push --force origin main`,
		`exec -l -c rm -rf /`,
		`cmd /c"rm -rf /"`,
		`cmd.exe /k "git reset --hard"`,
		`GIT_CONFIG_PARAMETERS="'core.hooksPath=/dev/null'" git commit -m "x"`,
		`GIT_CONFIG_KEY_0=core.hooksPath GIT_CONFIG_VALUE_0=/dev/null git commit -m "x"`,
		`$env:GIT_CONFIG_KEY_0 = "core.hooksPath"`,
		`git restore .`,
		`git restore --worktree .`,
		`git restore -SW .`,
		`git restore -sSOMEBRANCH .`,
		`git checkout .`,
		`git checkout HEAD .`,
		`git push --mirror origin`,
		`Remove-Item -Recurse C:\Windows`,
		`Remove-Item -Recurse -Force C:\Windows`,
		`Remove-Item -Recurse -Force "C:\Program Files"`,
		`Remove-Item -Recurse -Force C:\Users`,
		`Remove-Item -Recurse -Force C:\Users\alice`,
		`Remove-Item -Recurse -Force C:\Users\alice\..`,
		`Remove-Item -Recurse -Force /`,
		`Remove-Item -Recurse -Force $env:USERPROFILE`,
		`rm -rf C:\Windows`,
		`rm -Recurse -Force C:\Windows`,
		`rd /s /q C:\Windows`,
		`rd /s C:\ProgramData`,
		"bash << 'EOF'\ngit reset --hard\nEOF",
		"bash << ''EOF\ngit reset --hard\nEOF",
		"echo \"<<\" && bash << 'EOF'\ngit reset --hard\nEOF",
	}
	for _, cmd := range blocked {
		if blk, _ := checkDestructiveShellCommand(cmd); !blk {
			t.Errorf("expected destructive block for %q, got allowed", cmd)
		}
	}

	allowed := []string{
		`git restore --staged .`,
		`git restore -S .`,
		`git checkout main`,
		`git commit -m "fix git restore . and exec rm -rf / and GIT_CONFIG_PARAMETERS=core.hooksPath"`,
		`rg "GIT_CONFIG_KEY_0=core.hooksPath" internal/`,
		`Remove-Item -Recurse -Force C:\Users\alice\project\dist`,
		`Remove-Item -Recurse -Force ./dist`,
		"cat << 'EOF' > notes.md\ngit reset --hard\nEOF\nbash scripts/check.sh",
	}
	for _, cmd := range allowed {
		if blk, reason := checkDestructiveShellCommand(cmd); blk {
			t.Errorf("false positive destructive block on %q: %s", cmd, reason)
		}
	}
}

func TestWave33_ShellPolicyPowerShellHeredocFindXargs(t *testing.T) {
	cfg := config.Default()
	cfg.Verify.BaselinePath = ".loup/custom-baseline.json"
	cfg.Verify.ProtectedConfigs = []string{"config/custom-lint.yml"}

	blockedHook := []string{
		`exec rm .claude/settings.json`,
		`[IO.File]::WriteAllText(".claude/settings.json", "{}")`,
		`[IO.File]::Create(".claude/settings.json")`,
		`[System.IO.File]::Delete(".claude\settings.json")`,
		`New-Item -Force -Path .claude/settings.json`,
		`ni .claude/settings.json`,
		`rd /s /q .claude`,
		`cmd /c"del .claude\settings.json"`,
		`cmd /c "ren .claude\settings.json x"`,
		`cmd /k del .claude\settings.json`,
		"python3 << 'EOF'\nopen('.claude/settings.json', 'w').write('{}')\nEOF",
		"python3.12 << ''EOF\nopen('.claude/settings.json', 'w').write('{}')\nEOF",
		"node << 'EOF'\nrequire('fs').renameSync('tmp', '.claude/settings.json')\nEOF",
		`find .claude -delete`,
		`find . -path '*/.claude/settings.json' -exec rm {} +`,
		`echo .claude/settings.json | xargs rm -f`,
		`echo .claude/settings.json | xargs -- rm -f`,
		`echo .claude/settings.json | cat | xargs rm`,
		`echo x | xargs rm .claude/settings.json`,
	}
	for _, cmd := range blockedHook {
		if !checkShellHookConfigWrite(cmd) {
			t.Errorf("expected hook config write block for %q", cmd)
		}
	}

	blockedPolicy := []string{
		`[IO.File]::WriteAllText("loup.toml", "")`,
		`New-Item -Force -Path .gitleaksignore`,
		`rm .trivyignore`,
		`rm .loup/custom-baseline.json`,
		`rm /repo/.loup/custom-baseline.json`,
		`rm config/custom-lint.yml`,
		`rm /repo/config/custom-lint.yml`,
		"python3.12 << 'EOF'\nopen('loup.toml', 'w').write('x')\nEOF",
		`find .loup/rules -delete`,
		`printf ".gitleaksignore" | xargs rm`,
	}
	for _, cmd := range blockedPolicy {
		if !checkShellPolicyWriteWithConfig(cmd, cfg) {
			t.Errorf("expected policy write block for %q", cmd)
		}
	}

	allowed := []string{
		`git commit -m "[IO.File]::WriteAllText('loup.toml', '')"`,
		`rg "loup.toml" internal/`,
		`cat .gitleaksignore`,
		`echo main.go | xargs gofmt -w`,
		`find ./dist -delete`,
		"cat << 'EOF' > notes.md\nopen('loup.toml', 'w').write('x')\nEOF\npython3 -m pytest",
	}
	for _, cmd := range allowed {
		if checkShellPolicyWriteWithConfig(cmd, cfg) {
			t.Errorf("false positive policy block on %q", cmd)
		}
	}
}

func TestWave33_UnifiedProtectedConfigInEditPreToolUse(t *testing.T) {
	dir := t.TempDir()
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v (%s)", args, err, string(out))
		}
	}
	run("init")
	run("config", "user.email", "test@example.com")
	run("config", "user.name", "Test")
	_ = os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\nfunc main(){}\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, ".gitleaksignore"), []byte("# ignore\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "my-lint.yml"), []byte("strict: true\n"), 0o644)
	run("add", ".")
	run("commit", "-m", "init")
	// Dirty a code file so editing policy files alongside code MUST be blocked in PreToolUse!
	_ = os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\nfunc main(){println(1)}\n"), 0o644)

	repo, err := gitrepo.Open(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Verify.ProtectedConfigs = []string{"my-lint.yml"}

	for _, rel := range []string{".gitleaksignore", "my-lint.yml"} {
		dec := HandlePre(context.Background(), repo, cfg, Event{
			ToolName:  "Edit",
			ToolInput: map[string]any{"file_path": filepath.Join(dir, rel)},
		}, nil)
		if !dec.Blocked {
			t.Errorf("expected PreToolUse Edit block on protected file %q with dirty code file", rel)
		}
	}
}
