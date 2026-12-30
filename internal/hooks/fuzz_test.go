package hooks

import "testing"

func FuzzGuardShellCommand(f *testing.F) {
	f.Add("git commit --no-verify -m 'bypass'")
	f.Add("pwsh -EncodedCommand ZQBjAGgAbwA=")
	f.Add("go test ./... && echo ok")
	f.Add("bash -c 'rm -rf .loup/rules'")
	f.Add("cat <<EOF > .loup/rules/x.toml\nEOF")
	f.Add("python3 -c \"import os; os.system('git commit --no-verify')\"")
	f.Add("")

	f.Fuzz(func(t *testing.T, cmd string) {
		if len(cmd) > 8192 {
			return
		}
		_, _ = checkDestructiveShellCommand(cmd)
		_ = checkShellPolicyWrite(cmd)
		_ = tokenizePOSIXShell(cmd)
	})
}

func FuzzAutoWrapCommand(f *testing.F) {
	f.Add("go test ./...")
	f.Add("pytest -q tests/")
	f.Add("npm test -- --watch")
	f.Add("CI=1 npx vitest run")
	f.Add("FOO=bar && go test ./pkg")
	f.Add("")

	fakeLookPath := func(name string) (string, error) { return "/usr/local/bin/" + name, nil }
	f.Fuzz(func(t *testing.T, cmd string) {
		if len(cmd) > 4096 {
			return
		}
		_, _ = AutoWrapCommand(cmd, "claude", fakeLookPath)
	})
}
