//go:build !windows

package gitrepo

import (
	"context"
	"os"
	"os/exec"
	"syscall"
	"time"
)

func gitNeutralLocaleEnv() []string {
	return append(os.Environ(), "LC_ALL=C", "LANG=C")
}

func newGitCommand(ctx context.Context, dir string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Dir = dir
	cmd.Env = gitNeutralLocaleEnv()
	if _, hasDeadline := ctx.Deadline(); hasDeadline {
		cmd.WaitDelay = 250 * time.Millisecond
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		cmd.Cancel = func() error {
			if cmd.Process != nil {
				return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			}
			return nil
		}
	}
	return cmd
}

func runGitCmdWithTreeKill(ctx context.Context, cmd *exec.Cmd) error {
	return cmd.Run()
}

func attachKillJob(_ context.Context, _ *exec.Cmd) func() {
	return func() {}
}
