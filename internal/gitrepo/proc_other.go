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

// RunCmdWithTreeKill runs cmd in its own process group and kills the entire process group on ctx cancellation.
func RunCmdWithTreeKill(ctx context.Context, cmd *exec.Cmd) error {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	} else {
		cmd.SysProcAttr.Setpgid = true
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			if cmd.Process != nil && cmd.Process.Pid > 0 {
				_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			}
		case <-done:
		}
	}()
	err := cmd.Wait()
	close(done)
	return err
}
