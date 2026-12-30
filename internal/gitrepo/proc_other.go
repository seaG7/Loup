//go:build !windows

package gitrepo

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"
)

func gitNeutralLocaleEnv(dir string) []string {
	baseEnv := os.Environ()
	stripGitEnv := shouldStripGitOverrideEnv(dir)
	out := make([]string, 0, len(baseEnv)+2)
	for _, kv := range baseEnv {
		if eq := strings.IndexByte(kv, '='); eq > 0 && isGitOverrideEnvKey(kv[:eq]) {
			if stripGitEnv {
				continue
			}
			out = append(out, kv[:eq]+"="+absolutizeGitEnvValue(kv[eq+1:]))
			continue
		}
		out = append(out, kv)
	}
	return append(out, "LC_ALL=C", "LANG=C")
}

func newGitCommand(ctx context.Context, dir string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Dir = dir
	cmd.Env = gitNeutralLocaleEnv(dir)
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
	err := cmd.Run()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}

func attachKillJob(_ context.Context, _ *exec.Cmd) func() {
	return func() {}
}

// RunCmdWithTreeKill runs cmd in its own process group, kills the entire process group on ctx cancellation,
// sets WaitDelay so inherited pipes never hang cmd.Wait(), and returns ctx.Err() uniformly on timeout/cancellation.
func RunCmdWithTreeKill(ctx context.Context, cmd *exec.Cmd) error {
	if cmd.WaitDelay == 0 {
		cmd.WaitDelay = 250 * time.Millisecond
	}
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	} else {
		cmd.SysProcAttr.Setpgid = true
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	done := make(chan struct{})
	watchDone := make(chan struct{})
	go func() {
		defer close(watchDone)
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
	<-watchDone
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}
