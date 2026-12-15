//go:build !windows

package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os/exec"
	"syscall"
	"time"
)

// runCommandWithTreeKill runs a child command in its own Unix process group (`Setpgid: true`) so
// on timeout or cancellation the ENTIRE process group (`-pid`) is killed with zero leaked grandchildren.
func runCommandWithTreeKill(ctx context.Context, timeout time.Duration, dir, bin string, args []string, maxOutBytes int64) ([]byte, int, error) {
	tctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.Command(bin, args...)
	cmd.Dir = dir
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &limitedWriter{w: &stdout, remain: maxOutBytes}
	cmd.Stderr = &limitedWriter{w: &stderr, remain: 64 * 1024}

	if err := cmd.Start(); err != nil {
		return nil, -1, err
	}

	done := make(chan error, 1)
	go func() {
		done <- cmd.Wait()
	}()

	var waitErr error
	select {
	case waitErr = <-done:
	case <-tctx.Done():
		if cmd.Process != nil {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			_ = cmd.Process.Kill()
		}
		<-done
		return stdout.Bytes(), -1, tctx.Err()
	}

	exitCode := 0
	if waitErr != nil {
		var ee *exec.ExitError
		if errors.As(waitErr, &ee) {
			exitCode = ee.ExitCode()
		} else {
			return stdout.Bytes(), -1, waitErr
		}
	}
	return stdout.Bytes(), exitCode, nil
}

type limitedWriter struct {
	w      io.Writer
	remain int64
}

func (l *limitedWriter) Write(p []byte) (int, error) {
	if l.remain <= 0 {
		return len(p), nil
	}
	origLen := len(p)
	if int64(len(p)) > l.remain {
		p = p[:l.remain]
	}
	n, err := l.w.Write(p)
	l.remain -= int64(n)
	if err != nil {
		return n, err
	}
	return origLen, nil
}
