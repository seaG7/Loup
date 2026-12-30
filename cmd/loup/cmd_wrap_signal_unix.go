//go:build !windows

package main

import (
	"os/exec"
	"syscall"
)

func exitCodeFromExecError(ee *exec.ExitError) int {
	if ee == nil {
		return 1
	}
	if ee.ProcessState != nil {
		if ws, ok := ee.ProcessState.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			return 128 + int(ws.Signal())
		}
	}
	if code := ee.ExitCode(); code > 0 {
		return code
	}
	return 1
}
