//go:build windows

package main

import "os/exec"

func exitCodeFromExecError(ee *exec.ExitError) int {
	if ee != nil && ee.ExitCode() > 0 {
		return ee.ExitCode()
	}
	return 1
}
