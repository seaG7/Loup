//go:build !windows

package main

import (
	"os/exec"
	"runtime"
)

// launchBrowserTarget opens a file:// URL cleanly without shell interpretation.
func launchBrowserTarget(target string) {
	var cmd *exec.Cmd
	if runtime.GOOS == "darwin" {
		cmd = exec.Command("open", target)
	} else {
		cmd = exec.Command("xdg-open", target)
	}
	_ = cmd.Start()
}
