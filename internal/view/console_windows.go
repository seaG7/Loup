//go:build windows

package view

import (
	"os"
	"syscall"
)

var (
	kernel32DLL            = syscall.NewLazyDLL("kernel32.dll")
	procGetConsoleOutputCP = kernel32DLL.NewProc("GetConsoleOutputCP")
)

// supportsUTF8Console returns true if stdout is not a legacy non-UTF-8 Windows console
// (piped/redirected output or Windows Terminal / CP65001 consoles default to UTF-8).
func supportsUTF8Console() bool {
	if os.Getenv("NO_UTF8") == "1" {
		return false
	}
	fi, err := os.Stdout.Stat()
	if err != nil || (fi.Mode()&os.ModeCharDevice) == 0 {
		// Piped/redirected to file or agent: UTF-8 is safe unless --plain is explicitly requested.
		return true
	}
	if os.Getenv("WT_SESSION") != "" || os.Getenv("TERM_PROGRAM") != "" {
		return true
	}
	cp, _, _ := procGetConsoleOutputCP.Call()
	return cp == 65001
}
