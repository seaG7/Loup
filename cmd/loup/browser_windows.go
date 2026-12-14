//go:build windows

package main

import (
	"syscall"
	"unsafe"
)

var (
	shell32DLL       = syscall.NewLazyDLL("shell32.dll")
	procShellExecute = shell32DLL.NewProc("ShellExecuteW")
)

// launchBrowserTarget opens a file:// URL directly via Win32 ShellExecuteW (CGO_ENABLED=0, zero cmd.exe shell parsing!).
func launchBrowserTarget(target string) {
	verb, err := syscall.UTF16PtrFromString("open")
	if err != nil {
		return
	}
	file, err := syscall.UTF16PtrFromString(target)
	if err != nil {
		return
	}
	const swShowNormal = 1
	_, _, _ = procShellExecute.Call(
		0,
		uintptr(unsafe.Pointer(verb)),
		uintptr(unsafe.Pointer(file)),
		0,
		0,
		swShowNormal,
	)
}
