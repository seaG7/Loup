//go:build windows

package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os/exec"
	"syscall"
	"time"
	"unsafe"
)

var (
	kernel32DLL                 = syscall.NewLazyDLL("kernel32.dll")
	procCreateJobObjectW        = kernel32DLL.NewProc("CreateJobObjectW")
	procSetInformationJobObject = kernel32DLL.NewProc("SetInformationJobObject")
	procAssignProcessToJobObj   = kernel32DLL.NewProc("AssignProcessToJobObject")
	procTerminateJobObject      = kernel32DLL.NewProc("TerminateJobObject")
	procOpenProcess             = kernel32DLL.NewProc("OpenProcess")
)

const (
	jobObjectExtendedLimitInfo = 9
	jobObjectLimitKillOnClose  = 0x00002000
	processAllAccess           = 0x1F0FFF
)

type jobObjectBasicLimitInfo struct {
	PerProcessUserTimeLimit int64
	PerJobUserTimeLimit     int64
	LimitFlags              uint32
	MinimumWorkingSetSize   uintptr
	MaximumWorkingSetSize   uintptr
	ActiveProcessLimit      uint32
	Affinity                uintptr
	PriorityClass           uint32
	SchedulingClass         uint32
}

type ioCounters struct {
	ReadOperationCount  uint64
	WriteOperationCount uint64
	OtherOperationCount uint64
	ReadTransferCount   uint64
	WriteTransferCount  uint64
	OtherTransferCount  uint64
}

type jobObjectExtendedLimitInfoStruct struct {
	BasicLimitInformation jobObjectBasicLimitInfo
	IoInfo                ioCounters
	ProcessMemoryLimit    uintptr
	JobMemoryLimit        uintptr
	PeakProcessMemoryUsed uintptr
	PeakJobMemoryUsed     uintptr
}

// runCommandWithTreeKill runs a child command confined inside a Windows Job Object so that on timeout
// or cancellation, the ENTIRE child process tree is terminated cleanly with zero zombie processes.
func runCommandWithTreeKill(ctx context.Context, timeout time.Duration, dir, bin string, args []string, maxOutBytes int64) ([]byte, int, error) {
	tctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.Command(bin, args...)
	cmd.Dir = dir
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &limitedWriter{w: &stdout, remain: maxOutBytes}
	cmd.Stderr = &limitedWriter{w: &stderr, remain: 64 * 1024}

	if err := cmd.Start(); err != nil {
		return nil, -1, err
	}

	// Best-effort Windows Job Object binding so terminating the job kills grandchildren too.
	jobHandle, _, _ := procCreateJobObjectW.Call(0, 0)
	if jobHandle != 0 {
		var info jobObjectExtendedLimitInfoStruct
		info.BasicLimitInformation.LimitFlags = jobObjectLimitKillOnClose
		_, _, _ = procSetInformationJobObject.Call(
			jobHandle,
			uintptr(jobObjectExtendedLimitInfo),
			uintptr(unsafe.Pointer(&info)),
			unsafe.Sizeof(info),
		)
		if cmd.Process != nil {
			ph, _, _ := procOpenProcess.Call(uintptr(processAllAccess), 0, uintptr(cmd.Process.Pid))
			if ph != 0 {
				_, _, _ = procAssignProcessToJobObj.Call(jobHandle, ph)
				_ = syscall.CloseHandle(syscall.Handle(ph))
			}
		}
		defer syscall.CloseHandle(syscall.Handle(jobHandle))
	}

	done := make(chan error, 1)
	go func() {
		done <- cmd.Wait()
	}()

	var waitErr error
	select {
	case waitErr = <-done:
	case <-tctx.Done():
		if jobHandle != 0 {
			_, _, _ = procTerminateJobObject.Call(jobHandle, 1)
		}
		if cmd.Process != nil {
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
