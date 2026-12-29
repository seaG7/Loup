//go:build windows

package gitrepo

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

var (
	gitResolveOnce   sync.Once
	resolvedGitBin   string
	resolvedGitExtra []string

	kernel32DLL                 = syscall.NewLazyDLL("kernel32.dll")
	procCreateJobObjectW        = kernel32DLL.NewProc("CreateJobObjectW")
	procSetInformationJobObject = kernel32DLL.NewProc("SetInformationJobObject")
	procAssignProcessToJobObj   = kernel32DLL.NewProc("AssignProcessToJobObject")
	procTerminateJobObject      = kernel32DLL.NewProc("TerminateJobObject")
	procOpenProcess             = kernel32DLL.NewProc("OpenProcess")
)

const (
	gitJobObjectExtendedLimitInfo = 9
	gitJobObjectLimitKillOnClose  = 0x00002000
	gitProcessAllAccess           = 0x1F0FFF
)

type gitJobObjectBasicLimitInfo struct {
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

type gitIOCounters struct {
	ReadOperationCount  uint64
	WriteOperationCount uint64
	OtherOperationCount uint64
	ReadTransferCount   uint64
	WriteTransferCount  uint64
	OtherTransferCount  uint64
}

type gitJobObjectExtendedLimitInfoStruct struct {
	BasicLimitInformation gitJobObjectBasicLimitInfo
	IoInfo                gitIOCounters
	ProcessMemoryLimit    uintptr
	JobMemoryLimit        uintptr
	PeakProcessMemoryUsed uintptr
	PeakJobMemoryUsed     uintptr
}

// resolveGitBinary resolves `mingw64\bin\git.exe` directly on Windows when PATH points to the
// `Git\cmd\git.exe` wrapper shim, eliminating 2x process creation overhead while preserving
// `mingw64\bin` + `usr\bin` on PATH and `HOME=%USERPROFILE%` for LFS/filters/gitconfig parity.
func resolveGitBinary() (string, []string) {
	gitResolveOnce.Do(func() {
		resolvedGitBin = "git"
		p, err := exec.LookPath("git")
		if err != nil || p == "" {
			return
		}
		norm := strings.ToLower(filepath.ToSlash(p))
		if strings.HasSuffix(norm, "/cmd/git.exe") {
			gitRoot := filepath.Dir(filepath.Dir(p))
			mingwBin := filepath.Join(gitRoot, "mingw64", "bin")
			usrBin := filepath.Join(gitRoot, "usr", "bin")
			candidate := filepath.Join(mingwBin, "git.exe")
			if fi, sErr := os.Stat(candidate); sErr == nil && !fi.IsDir() {
				resolvedGitBin = candidate
				resolvedGitExtra = []string{mingwBin, usrBin}
				return
			}
		}
		resolvedGitBin = p
	})
	return resolvedGitBin, resolvedGitExtra
}

func gitNeutralLocaleEnv() []string {
	_, extraDirs := resolveGitBinary()
	baseEnv := os.Environ()
	out := make([]string, 0, len(baseEnv)+4)
	hasHome := false
	hasPath := false
	extraPrefix := strings.Join(extraDirs, ";")
	for _, kv := range baseEnv {
		eq := strings.IndexByte(kv, '=')
		if eq <= 0 {
			out = append(out, kv)
			continue
		}
		key := kv[:eq]
		val := kv[eq+1:]
		switch {
		case strings.EqualFold(key, "HOME"):
			if strings.TrimSpace(val) != "" {
				hasHome = true
				out = append(out, kv)
			}
		case strings.EqualFold(key, "PATH") && extraPrefix != "":
			hasPath = true
			out = append(out, key+"="+extraPrefix+";"+val)
		default:
			out = append(out, kv)
		}
	}
	if !hasHome {
		if up := strings.TrimSpace(os.Getenv("USERPROFILE")); up != "" {
			out = append(out, "HOME="+up)
		}
	}
	if !hasPath && extraPrefix != "" {
		out = append(out, "PATH="+extraPrefix)
	}
	return append(out, "LC_ALL=C", "LANG=C")
}

func newGitCommand(ctx context.Context, dir string, args ...string) *exec.Cmd {
	bin, _ := resolveGitBinary()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Dir = dir
	cmd.Env = gitNeutralLocaleEnv()
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	if _, hasDeadline := ctx.Deadline(); hasDeadline {
		cmd.WaitDelay = 250 * time.Millisecond
	}
	return cmd
}

// runGitCmdWithTreeKill starts cmd, binds it to a Windows Job Object when ctx has a deadline
// so cancellation immediately terminates any grandchild process holding pipes open, and waits.
func runGitCmdWithTreeKill(ctx context.Context, cmd *exec.Cmd) error {
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		return cmd.Run()
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	job := bindProcessToKillJob(cmd)
	if job != 0 {
		defer syscall.CloseHandle(job)
	}
	done := make(chan error, 1)
	go func() {
		done <- cmd.Wait()
	}()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		terminateKillJob(job, cmd)
		// Wait for cmd.Wait() so os/exec pipe-copier goroutines finish touching stdout/stderr buffers
		// (cmd.WaitDelay = 50ms ensures this returns promptly after job termination).
		<-done
		return ctx.Err()
	}
}

func bindProcessToKillJob(cmd *exec.Cmd) syscall.Handle {
	if cmd == nil || cmd.Process == nil {
		return 0
	}
	jobHandle, _, _ := procCreateJobObjectW.Call(0, 0)
	if jobHandle == 0 {
		return 0
	}
	var info gitJobObjectExtendedLimitInfoStruct
	info.BasicLimitInformation.LimitFlags = gitJobObjectLimitKillOnClose
	_, _, _ = procSetInformationJobObject.Call(
		jobHandle,
		uintptr(gitJobObjectExtendedLimitInfo),
		uintptr(unsafe.Pointer(&info)),
		unsafe.Sizeof(info),
	)
	ph, _, _ := procOpenProcess.Call(uintptr(gitProcessAllAccess), 0, uintptr(cmd.Process.Pid))
	if ph != 0 {
		_, _, _ = procAssignProcessToJobObj.Call(jobHandle, ph)
		_ = syscall.CloseHandle(syscall.Handle(ph))
	}
	return syscall.Handle(jobHandle)
}

func terminateKillJob(job syscall.Handle, cmd *exec.Cmd) {
	if job != 0 {
		_, _, _ = procTerminateJobObject.Call(uintptr(job), 1)
	}
	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
}

// attachKillJob binds a started streaming cmd (e.g. `git cat-file --batch`) to a Windows Job
// Object when ctx has a deadline, ensuring cancellation terminates grandchild processes immediately.
func attachKillJob(ctx context.Context, cmd *exec.Cmd) (cleanup func()) {
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		return func() {}
	}
	job := bindProcessToKillJob(cmd)
	done := make(chan struct{})
	watchDone := make(chan struct{})
	go func() {
		defer close(watchDone)
		select {
		case <-ctx.Done():
			terminateKillJob(job, cmd)
		case <-done:
		}
	}()
	return func() {
		close(done)
		<-watchDone
		if job != 0 {
			_ = syscall.CloseHandle(job)
		}
	}
}

// RunCmdWithTreeKill starts cmd, attaches it to a Windows Job Object with KILL_ON_JOB_CLOSE so
// cancelling ctx (or closing the job) terminates the entire child process tree (e.g. vitest/pytest/node),
// and waits for cmd to exit cleanly.
func RunCmdWithTreeKill(ctx context.Context, cmd *exec.Cmd) error {
	if err := cmd.Start(); err != nil {
		return err
	}
	job := bindProcessToKillJob(cmd)
	defer func() {
		if job != 0 {
			_ = syscall.CloseHandle(job)
		}
	}()
	done := make(chan error, 1)
	go func() {
		done <- cmd.Wait()
	}()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		terminateKillJob(job, cmd)
		<-done
		return ctx.Err()
	}
}
