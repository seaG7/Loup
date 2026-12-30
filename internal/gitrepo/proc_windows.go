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
	procCreateToolhelp32Snap    = kernel32DLL.NewProc("CreateToolhelp32Snapshot")
	procThread32First           = kernel32DLL.NewProc("Thread32First")
	procThread32Next            = kernel32DLL.NewProc("Thread32Next")
	procOpenThread              = kernel32DLL.NewProc("OpenThread")
	procResumeThread            = kernel32DLL.NewProc("ResumeThread")
)

const (
	gitJobObjectExtendedLimitInfo = 9
	gitJobObjectLimitKillOnClose  = 0x00002000
	gitProcessJobAssignAccess     = 0x0101 // PROCESS_SET_QUOTA | PROCESS_TERMINATE (least privilege for Job assignment)
	winCreateSuspended            = 0x00000004
	winTH32CSSnapThread           = 0x00000004
	winThreadSuspendResume        = 0x0002
	winErrBadLength               = 24
)

type winThreadEntry32 struct {
	Size           uint32
	Usage          uint32
	ThreadID       uint32
	OwnerProcessID uint32
	BasePri        int32
	DeltaPri       int32
	Flags          uint32
}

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

func gitNeutralLocaleEnv(dir string) []string {
	_, extraDirs := resolveGitBinary()
	baseEnv := os.Environ()
	stripGitEnv := shouldStripGitOverrideEnv(dir)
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
		if isGitOverrideEnvKey(key) {
			if stripGitEnv {
				continue
			}
			out = append(out, key+"="+absolutizeGitEnvValue(val))
			continue
		}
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
	cmd.Env = gitNeutralLocaleEnv(dir)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	if _, hasDeadline := ctx.Deadline(); hasDeadline {
		cmd.WaitDelay = 250 * time.Millisecond
	}
	return cmd
}

// runGitCmdWithTreeKill starts cmd, binds it to a Windows Job Object when ctx has a deadline
// so cancellation immediately terminates any grandchild process holding pipes open, and waits.
// Uses lightweight post-start job binding (no system-wide thread snapshot) on the hot git path.
func runGitCmdWithTreeKill(ctx context.Context, cmd *exec.Cmd) error {
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		return cmd.Run()
	}
	if cmd.WaitDelay == 0 {
		cmd.WaitDelay = 250 * time.Millisecond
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
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return err
	case <-ctx.Done():
		terminateKillJob(job, cmd)
		<-done
		return ctx.Err()
	}
}

func createKillJob() syscall.Handle {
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
	return syscall.Handle(jobHandle)
}

func assignProcessToKillJob(job syscall.Handle, pid int) bool {
	if job == 0 || pid <= 0 {
		return false
	}
	ph, _, _ := procOpenProcess.Call(uintptr(gitProcessJobAssignAccess), 0, uintptr(pid))
	if ph == 0 {
		return false
	}
	ok, _, _ := procAssignProcessToJobObj.Call(uintptr(job), ph)
	_ = syscall.CloseHandle(syscall.Handle(ph))
	return ok != 0
}

func resumeProcessThreads(pid uint32) bool {
	for attempt := 0; attempt < 5; attempt++ {
		snap, _, lastErr := procCreateToolhelp32Snap.Call(uintptr(winTH32CSSnapThread), 0)
		if snap == 0 || snap == ^uintptr(0) {
			if errno, ok := lastErr.(syscall.Errno); ok && errno == winErrBadLength {
				time.Sleep(time.Millisecond)
				continue
			}
			return false
		}
		var te winThreadEntry32
		te.Size = uint32(unsafe.Sizeof(te))
		resumed := 0
		r, _, _ := procThread32First.Call(snap, uintptr(unsafe.Pointer(&te)))
		for r != 0 {
			if te.OwnerProcessID == pid {
				th, _, _ := procOpenThread.Call(uintptr(winThreadSuspendResume), 0, uintptr(te.ThreadID))
				if th != 0 {
					_, _, _ = procResumeThread.Call(th)
					_ = syscall.CloseHandle(syscall.Handle(th))
					resumed++
				}
			}
			te.Size = uint32(unsafe.Sizeof(te))
			r, _, _ = procThread32Next.Call(snap, uintptr(unsafe.Pointer(&te)))
		}
		_ = syscall.CloseHandle(syscall.Handle(snap))
		if resumed > 0 {
			return true
		}
		return false
	}
	return false
}

// startProcessInKillJob creates the Windows Job Object FIRST, launches cmd with CREATE_SUSPENDED,
// assigns the process to the Job Object BEFORE any grandchild (e.g. `cmd.exe` / `npm.cmd`) can spawn,
// and then resumes the primary thread — closing the classic Windows job-assignment race.
func startProcessInKillJob(ctx context.Context, cmd *exec.Cmd) (syscall.Handle, error) {
	job := createKillJob()
	if job == 0 {
		if err := cmd.Start(); err != nil {
			return 0, err
		}
		return 0, nil
	}
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	origFlags := cmd.SysProcAttr.CreationFlags
	cmd.SysProcAttr.CreationFlags = origFlags | winCreateSuspended
	err := cmd.Start()
	cmd.SysProcAttr.CreationFlags = origFlags
	if err != nil {
		_ = syscall.CloseHandle(job)
		return 0, err
	}
	if !assignProcessToKillJob(job, cmd.Process.Pid) {
		_ = syscall.CloseHandle(job)
		job = 0
	}
	if !resumeProcessThreads(uint32(cmd.Process.Pid)) {
		terminateKillJob(job, cmd)
		_ = cmd.Wait()
		if job != 0 {
			_ = syscall.CloseHandle(job)
		}
		if ctx.Err() != nil {
			return 0, ctx.Err()
		}
		return 0, syscall.EINVAL
	}
	return job, nil
}

func bindProcessToKillJob(cmd *exec.Cmd) syscall.Handle {
	if cmd == nil || cmd.Process == nil {
		return 0
	}
	job := createKillJob()
	if !assignProcessToKillJob(job, cmd.Process.Pid) {
		if job != 0 {
			_ = syscall.CloseHandle(job)
		}
		return 0
	}
	return job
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

// RunCmdWithTreeKill starts cmd suspended, attaches it to a Windows Job Object with KILL_ON_JOB_CLOSE
// before resuming so cancelling ctx terminates the entire child process tree (e.g. npm.cmd/vitest/pytest/node),
// sets WaitDelay so inherited pipes never hang cmd.Wait(), and returns ctx.Err() on timeout/cancellation.
func RunCmdWithTreeKill(ctx context.Context, cmd *exec.Cmd) error {
	if cmd.WaitDelay == 0 {
		cmd.WaitDelay = 250 * time.Millisecond
	}
	job, err := startProcessInKillJob(ctx, cmd)
	if err != nil {
		return err
	}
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
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return err
	case <-ctx.Done():
		terminateKillJob(job, cmd)
		<-done
		return ctx.Err()
	}
}
