package model

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

// RenameWithRetry moves src into dst with bounded Windows-safe backoff retries to survive transient
// antivirus / concurrent-reader sharing locks. Removes src if all attempts fail.
func RenameWithRetry(src, dst string) error {
	delays := []time.Duration{5 * time.Millisecond, 15 * time.Millisecond, 30 * time.Millisecond, 50 * time.Millisecond, 80 * time.Millisecond}
	var lastErr error
	for i := range len(delays) + 1 {
		if err := os.Rename(src, dst); err == nil {
			return nil
		} else {
			lastErr = err
		}
		if i < len(delays) {
			time.Sleep(delays[i])
		}
	}
	_ = os.Remove(src)
	return lastErr
}

// WithFileLock acquires an exclusive O_EXCL lockfile with PID+timestamp+random nonce ownership,
// breaking stale locks older than staleTTL, and releases ONLY if the lockfile still holds our nonce.
func WithFileLock(lockPath string, staleTTL time.Duration, attempts int, delay time.Duration, fn func() error) error {
	if lockPath == "" {
		return fn()
	}
	if err := os.MkdirAll(filepath.Dir(lockPath), 0o755); err != nil {
		return err
	}
	if attempts <= 0 {
		attempts = 40
	}
	if delay <= 0 {
		delay = 25 * time.Millisecond
	}
	if staleTTL <= 0 {
		staleTTL = 10 * time.Second
	}
	var nonceBuf [8]byte
	_, _ = rand.Read(nonceBuf[:])
	nonce := strconv.Itoa(os.Getpid()) + ":" + strconv.FormatInt(time.Now().UnixNano(), 10) + ":" + hex.EncodeToString(nonceBuf[:])
	acquired := false
	for range attempts {
		f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			_, _ = f.WriteString(nonce)
			_ = f.Close()
			acquired = true
			break
		}
		if !errors.Is(err, os.ErrExist) {
			return fmt.Errorf("create file lock %s: %w", lockPath, err)
		}
		if info, sErr := os.Stat(lockPath); sErr == nil && time.Since(info.ModTime()) > staleTTL {
			_ = os.Remove(lockPath)
			continue
		}
		time.Sleep(delay)
	}
	if !acquired {
		return fmt.Errorf("file lock busy (%s)", lockPath)
	}
	defer func() {
		if raw, err := os.ReadFile(lockPath); err == nil && string(raw) == nonce {
			for i := range 3 {
				if os.Remove(lockPath) == nil {
					break
				}
				time.Sleep(time.Duration(5*(i+1)) * time.Millisecond)
			}
		}
	}()
	return fn()
}

// AtomicWriteFile writes data to a private temp file in target's directory and renames it into place
// with bounded backoff retries to survive transient Windows Defender / concurrent-reader sharing locks.
func AtomicWriteFile(target string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(target)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".loup-atomic-*.tmp")
	if err != nil {
		return os.WriteFile(target, data, perm)
	}
	tmp := f.Name()
	_ = os.Chmod(tmp, perm)
	_, wErr := f.Write(data)
	cErr := f.Close()
	if wErr != nil || cErr != nil {
		_ = os.Remove(tmp)
		if wErr != nil {
			return wErr
		}
		return cErr
	}
	if err := RenameWithRetry(tmp, target); err == nil {
		return nil
	} else {
		// Final fallback: direct overwrite when rename was blocked by a transient reader handle.
		if wErr := os.WriteFile(target, data, perm); wErr == nil {
			return nil
		}
		return err
	}
}
