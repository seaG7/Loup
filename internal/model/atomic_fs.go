package model

import (
	"os"
	"path/filepath"
	"time"
)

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
	delays := []time.Duration{5 * time.Millisecond, 15 * time.Millisecond, 30 * time.Millisecond, 50 * time.Millisecond, 80 * time.Millisecond}
	var lastErr error
	for i := range len(delays) + 1 {
		if err := os.Rename(tmp, target); err == nil {
			return nil
		} else {
			lastErr = err
		}
		if i < len(delays) {
			time.Sleep(delays[i])
		}
	}
	_ = os.Remove(tmp)
	// Final fallback: direct overwrite when rename was blocked by a transient reader handle.
	if wErr := os.WriteFile(target, data, perm); wErr == nil {
		return nil
	}
	return lastErr
}
