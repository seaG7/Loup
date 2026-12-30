package gitrepo

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// MaxBatchBlobBytes caps single-blob allocations in BatchShowFiles to prevent OOM on giant historical binaries.
const MaxBatchBlobBytes int64 = 8 * 1024 * 1024

// BatchShowFiles reads many `<ref>:<path>` object specs via a SINGLE `git cat-file --batch -Z`
// subprocess (NUL-delimited, immune to newline-in-filename injection!), falling back cleanly
// to newline-delimited `git cat-file --batch` on Git < 2.38.
func (r *Repo) BatchShowFiles(ctx context.Context, specs []string) (map[string][]byte, error) {
	if len(specs) == 0 {
		return nil, nil
	}
	for _, s := range specs {
		if strings.IndexByte(s, 0) >= 0 {
			return nil, fmt.Errorf("git cat-file spec contains NUL byte")
		}
	}

	cmd := newGitCommand(ctx, r.TopLevel, "--no-optional-locks", "cat-file", "--batch", "-Z")

	var stdinBuf bytes.Buffer
	for _, s := range specs {
		stdinBuf.WriteString(s)
		stdinBuf.WriteByte(0)
	}
	cmd.Stdin = &stdinBuf

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	cleanupJob := attachKillJob(ctx, cmd)
	defer cleanupJob()

	out := make(map[string][]byte, len(specs))
	br := bufio.NewReaderSize(stdout, 64*1024)
	var readErr error
	for _, spec := range specs {
		hdr, rErr := br.ReadString(0)
		if rErr != nil {
			readErr = rErr
			break
		}
		hdr = strings.TrimSuffix(hdr, "\x00")
		if strings.HasSuffix(hdr, " missing") || strings.HasSuffix(hdr, " ambiguous") {
			continue
		}
		fields := strings.Fields(hdr)
		if len(fields) < 3 {
			readErr = fmt.Errorf("unexpected cat-file header: %q", hdr)
			break
		}
		size, convErr := strconv.ParseInt(fields[2], 10, 64)
		if convErr != nil || size < 0 {
			readErr = fmt.Errorf("invalid cat-file size in %q", hdr)
			break
		}
		if size > MaxBatchBlobBytes {
			if _, rErr := io.CopyN(io.Discard, br, size); rErr != nil {
				readErr = rErr
				break
			}
			if _, rErr := br.ReadByte(); rErr != nil {
				readErr = rErr
				break
			}
			continue
		}
		buf := make([]byte, size)
		if _, rErr := io.ReadFull(br, buf); rErr != nil {
			readErr = rErr
			break
		}
		if _, rErr := br.ReadByte(); rErr != nil {
			readErr = rErr
			break
		}
		if fields[1] == "blob" {
			out[spec] = NormalizeLF(buf)
		}
	}
	if readErr != nil {
		_, _ = io.Copy(io.Discard, br)
	}
	waitErr := cmd.Wait()
	if waitErr != nil {
		lowErr := strings.ToLower(stderr.String())
		if strings.Contains(lowErr, "unknown switch") || strings.Contains(lowErr, "unknown option") || strings.Contains(lowErr, "usage:") {
			return r.batchShowFilesLegacy(ctx, specs)
		}
		return nil, fmt.Errorf("git cat-file --batch -Z: %w (%s)", waitErr, strings.TrimSpace(stderr.String()))
	}
	if readErr != nil {
		return nil, fmt.Errorf("git cat-file --batch -Z read: %w", readErr)
	}
	return out, nil
}

// batchShowFilesLegacy falls back to newline-delimited `git cat-file --batch` on Git < 2.38 (only when no spec contains `\n`).
func (r *Repo) batchShowFilesLegacy(ctx context.Context, specs []string) (map[string][]byte, error) {
	var stdinBuf bytes.Buffer
	for _, s := range specs {
		if strings.ContainsAny(s, "\r\n") {
			return nil, fmt.Errorf("git cat-file legacy fallback refuses newline in spec")
		}
		stdinBuf.WriteString(s)
		stdinBuf.WriteByte('\n')
	}
	cmd := newGitCommand(ctx, r.TopLevel, "--no-optional-locks", "cat-file", "--batch")
	cmd.Stdin = &stdinBuf
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	cleanupJob := attachKillJob(ctx, cmd)
	defer cleanupJob()
	out := make(map[string][]byte, len(specs))
	br := bufio.NewReaderSize(stdout, 64*1024)
	var readErr error
	for _, spec := range specs {
		hdr, rErr := br.ReadString('\n')
		if rErr != nil {
			readErr = rErr
			break
		}
		hdr = strings.TrimRight(hdr, "\r\n")
		if strings.HasSuffix(hdr, " missing") || strings.HasSuffix(hdr, " ambiguous") {
			continue
		}
		fields := strings.Fields(hdr)
		if len(fields) < 3 {
			readErr = fmt.Errorf("unexpected cat-file header: %q", hdr)
			break
		}
		size, convErr := strconv.ParseInt(fields[2], 10, 64)
		if convErr != nil || size < 0 {
			readErr = fmt.Errorf("invalid cat-file size in %q", hdr)
			break
		}
		if size > MaxBatchBlobBytes {
			if _, rErr := io.CopyN(io.Discard, br, size); rErr != nil {
				readErr = rErr
				break
			}
			if _, rErr := br.ReadByte(); rErr != nil {
				readErr = rErr
				break
			}
			continue
		}
		buf := make([]byte, size)
		if _, rErr := io.ReadFull(br, buf); rErr != nil {
			readErr = rErr
			break
		}
		if _, rErr := br.ReadByte(); rErr != nil {
			readErr = rErr
			break
		}
		if fields[1] == "blob" {
			out[spec] = NormalizeLF(buf)
		}
	}
	if readErr != nil {
		_, _ = io.Copy(io.Discard, br)
	}
	waitErr := cmd.Wait()
	if readErr != nil {
		return nil, readErr
	}
	if waitErr != nil {
		return nil, waitErr
	}
	return out, nil
}
