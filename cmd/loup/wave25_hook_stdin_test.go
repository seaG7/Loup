package main

import (
	"io"
	"os"
	"strings"
	"testing"
	"time"
)

func TestWave25_ReadHookStdinBoundedTimeoutAndRegularFile(t *testing.T) {
	// 1. Regular file reads directly without blocking or goroutine leak
	tmp, err := os.CreateTemp(t.TempDir(), "stdin-*.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tmp.WriteString(`{"tool_name":"Read"}`); err != nil {
		t.Fatal(err)
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	got := readHookStdin(tmp, 50*time.Millisecond)
	_ = tmp.Close()
	if strings.TrimSpace(string(got)) != `{"tool_name":"Read"}` {
		t.Fatalf("unexpected regular-file stdin read: %q", string(got))
	}

	// 2. Non-closing pipe returns fail-open within timeout instead of hanging forever
	pr, pw := io.Pipe()
	defer pw.Close()
	defer pr.Close()
	t0 := time.Now()
	pipeGot := readHookStdin(pr, 40*time.Millisecond)
	elapsed := time.Since(t0)
	if len(pipeGot) != 0 {
		t.Fatalf("expected empty fail-open read on stalled pipe, got %q", string(pipeGot))
	}
	if elapsed > 500*time.Millisecond {
		t.Fatalf("expected bounded pipe timeout, took %v", elapsed)
	}
}
