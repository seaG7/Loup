package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWave20FromErrorExtraction(t *testing.T) {
	tmp := t.TempDir()
	// Stacktrace frame extraction (Go, TS, Python) ignores missing/external frames
	mustWrite := func(rel, body string) {
		p := filepath.Join(tmp, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite("src/calc.ts", "export function add(a: number, b: number) { return a + b; }\n")
	mustWrite("app/worker.py", "def run():\n    return 1\n")

	trace := `Error: boom
    at add (src/calc.ts:1:12)
    at external (/usr/lib/node_modules/foo/index.js:99:1)
  File "app/worker.py", line 2, in run
`
	frames := extractRepoLocalErrorFrames(tmp, trace, 6)
	if len(frames) != 2 {
		t.Fatalf("expected 2 repo-local error frames, got %+v", frames)
	}
}
