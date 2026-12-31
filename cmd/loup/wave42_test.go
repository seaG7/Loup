package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWave42_B12_ExtractParenLineColErrorFrames(t *testing.T) {
	dir := t.TempDir()
	tsPath := filepath.Join(dir, "src", "app", "(auth)", "page.tsx")
	csPath := filepath.Join(dir, "src", "Service.cs")
	if err := os.MkdirAll(filepath.Dir(tsPath), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.MkdirAll(filepath.Dir(csPath), 0o755); err != nil {
		t.Fatalf("mkdir cs: %v", err)
	}
	if err := os.WriteFile(tsPath, []byte("export const a = 1\n"), 0o644); err != nil {
		t.Fatalf("write ts: %v", err)
	}
	if err := os.WriteFile(csPath, []byte("class Service {}\n"), 0o644); err != nil {
		t.Fatalf("write cs: %v", err)
	}

	logOut := "src/app/(auth)/page.tsx(42,10): error TS2345: Argument of type 'string' is not assignable.\n" +
		"src/Service.cs(18,5): error CS0103: The name 'x' does not exist.\n"
	frames := extractRepoLocalErrorFrames(dir, logOut, 16)
	if len(frames) != 2 {
		t.Fatalf("expected 2 frames from non-TTY tsc/MSBuild output, got %+v", frames)
	}
	if frames[0].RelFile != "src/app/(auth)/page.tsx" || frames[0].Line != 42 {
		t.Fatalf("unexpected frame[0]: %+v", frames[0])
	}
	if frames[1].RelFile != "src/Service.cs" || frames[1].Line != 18 {
		t.Fatalf("unexpected frame[1]: %+v", frames[1])
	}
}
