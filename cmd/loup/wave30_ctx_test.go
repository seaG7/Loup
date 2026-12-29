package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWave30_FromErrorNextJSAndPythonBottomUp(t *testing.T) {
	tmp := t.TempDir()
	// Create Next.js `(group)/[id]/page.tsx` and Python `app/entry.py` + `app/core.py`
	nextRel := filepath.Join("app", "(marketing)", "[id]", "page.tsx")
	if err := os.MkdirAll(filepath.Join(tmp, filepath.Dir(nextRel)), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, nextRel), []byte("export default function Page() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "app", "entry.py"), []byte("def main(): pass\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "app", "core.py"), []byte("def boom(): raise ValueError()\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	jsTrace := "TypeError: oops\n    at Page (app/(marketing)/[id]/page.tsx:1:1)\n    [app/core.py:1]\n    Error(app/entry.py:1)\n"
	jsFrames := extractRepoLocalErrorFrames(tmp, jsTrace, 6)
	if len(jsFrames) != 3 || jsFrames[0].RelFile != "app/(marketing)/[id]/page.tsx" || jsFrames[1].RelFile != "app/core.py" || jsFrames[2].RelFile != "app/entry.py" {
		t.Fatalf("expected Next.js + bracketed + prefix-attached frames extracted, got %+v", jsFrames)
	}

	pyTrace := `Traceback (most recent call last):
  File "app/entry.py", line 1, in main
    boom()
  File "app/core.py", line 1, in boom
    raise ValueError()
ValueError
`
	pyFrames := extractRepoLocalErrorFrames(tmp, pyTrace, 6)
	if len(pyFrames) != 2 || pyFrames[0].RelFile != "app/core.py" || pyFrames[1].RelFile != "app/entry.py" {
		t.Fatalf("expected Python frames bottom-up (root cause app/core.py first), got %+v", pyFrames)
	}
}
