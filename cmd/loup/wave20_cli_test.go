package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWave20FromErrorExtractionAndUnityMetaGUIDScan(t *testing.T) {
	tmp := t.TempDir()
	// 1. Stacktrace frame extraction (Go, TS, Python, C#) ignores missing/external frames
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

	// 2. Unity .meta GUID reverse-ref scan finds YAML prefab/scene refs and skips Assets/Plugins!
	guid := "0123456789abcdef0123456789abcdef"
	mustWrite("Assets/Scripts/Player.cs", "public class Player {}\n")
	mustWrite("Assets/Scripts/Player.cs.meta", "fileFormatVersion: 2\nguid: "+guid+"\n")
	mustWrite("Assets/Prefabs/Hero.prefab", "%YAML 1.1\n--- !u!114\nMonoBehaviour:\n  m_Script: {fileID: 11500000, guid: "+guid+", type: 3}\n")
	mustWrite("Assets/Plugins/Vendor.prefab", "%YAML 1.1\n  m_Script: {guid: "+guid+"}\n")
	mustWrite("Assets/Prefabs/Binary.asset", "NOT_YAML guid: "+guid+"\n")

	out := scanUnityMetaGUIDRefsForTargets(tmp, []string{"Assets/Scripts/Player.cs"})
	if !strings.Contains(out, "Assets/Prefabs/Hero.prefab") {
		t.Fatalf("expected Hero.prefab in Unity GUID reverse-ref scan, got %q", out)
	}
	if strings.Contains(out, "Plugins") || strings.Contains(out, "Binary.asset") {
		t.Fatalf("expected Plugins/ and non-YAML Binary.asset to be excluded, got %q", out)
	}
}
