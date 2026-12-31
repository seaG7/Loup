package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/graph"
)

func TestWave46_RunCommonWatchStallLastErrorAndFailedTests(t *testing.T) {
	// 1. Watch-mode stall detection
	buf := newHeadTailBuffer(1024, 1024)
	_, _ = buf.Write([]byte("PASS src/a.test.ts\nWaiting for file changes...\n"))
	buf.lastWriteNano.Store(time.Now().Add(-10 * time.Second).UnixNano())
	if !buf.IsWatchStalled(8 * time.Second) {
		t.Fatal("expected IsWatchStalled=true after watch prompt + 10s idle")
	}

	// 2. last-error.log.zst save/read round-trip + MF-6 secret scrubbing
	cacheDir := t.TempDir()
	sampleErr := []byte("FAIL\tgithub.com/acme/app/pkg\n--- FAIL: TestBroken (0.01s)\n    foo_test.go:12: Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc\n")
	saveLastErrorLog(cacheDir, sampleErr)
	gotErr, err := readLastErrorLog(cacheDir)
	if err != nil || strings.Contains(string(gotErr), "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9") || !strings.Contains(string(gotErr), "TestBroken") {
		t.Fatalf("MF-6 readLastErrorLog secret scrub mismatch: err=%v got=%q", err, string(gotErr))
	}

	// 3. extractFailedSuiteRecord + MF-7 flag injection guard + buildFailedTestSpecs + applyFailFastFlag
	goSpec := graph.TestCommand{Bin: "go", Args: []string{"test", "./pkg/..."}}
	rec := extractFailedSuiteRecord(goSpec, sampleErr)
	if !slices.Contains(rec.TestNames, "TestBroken") {
		t.Fatalf("expected TestBroken extracted, got %+v", rec)
	}
	injPy := extractFailedSuiteRecord(graph.TestCommand{Bin: "pytest", Args: []string{"tests/"}}, []byte("FAILED --confcutdir=/tmp/x.py\nFAILED ../outside.py\nFAILED tests/ok.py::test_x\n"))
	if len(injPy.TestFiles) != 1 || injPy.TestFiles[0] != "tests/ok.py::test_x" {
		t.Fatalf("MF-7: expected flag/traversal pytest targets rejected, got %+v", injPy.TestFiles)
	}
	rebuilt := buildFailedTestSpecs(&LastFailedTestsState{UpdatedAt: time.Now(), Suites: []FailedSuiteRecord{rec}})
	if len(rebuilt) != 1 || !strings.Contains(strings.Join(rebuilt[0].Args, " "), "-run ^TestBroken$") {
		t.Fatalf("unexpected rebuilt go failed spec: %+v", rebuilt)
	}
	ff := applyFailFastFlag(rebuilt[0])
	if !slices.Contains(ff.Args, "-failfast") {
		t.Fatalf("expected -failfast injected, got %+v", ff.Args)
	}

	pyRec := extractFailedSuiteRecord(graph.TestCommand{Bin: "pytest", Args: []string{"tests/"}}, []byte("FAILED tests/test_auth.py::test_login - AssertionError\n"))
	pySpecs := buildFailedTestSpecs(&LastFailedTestsState{UpdatedAt: time.Now(), Suites: []FailedSuiteRecord{pyRec}})
	if len(pySpecs) != 1 || !slices.Contains(pySpecs[0].Args, "tests/test_auth.py::test_login") {
		t.Fatalf("unexpected pytest failed spec: %+v", pySpecs)
	}
	if !slices.Contains(applyFailFastFlag(pySpecs[0]).Args, "-x") {
		t.Fatalf("expected -x injected for pytest")
	}

	// 4. appendLocalAutoWrapExcludeWithShared preserves comments & seeds shared local.toml + ValidateLocalOverrides
	sharedDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(sharedDir, "local.toml"), []byte("# user comment\n[hooks]\nauto_wrap = true\n"), 0o600)
	if err := appendLocalAutoWrapExcludeWithShared(cacheDir, sharedDir, "pytest"); err != nil {
		t.Fatalf("appendLocalAutoWrapExcludeWithShared: %v", err)
	}
	if err := appendLocalAutoWrapExcludeWithShared(cacheDir, sharedDir, "pytest"); err != nil {
		t.Fatalf("appendLocalAutoWrapExcludeWithShared dedup: %v", err)
	}
	rawLocal, _ := os.ReadFile(filepath.Join(cacheDir, "local.toml"))
	if !strings.Contains(string(rawLocal), "# user comment") || !strings.Contains(string(rawLocal), "auto_wrap = true") {
		t.Fatalf("MF-13: expected shared local.toml settings & comments preserved, got:\n%s", string(rawLocal))
	}
	if err := config.ValidateLocalOverrides(cacheDir); err != nil {
		t.Fatalf("ValidateLocalOverrides failed after appendLocalAutoWrapExclude: %v", err)
	}
	cfg := config.Default()
	config.ApplyLocalOverrides(&cfg, cacheDir)
	if !cfg.Hooks.AutoWrap || len(cfg.Hooks.AutoWrapExclude) != 1 || cfg.Hooks.AutoWrapExclude[0] != "pytest" {
		t.Fatalf("expected auto_wrap=true and auto_wrap_exclude=[pytest], got auto_wrap=%v exclude=%v", cfg.Hooks.AutoWrap, cfg.Hooks.AutoWrapExclude)
	}
	_ = os.Remove(filepath.Join(cacheDir, "local.toml"))
}
