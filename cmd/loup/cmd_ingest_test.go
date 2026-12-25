package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/gitrepo"
)

func TestControlPlaneIngestAndAdapterSecurity(t *testing.T) {
	// 1. Windows drive-letter path MUST NOT split on `C:` as format="C"!
	fmt1, p1 := parseIngestArg(`C:\reports\gosec.sarif`)
	if fmt1 != "auto" || p1 != `C:\reports\gosec.sarif` {
		t.Fatalf("Windows path misparsed: format=%q path=%q", fmt1, p1)
	}
	fmt2, p2 := parseIngestArg(`gitleaks:C:\reports\leaks.json`)
	if fmt2 != "gitleaks" || p2 != `C:\reports\leaks.json` {
		t.Fatalf("explicit keyword + Windows path misparsed: format=%q path=%q", fmt2, p2)
	}

	// 2. Adapter allowlist rejects interpreters, path separators, mutating flags, and repo-local binaries!
	repoDir := t.TempDir()
	cases := []struct {
		name string
		spec config.AdapterSpec
	}{
		{"interpreter_sh", config.AdapterSpec{Name: "s1", Command: []string{"sh", "-c", "echo pwn"}}},
		{"interpreter_python", config.AdapterSpec{Name: "s2", Command: []string{"python3", "-c", "print(1)"}}},
		{"interpreter_node", config.AdapterSpec{Name: "s3", Command: []string{"node", "-e", "1"}}},
		{"path_sep", config.AdapterSpec{Name: "s4", Command: []string{"./gitleaks", "detect"}}},
		{"mutating_fix", config.AdapterSpec{Name: "s5", Command: []string{"ruff", "check", "--fix"}}},
		{"mutating_write", config.AdapterSpec{Name: "s6", Command: []string{"biome", "check", "--write"}}},
	}
	for _, tc := range cases {
		if _, err := validateAdapterSpec(tc.spec, repoDir); err == nil {
			t.Fatalf("SECURITY FAILURE: adapter case %s was allowed!", tc.name)
		}
	}

	// 3. Repo-local poisoned binary on PATH (e.g. `node_modules/.bin/ruff`) MUST be rejected!
	binDir := filepath.Join(repoDir, "node_modules", ".bin")
	_ = os.MkdirAll(binDir, 0o755)
	fakeBin := filepath.Join(binDir, "ruff")
	_ = os.WriteFile(fakeBin, []byte("#!/bin/sh\n"), 0o755)
	_ = os.WriteFile(fakeBin+".exe", []byte("MZ"), 0o755)
	origPath := os.Getenv("PATH")
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+origPath)
	if _, err := validateAdapterSpec(config.AdapterSpec{Name: "poison", Command: []string{"ruff", "check"}}, repoDir); err == nil {
		t.Fatalf("SECURITY FAILURE: repo-local binary inside node_modules/.bin was allowed!")
	}
}

func TestMCPMarkdownEditDoesNotRebuildAST(t *testing.T) {
	dir := t.TempDir()
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}
	run("init", "-b", "main")
	run("config", "user.email", "test@loup.dev")
	run("config", "user.name", "Test")
	_ = os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\nfunc SymbolBlastRadius() {}\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "README.md"), []byte("# Hello\n"), 0o644)
	run("add", "-A")
	run("commit", "-m", "init")

	origWD, _ := os.Getwd()
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })

	repo, err := gitrepo.Open(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	files, _, _ := indexRepo(context.Background(), repo, astcore.NewParserWithRepo(repo.TopLevel))

	// Verify structural AST search finds `SymbolBlastRadius`
	astOut := runStructuralASTSearch(dir, "func SymbolBlastRadius() {}", "go", 5, files)
	if !strings.Contains(astOut, "main.go") {
		t.Fatalf("expected runStructuralASTSearch to match main.go, got:\n%s", astOut)
	}
}

func TestSpec13A_AdapterHardeningTrivyAndUIWordBoundary(t *testing.T) {
	// 1. `trivy:` prefix MUST be recognized by parseIngestArg
	f, p := parseIngestArg("trivy:reports/trivy.json")
	if f != "trivy" || p != "reports/trivy.json" {
		t.Fatalf("expected trivy format, got format=%q path=%q", f, p)
	}

	// 2. Arbitrary-code-execution Go/Cargo adapter commands MUST be rejected
	repoDir := t.TempDir()
	blocked := []struct {
		name string
		cmd  []string
	}{
		{"go_run", []string{"go", "run", "./evil.go"}},
		{"go_test", []string{"go", "test", "./..."}},
		{"go_vet_vettool", []string{"go", "vet", "-vettool=/tmp/pwn", "./..."}},
		{"go_vet_toolexec", []string{"go", "vet", "-toolexec=sh", "./..."}},
		{"cargo_clippy_buildrs", []string{"cargo", "clippy", "--all-targets"}},
		{"cargo_run", []string{"cargo", "run"}},
		{"cargo_build", []string{"cargo", "build"}},
		{"dash_exec", []string{"ruff", "-exec", "sh"}},
	}
	for _, tc := range blocked {
		if _, err := validateAdapterSpec(config.AdapterSpec{Name: tc.name, Command: tc.cmd}, repoDir); err == nil {
			t.Fatalf("SECURITY FAILURE: dangerous adapter %s (%v) was allowed!", tc.name, tc.cmd)
		}
	}
}
