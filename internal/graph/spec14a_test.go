package graph

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
)

func TestSpec14A_OverlayRefreshesResolverAndSymbolEdgesWithoutMutatingBase(t *testing.T) {
	dir := t.TempDir()
	write := func(rel, content string) []byte {
		full := filepath.Join(dir, filepath.FromSlash(rel))
		_ = os.MkdirAll(filepath.Dir(full), 0o755)
		b := []byte(content)
		if err := os.WriteFile(full, b, 0o644); err != nil {
			t.Fatal(err)
		}
		return b
	}
	write("go.mod", "module example.com/spec14a\n\ngo 1.24\n")
	srcA := write("pkg/a/a.go", "package a\n\nfunc Target() int { return 1 }\n")
	srcB := write("pkg/b/b.go", "package b\n\nimport \"example.com/spec14a/pkg/a\"\n\nfunc Caller() int { return a.Target() }\n")

	parser := astcore.NewParser()
	ffA, err := parser.ParseFile("pkg/a/a.go", srcA)
	if err != nil {
		t.Fatal(err)
	}
	ffB, err := parser.ParseFile("pkg/b/b.go", srcB)
	if err != nil {
		t.Fatal(err)
	}
	base := Build(dir, []*astcore.FileFacts{ffA, ffB})
	hb := NewHistoricalOverlayBuilder(dir, base, parser)

	srcC := []byte("package c\n\nimport \"example.com/spec14a/pkg/a\"\n\nfunc NewCaller() int { return a.Target() }\n")
	ffC, err := parser.ParseFile("pkg/c/c.go", srcC)
	if err != nil {
		t.Fatal(err)
	}

	// Overlay: add pkg/c/c.go calling a.Target(), delete pkg/b/b.go!
	overlay := hb.OverlayWithDeletes([]*astcore.FileFacts{ffC}, []string{"pkg/b/b.go"})

	// 1. Resolver in overlay resolves imports for pkg/c/c.go!
	resolved := overlay.ResolveImportFiles("pkg/c/c.go", astcore.LangGo, "example.com/spec14a/pkg/a")
	if len(resolved) == 0 || resolved[0] != "pkg/a/a.go" {
		t.Fatalf("expected overlay resolver to resolve pkg/a/a.go, got %v", resolved)
	}
	// 2. Deleted file is removed from overlay without mutating base!
	if _, ok := overlay.byFile["pkg/b/b.go"]; ok {
		t.Fatalf("expected pkg/b/b.go deleted from overlay")
	}
	if _, ok := base.byFile["pkg/b/b.go"]; !ok {
		t.Fatalf("base graph was mutated by OverlayWithDeletes!")
	}
	// 3. SymbolBlastRadius reflects overlay callers (pkg/c/c.go) and NOT deleted pkg/b/b.go, while base still sees pkg/b/b.go!
	ovBlast := overlay.SymbolBlastRadius([]string{"pkg/a/a.go"}, 2)
	baseBlast := base.SymbolBlastRadius([]string{"pkg/a/a.go"}, 2)
	if len(ovBlast) == 0 || ovBlast[0] != "pkg/c/c.go" {
		t.Fatalf("expected overlay SymbolBlastRadius to include pkg/c/c.go, got %+v", ovBlast)
	}
	if len(baseBlast) == 0 || baseBlast[0] != "pkg/b/b.go" {
		t.Fatalf("expected base SymbolBlastRadius to remain pkg/b/b.go, got %+v", baseBlast)
	}
}

func TestSpec14A_ReadGitHeadSHAFast_PackedRefsAndWorktreeCommondir(t *testing.T) {
	root := t.TempDir()
	commonGit := filepath.Join(root, "main-git")
	wtGit := filepath.Join(commonGit, "worktrees", "wt1")
	wtRepo := filepath.Join(root, "wt1")
	_ = os.MkdirAll(wtGit, 0o755)
	_ = os.MkdirAll(wtRepo, 0o755)

	sha := "0123456789abcdef0123456789abcdef01234567"
	_ = os.WriteFile(filepath.Join(commonGit, "packed-refs"), []byte("# pack-refs with: peeled\n"+sha+" refs/heads/feature/x\n"), 0o644)
	_ = os.WriteFile(filepath.Join(wtGit, "commondir"), []byte("../..\n"), 0o644)
	_ = os.WriteFile(filepath.Join(wtGit, "HEAD"), []byte("ref: refs/heads/feature/x\n"), 0o644)
	_ = os.WriteFile(filepath.Join(wtRepo, ".git"), []byte("gitdir: "+wtGit+"\n"), 0o644)

	got := readGitHeadSHAFast(wtRepo)
	if got != sha {
		t.Fatalf("readGitHeadSHAFast worktree+packed-refs = %q, want %q", got, sha)
	}
}
