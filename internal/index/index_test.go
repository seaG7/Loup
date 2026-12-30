package index

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/graph"
)

func initIndexTestRepo(t *testing.T) *gitrepo.Repo {
	t.Helper()
	dir := t.TempDir()
	run := func(args ...string) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), "git", args...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}
	run("init", "-b", "main")
	run("config", "user.email", "test@loup.dev")
	run("config", "user.name", "Loup Test")
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/idxtest\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\n\nfunc Hello() string { return \"hi\" }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run("add", ".")
	run("commit", "-m", "init")
	repo, err := gitrepo.Open(t.Context(), dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	return repo
}

func TestSessionIsolationWarmCacheAndOnIndexedCallback(t *testing.T) {
	repo := initIndexTestRepo(t)
	parser := astcore.NewParserWithRepo(repo.TopLevel)

	s1 := NewSession()
	s2 := NewSession()

	callbackCalls := 0
	var gotHeadSHA string
	files, g, paths, _ := s1.IndexRepo(t.Context(), repo, parser, Options{
		OnIndexed: func(_ context.Context, _ *graph.Graph, _ []*astcore.FileFacts, _ []string, _, _ bool, headSHA string) {
			callbackCalls++
			gotHeadSHA = headSHA
		},
	})
	if len(files) != 1 || g == nil || len(paths) < 2 {
		t.Fatalf("expected 1 indexed Go file and graph, got files=%d g=%v paths=%v", len(files), g != nil, paths)
	}
	if callbackCalls != 1 || gotHeadSHA == "" {
		t.Fatalf("expected OnIndexed called once with non-empty headSHA, got calls=%d sha=%q", callbackCalls, gotHeadSHA)
	}

	// s2 must NOT observe s1's snapshot or telemetry (zero package-level globals!).
	if _, ok := s2.PeekSnapshot(repo.TopLevel); ok {
		t.Fatalf("expected s2 snapshot to be isolated from s1")
	}
	if _, ok := s1.PeekSnapshot(repo.TopLevel); !ok {
		t.Fatalf("expected s1 snapshot to be cached")
	}
	if snap, ok := s1.ConsumeSnapshot(repo.TopLevel); !ok || snap == nil || snap.HeadSHA == "" {
		t.Fatalf("expected ConsumeSnapshot to return valid snapshot, got %+v", snap)
	}
	if _, ok := s1.PeekSnapshot(repo.TopLevel); ok {
		t.Fatalf("expected ConsumeSnapshot to clear cached snapshot")
	}

	// Warm second run on s2 must hit facts + graph caches!
	_, g2, _, _ := s2.IndexRepo(t.Context(), repo, parser, Options{SkipJITWarm: true})
	if g2 == nil {
		t.Fatalf("expected warm graph")
	}
	hits, misses, byKind, _ := s2.ConsumeTelemetry()
	if hits < 2 || misses != 0 || byKind["facts"].Hits < 1 || byKind["graph"].Hits != 1 {
		t.Fatalf("expected warm cache hits on facts+graph, got hits=%d misses=%d byKind=%+v", hits, misses, byKind)
	}
}
