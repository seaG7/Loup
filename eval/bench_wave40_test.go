package eval_test

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/seaG7/Loup/internal/analytics"
	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/hooks"
	"github.com/seaG7/Loup/internal/index"
	"github.com/seaG7/Loup/internal/model"
	"github.com/seaG7/Loup/internal/rules"
)

func setupBenchRepo(b *testing.B, fileCount int) (*gitrepo.Repo, astcore.Parser) {
	b.Helper()
	dir := b.TempDir()
	run := func(args ...string) {
		b.Helper()
		cmd := exec.CommandContext(b.Context(), "git", args...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			b.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}
	run("init", "-b", "main")
	run("config", "user.email", "bench@loup.dev")
	run("config", "user.name", "Loup Bench")
	_ = os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/bench\n\ngo 1.24\n"), 0o644)
	for i := range fileCount {
		p := filepath.Join(dir, "pkg", fmt.Sprintf("m%02d", i%5), fmt.Sprintf("file_%03d.go", i))
		_ = os.MkdirAll(filepath.Dir(p), 0o755)
		src := fmt.Sprintf("package m%02d\n\nfunc Compute%d(x int) int {\n\tif x > 0 {\n\t\treturn x + %d\n\t}\n\treturn 0\n}\n", i%5, i, i)
		_ = os.WriteFile(p, []byte(src), 0o644)
	}
	run("add", ".")
	run("commit", "-m", "initial bench corpus")
	repo, err := gitrepo.Open(b.Context(), dir)
	if err != nil {
		b.Fatalf("Open: %v", err)
	}
	return repo, astcore.NewParserWithRepo(dir)
}

func BenchmarkColdIndex(b *testing.B) {
	repo, parser := setupBenchRepo(b, 40)
	b.ResetTimer()
	for range b.N {
		b.StopTimer()
		_ = os.RemoveAll(repo.CacheDir())
		b.StartTimer()
		sess := index.NewSession()
		_, _, _, _ = sess.IndexRepo(b.Context(), repo, parser, index.Options{SkipJITWarm: true})
	}
}

func BenchmarkWarmIndex(b *testing.B) {
	repo, parser := setupBenchRepo(b, 40)
	sess := index.NewSession()
	_, _, _, _ = sess.IndexRepo(b.Context(), repo, parser, index.Options{SkipJITWarm: true})
	b.ResetTimer()
	for range b.N {
		_, _, _, _ = sess.IndexRepo(b.Context(), repo, parser, index.Options{SkipJITWarm: true})
	}
}

func BenchmarkComputeGraphFingerprint(b *testing.B) {
	repo, parser := setupBenchRepo(b, 40)
	sess := index.NewSession()
	files, _, _, _ := sess.IndexRepo(b.Context(), repo, parser, index.Options{SkipJITWarm: true})
	cfg := config.Default()
	specHash := astcore.ParserSpecHash(parser)
	headSHA, _ := repo.HeadSHA(b.Context())
	b.ResetTimer()
	for range b.N {
		_ = graph.ComputeGraphFingerprint(repo.TopLevel, specHash, headSHA, files, &cfg)
	}
}

func BenchmarkDiffWorkingTreeFast(b *testing.B) {
	repo, _ := setupBenchRepo(b, 40)
	b.ResetTimer()
	for range b.N {
		_, _ = repo.DiffWorkingTreeFast(b.Context())
	}
}

func BenchmarkHandlePre(b *testing.B) {
	repo, _ := setupBenchRepo(b, 20)
	cfg := config.Default()
	ev := hooks.Event{
		ToolName: "Bash",
		ToolInput: map[string]any{
			"command": "go test ./pkg/m00",
		},
	}
	b.ResetTimer()
	for range b.N {
		_ = hooks.HandlePre(b.Context(), repo, cfg, ev, nil)
	}
}

func BenchmarkHandleStop(b *testing.B) {
	repo, parser := setupBenchRepo(b, 20)
	// Edit one tracked file so HandleStopDiffOnly exercises real diff verification (not empty-session no-op!).
	edited := filepath.Join(repo.TopLevel, "pkg", "m00", "file_000.go")
	if err := os.WriteFile(edited, []byte("package m00\n\nfunc Compute0(x int) int {\n\tif x > 0 {\n\t\treturn x + 1\n\t}\n\treturn 0\n}\n"), 0o644); err != nil {
		b.Fatal(err)
	}
	changes, err := repo.DiffWorkingTreeFast(b.Context())
	if err != nil || len(changes) == 0 {
		b.Fatalf("expected non-empty working changes, got err=%v len=%d", err, len(changes))
	}
	cfg := config.Default()
	ev := hooks.Event{SessionID: "bench-stop-session"}
	b.ResetTimer()
	for range b.N {
		_ = hooks.HandleStopDiffOnly(b.Context(), repo, cfg, parser, changes, ev)
	}
}

func BenchmarkMineHiddenCoChanges(b *testing.B) {
	var cs []analytics.Changeset
	for i := range 120 {
		cs = append(cs, analytics.Changeset{
			Author: "dev",
			Files:  []string{fmt.Sprintf("pkg/a%d.go", i%15), fmt.Sprintf("pkg/b%d.go", i%15)},
		})
	}
	g := graph.Build("", nil)
	opts := analytics.DefaultCoChangeOptions()
	b.ResetTimer()
	for range b.N {
		_, _, _ = analytics.MineHiddenCoChanges(cs, g, opts)
	}
}

func BenchmarkComputeCodeSurvival(b *testing.B) {
	repo, _ := setupBenchRepo(b, 10)
	b.ResetTimer()
	for range b.N {
		_, _ = analytics.ComputeCodeSurvival(b.Context(), repo.TopLevel, 30, 0)
	}
}

func BenchmarkRunStructuralASTSearch(b *testing.B) {
	src := []byte("package app\nfunc Handle() {\n\t_ = db.Exec(\"SELECT 1\")\n\t_ = db.Query(\"SELECT 2\")\n}\n")
	rule := model.RuleSpec{ID: "bench-ast", Kind: model.RuleASTPattern, Lang: "go", Pattern: "db.Exec($Q)"}
	b.ResetTimer()
	for range b.N {
		_, _ = rules.MatchStructuralSource(rule, "app/handler.go", src)
	}
}
