//go:build bench_oss

package eval

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/digest"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/hooks"
	"github.com/seaG7/Loup/internal/verify"
)

// TestOSSBenchmarkHarness runs reproducible latency, token-compression, and historical
// false-positive benchmarks on either LOUP_BENCH_REPO or Loup's own repository.
// Run via: go test -tags "gotreesitter_no_copyleft bench_oss" -v -run TestOSSBenchmarkHarness ./eval
func TestOSSBenchmarkHarness(t *testing.T) {
	ctx := context.Background()
	repoDir := strings.TrimSpace(os.Getenv("LOUP_BENCH_REPO"))
	if repoDir == "" {
		wd, err := os.Getwd()
		if err != nil {
			t.Fatal(err)
		}
		repoDir = filepath.Dir(wd)
	}
	repo, err := gitrepo.Open(ctx, repoDir)
	if err != nil {
		t.Fatalf("open bench repo %s: %v", repoDir, err)
	}
	cfg, err := config.Load(repo.TopLevel)
	if err != nil {
		cfg = config.Default()
	}

	// 1. Cold & warm AST + CSR graph build timing
	parser := astcore.NewParserWithRepo(repo.TopLevel)
	paths, err := repo.ListWorkingFiles(ctx)
	if err != nil {
		t.Fatalf("list files: %v", err)
	}
	t0 := time.Now()
	var facts []*astcore.FileFacts
	for _, rel := range paths {
		if _, ok := parser.Supports(rel); !ok {
			continue
		}
		raw, rErr := os.ReadFile(filepath.Join(repo.TopLevel, filepath.FromSlash(rel)))
		if rErr != nil || len(raw) > 2*1024*1024 {
			continue
		}
		if f, pErr := parser.ParseFile(rel, raw); pErr == nil && f != nil {
			facts = append(facts, f)
		}
	}
	g := graph.Build(repo.TopLevel, facts)
	coldMs := time.Since(t0).Milliseconds()

	// 2. PreToolUse p50 / p95 latency on silent explicit-only path (cold first-edit + warm repeat-edit!)
	sample := facts[:min(30, len(facts))]
	var preColdLat, preWarmLat []time.Duration
	for _, f := range sample {
		st := time.Now()
		_ = hooks.HandlePre(ctx, repo, cfg, hooks.Event{
			SessionID: "bench-oss-session",
			ToolName:  "Edit",
			FilePath:  filepath.Join(repo.TopLevel, filepath.FromSlash(f.Path)),
		}, nil)
		preColdLat = append(preColdLat, time.Since(st))
	}
	for _, f := range sample {
		st := time.Now()
		_ = hooks.HandlePre(ctx, repo, cfg, hooks.Event{
			SessionID: "bench-oss-session",
			ToolName:  "Edit",
			FilePath:  filepath.Join(repo.TopLevel, filepath.FromSlash(f.Path)),
		}, nil)
		preWarmLat = append(preWarmLat, time.Since(st))
	}
	slices.Sort(preColdLat)
	slices.Sort(preWarmLat)
	p50 := preWarmLat[(len(preWarmLat)-1)*50/100]
	p95 := preWarmLat[(len(preWarmLat)-1)*95/100]
	coldP50 := preColdLat[(len(preColdLat)-1)*50/100]
	_ = coldP50

	// 3. Log compression ratio (`digest`)
	var rawLog strings.Builder
	for i := 0; i < 200; i++ {
		rawLog.WriteString("--- FAIL: TestOrder (0.00s)\n    order_test.go:42: expected 200, got 500\n")
	}
	dig := digest.ParseRawLog([]byte(rawLog.String()))
	rendered := dig.FormatTextWithBudget(300)
	compRatio := 100.0 * (1.0 - float64(len(rendered))/float64(len(rawLog.String())))

	// 4. Historical blocker FP scan across last 20 first-parent commits
	commits, _ := repo.RecentCommits(ctx, 20)
	blockCommits := 0
	for _, c := range commits {
		if c.ParentSHA == "" {
			continue
		}
		changes, dErr := repo.DiffRange(ctx, c.ParentSHA, c.SHA)
		if dErr != nil || len(changes) == 0 {
			continue
		}
		rep, vErr := verify.Run(ctx, repo, parser, changes, verify.Options{
			BaseRef:   c.ParentSHA,
			HeadRef:   c.SHA,
			CI:        true,
			Stage:     string(verify.StagePR),
			Config:    cfg,
			Graph:     g,
			RepoFiles: facts,
		})
		if vErr == nil && rep != nil && rep.BlockerCount > 0 {
			blockCommits++
		}
	}

	t.Logf("REPO=%s files=%d parsed=%d cold_index=%dms pre_cold_p50=%v pre_warm_p50=%v pre_warm_p95=%v digest_compress=%.1f%% hist_blockers=%d/%d",
		filepath.Base(repo.TopLevel), len(paths), len(facts), coldMs, coldP50, p50, p95, compRatio, blockCommits, len(commits))
}
