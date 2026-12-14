package analytics

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/model"
)

func TestV3Block4HotspotsKnowledgeDistributionAndGainCLI(t *testing.T) {
	dir := t.TempDir()
	run := func(author string, args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME="+author, "GIT_AUTHOR_EMAIL="+author+"@test.local",
			"GIT_COMMITTER_NAME="+author, "GIT_COMMITTER_EMAIL="+author+"@test.local",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}
	run("Alice", "init")
	_ = os.MkdirAll(filepath.Join(dir, "internal", "core"), 0o755)
	for i := range 5 {
		_ = os.WriteFile(filepath.Join(dir, "internal", "core", "engine.go"), []byte("package core\n// iter "+string(rune('0'+i))+"\n"), 0o644)
		run("Alice", "add", ".")
		run("Alice", "commit", "-m", "alice edit")
	}

	files := []*astcore.FileFacts{{
		Path:      "internal/core/engine.go",
		Lang:      astcore.LangGo,
		LineCount: 950,
		Symbols:   []astcore.SymbolDecl{{Name: "Run", Kind: "func", LineCount: 120, CognitiveComplexity: 24, MaxNesting: 5}},
	}}
	hs := ComputeHotspots(context.Background(), dir, files)
	if hs == nil || hs.RepoCodeHealth >= 8.0 || len(hs.TopHotspots) == 0 || hs.TopHotspots[0].Churn90d < 5 {
		t.Fatalf("expected high-churn low-health hotspot, got %+v", hs)
	}

	kn := ComputeKnowledgeDistribution(context.Background(), dir, hs)
	if kn == nil || kn.BusFactor != 1 || len(kn.KnowledgeIslands) != 1 || kn.KnowledgeIslands[0].PrimaryAuthor != "Alice" {
		t.Fatalf("expected BusFactor=1 and 1 KnowledgeIsland owned by Alice, got %+v", kn)
	}

	gain := FormatGainCLI([]model.CommitRunEvent{
		{Source: "wrap", CmdClass: "go test", DigestRawLines: 200, DigestOutLines: 5, TokensSavedEst: 1500},
		{Source: "wrap", CmdClass: "git diff", DigestRawLines: 100, DigestOutLines: 20, TokensSavedEst: 600},
	})
	if !strings.Contains(gain, "go test") || !strings.Contains(gain, "~2100 tokens saved") {
		t.Fatalf("unexpected FormatGainCLI output:\n%s", gain)
	}
}
