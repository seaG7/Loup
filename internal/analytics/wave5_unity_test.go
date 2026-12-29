package analytics

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/graph"
)

func TestWave5A_HotspotsAndSurvivalUseGraphFileDomainForUnityAsmdef(t *testing.T) {
	dir := t.TempDir()
	mustWrite := func(rel, body string) {
		t.Helper()
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite("ProjectSettings/ProjectVersion.txt", "m_EditorVersion: 6000.0.1f1\n")
	mustWrite("Assets/Scripts/Gameplay/Core/Gameplay.Core.asmdef", `{"name":"Gameplay.Core"}`)
	mustWrite("Assets/Scripts/UI/HUD/UI.HUD.asmdef", `{"name":"UI.HUD","references":["Gameplay.Core"]}`)

	csLang := astcore.Language("c_sharp")
	files := []*astcore.FileFacts{
		{Path: "Assets/Scripts/Gameplay/Core/Damage.cs", Lang: csLang, Package: "Gameplay.Core", LineCount: 80},
		{Path: "Assets/Scripts/UI/HUD/HealthBar.cs", Lang: csLang, Package: "UI.HUD", LineCount: 60},
	}
	g := graph.Build(dir, files)

	hs := ComputeHotspotsWithGraph(context.Background(), "", files, g)
	hsDoms := make([]string, 0, len(hs.Domains))
	for _, d := range hs.Domains {
		hsDoms = append(hsDoms, d.Domain)
	}
	for _, want := range []string{"Assets/Gameplay", "Assets/UI"} {
		if !slices.Contains(hsDoms, want) {
			t.Errorf("expected hotspot domain %q, got %v", want, hsDoms)
		}
	}

	// Verify 14-day survival/rework also attributes Unity files to .asmdef domain names.
	t0 := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)
	commits := []hunkCommit{
		{
			sha:    "c1",
			author: "dev",
			ts:     t0,
			files: map[string][]lineChange{
				"Assets/Scripts/Gameplay/Core/Damage.cs": {{oldStart: 1, oldCnt: 0, newStart: 1, newCnt: 20}},
			},
			fileCnt: 1,
		},
		{
			sha:    "c2",
			author: "dev",
			ts:     t0.Add(24 * time.Hour),
			files: map[string][]lineChange{
				"Assets/Scripts/Gameplay/Core/Damage.cs": {{oldStart: 1, oldCnt: 10, newStart: 1, newCnt: 10}},
			},
			fileCnt: 1,
		},
	}
	surv := EvaluateSurvivalFromCommitsWithGraph(commits, 1, 104, g)
	foundSurvDom := false
	for _, m := range surv.Modules {
		if m.Domain == "Assets/Gameplay" && m.ReworkRate > 0 {
			foundSurvDom = true
		}
	}
	if !foundSurvDom {
		t.Errorf("expected survival module domain Assets/Gameplay with >0 rework, got %+v", surv.Modules)
	}

	// Verify LoadAnalyticsSnapshot is zero-git-log and reports HasGitMetrics=false on empty cache,
	// while ComputeStructuralEntropyFromCache populates ClonedByDomain via g.FileDomain.
	emptySnap := LoadAnalyticsSnapshot(t.TempDir(), "deadbeef")
	if emptySnap.HasGitMetrics {
		t.Errorf("expected HasGitMetrics=false on empty cache dir")
	}
	sig := &astcore.MinHashSig{}
	for i := range sig {
		sig[i] = uint32(i + 1)
	}
	cloneFiles := []*astcore.FileFacts{
		{
			Path: "Assets/Scripts/Gameplay/Core/Damage.cs",
			Lang: csLang,
			Symbols: []astcore.SymbolDecl{
				{Name: "ApplyA", Kind: "method", LineCount: 20, HasBodySig: true, BodySig: sig},
				{Name: "ApplyB", Kind: "method", LineCount: 20, HasBodySig: true, BodySig: sig},
			},
		},
	}
	ent := ComputeStructuralEntropyFromCache(cloneFiles, g, nil, DefaultCoChangeOptions())
	if ent.ClonedByDomain["Assets/Gameplay"] != 2 {
		t.Errorf("expected ClonedByDomain[Assets/Gameplay]=2, got %+v", ent.ClonedByDomain)
	}
}
