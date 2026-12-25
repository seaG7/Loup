package mapgen

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/graph"
)

func TestWave5A_UnityAsmdefDomainsSubsystemsAndHotspots(t *testing.T) {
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
	mustWrite("Assets/Scripts/Gameplay/Actions/Gameplay.Actions.asmdef", `{"name":"Gameplay.Actions","references":["Gameplay.Core"]}`)
	mustWrite("Assets/Scripts/Gameplay/Core/Gameplay.Core.asmdef", `{"name":"Gameplay.Core"}`)
	mustWrite("Assets/Scripts/UI/HUD/UI.HUD.asmdef", `{"name":"UI.HUD","references":["Gameplay.Actions"]}`)
	mustWrite("Assets/Scripts/Audio/SFX/Audio.SFX.asmdef", `{"name":"Audio.SFX"}`)

	csLang := astcore.Language("c_sharp")
	files := []*astcore.FileFacts{
		{
			Path:      "Assets/Scripts/Gameplay/Core/Damage.cs",
			Lang:      csLang,
			Package:   "Gameplay.Core",
			LineCount: 80,
			Symbols:   []astcore.SymbolDecl{{Name: "Damage", Kind: "class", Exported: true}},
		},
		{
			Path:      "Assets/Scripts/Gameplay/Actions/Weapon.cs",
			Lang:      csLang,
			Package:   "Gameplay.Actions",
			LineCount: 120,
			Imports:   []astcore.ImportSpec{{Target: "Gameplay.Core"}},
			Symbols:   []astcore.SymbolDecl{{Name: "Weapon", Kind: "class", Exported: true}},
		},
		{
			Path:      "Assets/Scripts/UI/HUD/HealthBar.cs",
			Lang:      csLang,
			Package:   "UI.HUD",
			LineCount: 60,
			Imports:   []astcore.ImportSpec{{Target: "Gameplay.Actions"}},
			Symbols:   []astcore.SymbolDecl{{Name: "HealthBar", Kind: "class", Exported: true}},
		},
		{
			Path:      "Assets/Scripts/Audio/SFX/SoundPool.cs",
			Lang:      csLang,
			Package:   "Audio.SFX",
			LineCount: 40,
			Symbols:   []astcore.SymbolDecl{{Name: "SoundPool", Kind: "class", Exported: true}},
		},
	}

	g := graph.Build(dir, files)

	// 1. BuildIR must emit .asmdef domain IDs with non-empty FileCount & DrillDown files
	ir := BuildIR(Input{
		RepoName:     "unity-demo",
		Graph:        g,
		Files:        files,
		Config:       config.Default(),
		ChangedFiles: []string{"Assets/Scripts/Gameplay/Core/Damage.cs"},
	})

	allCards := append(append([]DomainCard{}, ir.Nodes...), ir.CompositionRoots...)
	allCards = append(allCards, ir.SharedFoundations...)
	domIDs := make([]string, 0, len(allCards))
	for _, d := range allCards {
		domIDs = append(domIDs, d.ID)
		if d.FileCount == 0 {
			t.Errorf("domain %q has FileCount=0 (broken InferDomain mismatch)", d.ID)
		}
		if len(d.Files) == 0 {
			t.Errorf("domain %q has empty Files drill-down", d.ID)
		}
	}
	for _, want := range []string{"Gameplay.Core", "Gameplay.Actions", "UI.HUD"} {
		if !slices.Contains(domIDs, want) {
			t.Errorf("expected .asmdef domain %q in IR domains, got %v", want, domIDs)
		}
	}

	// 2. Subsystems must group Gameplay.Core + Gameplay.Actions under "Gameplay" via dot-prefix
	var gameplaySub *SubsystemFrame
	for i := range ir.Subsystems {
		if ir.Subsystems[i].ID == "sub:Gameplay" {
			gameplaySub = &ir.Subsystems[i]
			break
		}
	}
	if gameplaySub == nil {
		t.Fatalf("expected dot-prefix subsystem 'Gameplay', got %+v", ir.Subsystems)
	}
	if !slices.Contains(gameplaySub.Domains, "Gameplay.Core") || !slices.Contains(gameplaySub.Domains, "Gameplay.Actions") {
		t.Errorf("expected Gameplay subsystem to contain Gameplay.Core and Gameplay.Actions, got %v", gameplaySub.Domains)
	}

	// 3. Scope filter must support Unity dot-prefix ("Gameplay") + 1-hop neighbor (UI.HUD) while excluding unrelated Audio.SFX
	scoped := BuildIR(Input{
		RepoName: "unity-demo",
		Scope:    "Gameplay",
		Graph:    g,
		Files:    files,
		Config:   config.Default(),
	})
	scopedCards := append(append([]DomainCard{}, scoped.Nodes...), scoped.CompositionRoots...)
	scopedCards = append(scopedCards, scoped.SharedFoundations...)
	scopedIDs := make([]string, 0, len(scopedCards))
	for _, c := range scopedCards {
		scopedIDs = append(scopedIDs, c.ID)
	}
	if !slices.Contains(scopedIDs, "Gameplay.Core") || !slices.Contains(scopedIDs, "Gameplay.Actions") {
		t.Errorf("expected Scope='Gameplay' to contain Gameplay.* domains, got %v", scopedIDs)
	}
	if slices.Contains(scopedIDs, "Audio.SFX") {
		t.Errorf("expected Scope='Gameplay' to exclude unrelated Audio.SFX, got %v", scopedIDs)
	}
}
