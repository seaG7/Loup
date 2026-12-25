package view

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/graph"
)

func TestWave5A_RenderDiffUnityAsmdefAndExactOverflowCounts(t *testing.T) {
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

	// Unity .asmdef domain names in RenderDiff
	mustWrite("ProjectSettings/ProjectVersion.txt", "m_EditorVersion: 6000.0.1f1\n")
	mustWrite("Assets/Scripts/Gameplay/Core/Gameplay.Core.asmdef", `{"name":"Gameplay.Core"}`)
	mustWrite("Assets/Scripts/UI/HUD/UI.HUD.asmdef", `{"name":"UI.HUD","references":["Gameplay.Core"]}`)

	csLang := astcore.Language("c_sharp")
	unityFiles := []*astcore.FileFacts{
		{Path: "Assets/Scripts/Gameplay/Core/Damage.cs", Lang: csLang, Package: "Gameplay.Core", Symbols: []astcore.SymbolDecl{{Name: "Damage", Kind: "class", Exported: true}}},
		{Path: "Assets/Scripts/UI/HUD/Hud.cs", Lang: csLang, Package: "UI.HUD", Imports: []astcore.ImportSpec{{Target: "Gameplay.Core"}}, Refs: []astcore.SymbolRef{{Name: "Damage"}}},
	}
	ug := graph.Build(dir, unityFiles)
	out := RenderDiff(ug, DiffSummaryInput{
		BaseRef:      "main",
		HeadRef:      "HEAD",
		ChangedFiles: []string{"Assets/Scripts/Gameplay/Core/Damage.cs"},
		Format:       "mermaid",
	})
	if !strings.Contains(out, "Gameplay.Core") {
		t.Errorf("expected Unity .asmdef domain Gameplay.Core in RenderDiff, got:\n%s", out)
	}
	if strings.Contains(out, "Assets/Scripts") {
		t.Errorf("RenderDiff leaked InferDomain path 'Assets/Scripts' instead of .asmdef:\n%s", out)
	}

	// Verify exact truncation/overflow count (maxChanged=8: 10 changed domains -> "+2 more", not "+4")
	goDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(goDir, "go.mod"), []byte("module example.com/big\n\ngo 1.24\n"), 0o644)
	var goFiles []*astcore.FileFacts
	var changed []string
	for i := 0; i < 10; i++ {
		p := fmt.Sprintf("internal/mod%02d/a.go", i)
		goFiles = append(goFiles, &astcore.FileFacts{Path: p, Lang: astcore.LangGo})
		changed = append(changed, p)
	}
	gg := graph.Build(goDir, goFiles)
	mOut := RenderDiff(gg, DiffSummaryInput{
		BaseRef:      "main",
		HeadRef:      "HEAD",
		ChangedFiles: changed,
		Format:       "mermaid",
	})
	if !strings.Contains(mOut, "+2 changed domain(s)") {
		t.Errorf("expected exact '+2 changed domain(s)' overflow count for 10 changed domains (cap 8), got:\n%s", mOut)
	}
}
