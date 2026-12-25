package graph

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
)

func TestAsmdefMemoizationAndOverlayCSNSCacheReset(t *testing.T) {
	dir := t.TempDir()
	write := func(rel, body string) {
		full := filepath.Join(dir, filepath.FromSlash(rel))
		_ = os.MkdirAll(filepath.Dir(full), 0o755)
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// Minimal Unity project markers + two .asmdef boundaries (Gameplay -> Core, not vice versa)
	write("ProjectSettings/ProjectVersion.txt", "m_EditorVersion: 6000.0.1f1\n")
	write("Assets/Core/Core.asmdef", `{"name":"Game.Core","autoReferenced":true}`)
	write("Assets/Gameplay/Gameplay.asmdef", `{"name":"Game.Gameplay","references":["Game.Core"],"autoReferenced":true}`)
	write("Assets/Core/Config.cs", "namespace Game.Core { public class Config {} }\n")
	write("Assets/Gameplay/Player.cs", "using Game.Core;\nnamespace Game.Gameplay { public class Player {} }\n")

	files := []*astcore.FileFacts{
		{
			Path:    "Assets/Core/Config.cs",
			Lang:    astcore.Language("c_sharp"),
			Package: "Game.Core",
		},
		{
			Path:    "Assets/Gameplay/Player.cs",
			Lang:    astcore.Language("c_sharp"),
			Package: "Game.Gameplay",
			Imports: []astcore.ImportSpec{{Target: "Game.Core", Line: 1}},
		},
	}

	g := Build(dir, files)
	if g.domRes == nil || len(g.domRes.asmdefs) != 2 {
		t.Fatalf("expected 2 discovered .asmdef entries, got %+v", g.domRes)
	}
	if !g.domRes.asmReachable("Assets/Gameplay/Player.cs", "Assets/Core/Config.cs") {
		t.Fatalf("expected Gameplay -> Core to be reachable")
	}
	if g.domRes.asmReachable("Assets/Core/Config.cs", "Assets/Gameplay/Player.cs") {
		t.Fatalf("expected Core -> Gameplay to be unreachable")
	}
	// Second lookup hits asmByFile cache and csNSCache cleanly (including Windows slash normalization)
	if got := g.domRes.assemblyForFile(`Assets\Gameplay\Player.cs`); got != "Game.Gameplay" {
		t.Fatalf("expected Game.Gameplay for Windows path, got %q", got)
	}
	if got := g.domRes.assemblyForFile("./Assets/Gameplay/Player.cs"); got != "Game.Gameplay" {
		t.Fatalf("expected Game.Gameplay for ./ path, got %q", got)
	}
	if ids, _ := g.resolver.resolve("Assets/Gameplay/Player.cs", astcore.Language("c_sharp"), "Game.Core"); len(ids) != 1 || g.Nodes[ids[0]].File != "Assets/Core/Config.cs" {
		t.Fatalf("expected cached C# namespace resolution to Assets/Core/Config.cs, got %v", ids)
	}

	// Overlay deleting Assets/Core/Config.cs MUST reset csNSCache so stale IDs are never returned!
	ov := NewHistoricalOverlayBuilder(dir, g, nil)
	g2 := ov.OverlayWithDeletes(nil, []string{"Assets/Core/Config.cs"})
	if ids, _ := g2.resolver.resolve("Assets/Gameplay/Player.cs", astcore.Language("c_sharp"), "Game.Core"); len(ids) != 0 {
		t.Fatalf("expected overlay after deleting Config.cs to resolve 0 targets (csNSCache reset), got %v", ids)
	}
}
