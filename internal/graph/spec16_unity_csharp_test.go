package graph

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
)

func TestSpec16_UnityAsmdefDomainsAndCSharpSymbolBlastRadius(t *testing.T) {
	dir := t.TempDir()
	uRoot := filepath.Join(dir, "Game", "Game")
	write := func(rel, body string) string {
		full := filepath.Join(dir, filepath.FromSlash(rel))
		_ = os.MkdirAll(filepath.Dir(full), 0o755)
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		return rel
	}
	write("Game/Game/ProjectSettings/ProjectVersion.txt", "m_EditorVersion: 6000.0.1f1\n")
	write("Game/Game/Packages/manifest.json", `{"dependencies":{}}`)
	write("Game/Game/Assets/Scripts/SampleGame/Core/SampleGame.Core.asmdef", `{"name":"SampleGame.Core"}`)
	write("Game/Game/Assets/Scripts/SampleGame/Match/SampleGame.Match.asmdef", `{"name":"SampleGame.Match","references":["SampleGame.Core"]}`)
	write("Game/Game/Assets/Scripts/AppUI/AppUI.asmdef", `{"name":"AppUI","references":["SampleGame.Core","SampleGame.Match"]}`)
	write("Game/Game/Assets/Tests/Editor/SampleGame.Tests.asmdef", `{"name":"SampleGame.Tests","references":["SampleGame.Core"]}`)
	_ = uRoot

	fpPath := write("Game/Game/Assets/Scripts/SampleGame/Core/ActorBounds.cs", `
namespace SampleGame.Core {
    public struct ActorBounds {
        public float HalfLength;
        public static ActorBounds FromRadius(float scale) { return new ActorBounds { HalfLength = scale }; }
    }
}
`)
	teamPath := write("Game/Game/Assets/Scripts/SampleGame/Core/FactionId.cs", `
namespace SampleGame.Core {
    public struct FactionId { public byte Value; }
}
`)
	// Real caller of ActorBounds
	movePath := write("Game/Game/Assets/Scripts/SampleGame/Match/MotionSystem.cs", `
using SampleGame.Core;
namespace SampleGame.Match {
    public struct MotionSystem {
        public void Step() { var fp = ActorBounds.FromRadius(1f); }
    }
}
`)
	// Unrelated file that ALSO writes `using SampleGame.Core;` (only uses FactionId, NEVER ActorBounds!)
	weatherPath := write("Game/Game/Assets/Scripts/AppUI/AudioSystem.cs", `
using SampleGame.Core;
namespace Presentation {
    public class AudioSystem {
        public FactionId OwnerFaction;
    }
}
`)
	// Cross-directory Unity Editor test that calls ActorBounds.FromRadius
	testPath := write("Game/Game/Assets/Tests/Editor/ActorBoundsTests.cs", `
using SampleGame.Core;
namespace SampleGame.Tests {
    public class ActorBoundsTests {
        public void TestBounds() { var fp = ActorBounds.FromRadius(2f); }
    }
}
`)

	p := astcore.NewParser()
	var files []*astcore.FileFacts
	for _, rel := range []string{fpPath, teamPath, movePath, weatherPath, testPath} {
		raw, _ := os.ReadFile(filepath.Join(dir, filepath.FromSlash(rel)))
		ff, err := p.ParseFile(rel, raw)
		if err != nil || ff == nil {
			t.Fatalf("parse %s failed: %v", rel, err)
		}
		files = append(files, ff)
	}

	g := Build(dir, files)

	// 1. Unity .asmdef domains MUST be resolved (NOT collapsed into "Game/Game"!)
	if got := g.FileDomain(fpPath); got != "SampleGame.Core" {
		t.Fatalf("expected SampleGame.Core domain, got %q", got)
	}
	if got := g.FileDomain(movePath); got != "SampleGame.Match" {
		t.Fatalf("expected SampleGame.Match domain, got %q", got)
	}
	if got := g.FileDomain(weatherPath); got != "AppUI" {
		t.Fatalf("expected AppUI domain, got %q", got)
	}

	// 2. SymbolBlastRadius on ActorBounds.cs MUST include MotionSystem.cs and MUST NOT include AudioSystem.cs!
	callers := g.SymbolBlastRadius([]string{fpPath}, 1)
	if !slices.Contains(callers, movePath) {
		t.Fatalf("expected MotionSystem.cs in ActorBounds callers, got %v", callers)
	}
	if slices.Contains(callers, weatherPath) {
		t.Fatalf("AudioSystem.cs does NOT reference ActorBounds and must NOT appear in callers: %v", callers)
	}

	// 3. FindPairedTests MUST discover cross-dir ActorBoundsTests.cs via SymbolTestDependents!
	paired := FindPairedTests(g, files, []string{fpPath, teamPath, movePath, weatherPath, testPath}, []string{fpPath})
	if !slices.Contains(paired, testPath) {
		t.Fatalf("expected cross-dir ActorBoundsTests.cs in FindPairedTests, got %v", paired)
	}

	// 4. InferTestCommandSpecs MUST NOT emit `dotnet test` for Unity tests!
	if cmds := InferTestCommandSpecs(dir, paired); len(cmds) != 0 {
		t.Fatalf("expected 0 CLI test commands for Unity tests, got %+v", cmds)
	}

	// 5. AssessDiffRisk with ArchetypeUnity MUST NOT flag Match/Session as web auth/security!
	risk := AssessDiffRisk(RiskInput{
		Graph:        g,
		RepoFiles:    files,
		ChangedFiles: []string{movePath},
		Archetype:    config.ArchetypeUnity,
	})
	for _, r := range risk.Reasons {
		if r == "auth/security (+25)" {
			t.Fatalf("Unity Match/Session must not trigger web auth/security risk: %+v", risk)
		}
	}

	// 6. Multi-unit pnpm/Turborepo monorepo preserves clean `apps/api` / `packages/domain` domains (no `domain/src`!)
	mono := t.TempDir()
	_ = os.WriteFile(filepath.Join(mono, "pnpm-workspace.yaml"), []byte("packages:\n  - 'apps/*'\n  - 'packages/*'\n"), 0o644)
	_ = os.MkdirAll(filepath.Join(mono, "apps", "api", "src", "orders"), 0o755)
	_ = os.WriteFile(filepath.Join(mono, "apps", "api", "package.json"), []byte(`{"name":"@app/api"}`), 0o644)
	_ = os.MkdirAll(filepath.Join(mono, "packages", "domain", "src"), 0o755)
	_ = os.WriteFile(filepath.Join(mono, "packages", "domain", "package.json"), []byte(`{"name":"@app/domain"}`), 0o644)
	monoGraph := Build(mono, []*astcore.FileFacts{
		{Path: "apps/api/src/orders/orders.service.ts", Lang: astcore.LangTypeScript},
		{Path: "packages/domain/src/money.ts", Lang: astcore.LangTypeScript},
	})
	if dom := monoGraph.FileDomain("packages/domain/src/money.ts"); dom != "packages/domain" {
		t.Fatalf("expected packages/domain for monorepo package, got %q", dom)
	}
	if dom := monoGraph.FileDomain("apps/api/src/orders/orders.service.ts"); dom != "apps/api" {
		t.Fatalf("expected apps/api for monorepo app, got %q", dom)
	}
}
