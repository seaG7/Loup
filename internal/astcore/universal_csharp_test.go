package astcore

import (
	"testing"
)

func TestCSharpNoReturnTypeGhostSymbolsAndRichRefs(t *testing.T) {
	src := []byte(`
using Unity.Mathematics;
using Unity.Entities;
using SampleGame.Core;

namespace SampleGame.Match
{
    public struct ActorBounds
    {
        public float HalfLength;

        public static ActorBounds FromRadius(in ActorSpec spec, float scale)
        {
            float s = math.max(0.25f, scale);
            return new ActorBounds { HalfLength = 2.25f * s };
        }

        public static float3 ComputeOffset(int2 cell)
        {
            return new float3(cell.x, 0, cell.y);
        }
    }

    public partial struct MotionSystem : ISystem
    {
        public void OnUpdate(ref SystemState state)
        {
            var fp = ActorBounds.FromRadius(default, 1f);
            var q = state.GetEntityQuery(ComponentType.ReadOnly<ActorTag>());
        }
    }
}
`)
	p := NewParser()
	ff, err := p.ParseFile("Assets/Scripts/SampleGame/Match/ActorMotion.cs", src)
	if err != nil || ff == nil {
		t.Fatalf("ParseFile failed: %v", err)
	}
	if ff.Package != "SampleGame.Match" {
		t.Fatalf("expected Package=SampleGame.Match, got %q", ff.Package)
	}

	// Ensure NO return-type ghost symbols ("float3", duplicate "ActorBounds" at line 12)!
	symCount := make(map[string]int)
	for _, s := range ff.Symbols {
		symCount[s.Name]++
		if s.Name == "float3" || s.Name == "int2" {
			t.Errorf("return type %q leaked as ghost symbol on line %d (kind=%s)", s.Name, s.StartLine, s.Kind)
		}
	}
	if symCount["ActorBounds"] != 1 {
		t.Errorf("expected exactly 1 ActorBounds struct symbol (no ghost method symbol), got %d: %+v", symCount["ActorBounds"], ff.Symbols)
	}
	if symCount["FromRadius"] != 1 || symCount["ComputeOffset"] != 1 || symCount["MotionSystem"] != 1 {
		t.Errorf("expected FromRadius, ComputeOffset, MotionSystem symbols, got %+v", symCount)
	}

	// Verify rich C# refs include ActorSpec, ActorBounds, ActorTag!
	refNames := make(map[string]bool)
	for _, r := range ff.Refs {
		refNames[r.Name] = true
	}
	for _, want := range []string{"ActorSpec", "ActorBounds", "ActorTag", "FromRadius"} {
		if !refNames[want] {
			t.Errorf("expected C# ref %q extracted, got refs=%+v", want, ff.Refs)
		}
	}

	// Verify IsTestFile rejects Unity metadata/asmdef/assets inside Tests/ while preserving .cs tests & JSON fixtures
	if IsTestFile("Assets/Tests/Editor/Core/ActorTests.cs.meta") {
		t.Errorf(".cs.meta must not be classified as test file")
	}
	if IsTestFile("Assets/Tests/Editor/Core/SampleGame.Nav.Tests.asmdef") {
		t.Errorf(".asmdef must not be classified as test file")
	}
	if !IsTestFile("Assets/Tests/Editor/Core/ActorTests.cs") {
		t.Errorf(".cs inside Assets/Tests must be classified as test file")
	}
	if !IsTestFile("tests/fixtures/users.json") {
		t.Errorf("tests/fixtures/users.json must remain IsTestFile=true for mechanical/secret exemptions")
	}
	if _, ok := p.Supports(".opencode/plugins/loup-hook.js"); ok {
		t.Errorf("Loup's own generated .opencode/plugins/loup-hook.js must not be parsed into the code graph")
	}
}
