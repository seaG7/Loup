package mapgen

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/seaG7/Loup/internal/layout"
)

func TestRenderHTMLHardCap150MiBAndProgressiveSymbolEdges(t *testing.T) {
	// Synthesize a heavy IR that would easily exceed 1.50 MiB without progressive SymbolEdges capping.
	var nodes []DomainCard
	for i := range 40 {
		var symEdges []SymbolEdgeIR
		for j := range 120 {
			symEdges = append(symEdges, SymbolEdgeIR{
				FromFile: fmt.Sprintf("Assets/Scripts/Domain%02d/VeryLongControllerClassName%03d.cs", i, j),
				FromSym:  fmt.Sprintf("HandleComplexGameplaySimulationTick%03d", j),
				ToFile:   fmt.Sprintf("Assets/Scripts/Domain%02d/VeryLongServiceImplementation%03d.cs", i, (j+1)%120),
				ToSym:    fmt.Sprintf("ExecuteDeterministicStateTransition%03d", j),
				Kind:     "calls",
			})
		}
		nodes = append(nodes, DomainCard{
			ID:          fmt.Sprintf("Game.Domain%02d", i),
			Label:       fmt.Sprintf("Game.Domain%02d", i),
			Role:        "normal",
			DirPrefix:   fmt.Sprintf("Assets/Scripts/Domain%02d", i),
			FileCount:   20,
			TotalLOC:    4000,
			SymbolEdges: symEdges,
		})
	}
	ir := MapIR{
		RepoName: "HeavyUnityRepo",
		Width:    1600,
		Height:   1200,
		Nodes:    nodes,
	}

	htmlOut, err := RenderHTML(ir)
	if err != nil {
		t.Fatalf("RenderHTML failed: %v", err)
	}
	if len(htmlOut) > maxMapHTMLBytes {
		t.Fatalf("RenderHTML exceeded 1.50 MiB cap: got %d bytes > %d", len(htmlOut), maxMapHTMLBytes)
	}

	// Verify progressive tier kept up to 48/24/12 SymbolEdges instead of dropping all to 0!
	capped, err := capMapIRSize(ir, 500*1024)
	if err != nil {
		t.Fatalf("capMapIRSize: %v", err)
	}
	var parsed MapIR
	if err := json.Unmarshal(capped, &parsed); err != nil {
		t.Fatalf("unmarshal capped IR: %v", err)
	}
	if !parsed.SymbolEdgesTrimmed {
		t.Errorf("expected SymbolEdgesTrimmed=true when capping heavy IR")
	}
	nonZero := 0
	for _, n := range parsed.Nodes {
		if len(n.SymbolEdges) > 0 && len(n.SymbolEdges) <= 48 {
			nonZero++
		}
	}
	if nonZero == 0 {
		t.Errorf("expected progressive SymbolEdges cap (48->24->12) to retain non-zero symbol edges")
	}
}

func TestTwoSegmentSubsystemGroupingAndCommonDirPrefix(t *testing.T) {
	// Single top-level root `src/*` with two 2-segment subsystem families (`src/features/*`, `src/platform/*`)
	doms := []string{"src/features/auth", "src/features/billing", "src/platform/db", "src/platform/cache"}
	subMap := domainSubsystemMap(nil, doms)
	if subMap["src/features/auth"] != "sub:src/features" || subMap["src/platform/db"] != "sub:src/platform" {
		t.Fatalf("expected 2-segment subsystem fallback, got %+v", subMap)
	}

	res := layout.Compute([]layout.InputNode{
		{ID: "src/features/auth", Label: "src/features/auth", Subsystem: "sub:src/features"},
		{ID: "src/features/billing", Label: "src/features/billing", Subsystem: "sub:src/features"},
		{ID: "src/platform/db", Label: "src/platform/db", Subsystem: "sub:src/platform"},
		{ID: "src/platform/cache", Label: "src/platform/cache", Subsystem: "sub:src/platform"},
	}, []layout.InputEdge{
		{From: "src/features/auth", To: "src/platform/db", Weight: 2},
		{From: "src/features/billing", To: "src/platform/cache", Weight: 2},
	}, layout.Options{MaxDomains: 40, MaxPerRow: 5})
	frames := buildSubsystems(nil, res)
	if len(frames) != 2 {
		t.Fatalf("expected 2 subsystem frames for 2-segment fallback, got %+v", frames)
	}

	prefix := commonDomainDirPrefix([]FileCard{
		{Path: "Assets/Scripts/Gameplay/Combat/Weapon.cs"},
		{Path: "Assets/Scripts/Gameplay/Movement/Motor.cs"},
	})
	if prefix != "Assets/Scripts/Gameplay" {
		t.Fatalf("expected commonDirPrefix Assets/Scripts/Gameplay, got %q", prefix)
	}
	if !strings.Contains(embeddedInspectorJS, "domainRuleGlob") || !strings.Contains(embeddedOverviewJS, "superEdgeRecords") {
		t.Fatalf("expected embedded JS to contain Wave 10C domainRuleGlob and superEdgeRecords")
	}
}
