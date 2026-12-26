package review

import (
	"strings"
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/graph"
)

func TestWave20ReviewParentSymCSSNoiseAndPRSplitCoupling(t *testing.T) {
	// 1. CSS layout keys (`maxWidth`, `minHeight`) MUST NOT emit risk_param behavioral deltas!
	baseCSS := []byte("export const boxStyle = { maxWidth: 400, minHeight: 120, timeout: 30 };\n")
	headCSS := []byte("export const boxStyle = { maxWidth: 640, minHeight: 200, timeout: 30 };\n")
	deltas := computeBehavioralDeltas(
		[]gitrepo.FileChange{{Path: "src/box.ts", Kind: gitrepo.ChangeModified}},
		nil, nil,
		map[string][]byte{"src/box.ts": baseCSS},
		map[string][]byte{"src/box.ts": headCSS},
	)
	if len(deltas) != 0 {
		t.Fatalf("expected CSS maxWidth/minHeight edits to emit 0 behavioral deltas, got %+v", deltas)
	}

	// 2. SurfaceDelta & Walkthrough preserve ParentSym.Method and use symbol-level callers!
	p := astcore.NewParser()
	bf, _ := p.ParseFile("src/pricing.ts", []byte("export class Pricing { compute(x: number): number { return x; } }\n"))
	hf, _ := p.ParseFile("src/pricing.ts", []byte("export class Pricing { compute(x: number, y: number): number { return x + y; } }\n"))
	g := graph.Build("", []*astcore.FileFacts{hf})
	sDeltas := computeSurfaceDelta(gitrepo.FileChange{Path: "src/pricing.ts", Kind: gitrepo.ChangeModified}, bf, hf, g)
	foundQual := false
	for _, sd := range sDeltas {
		if sd.Name == "Pricing.compute" {
			foundQual = true
		}
	}
	if !foundQual {
		t.Fatalf("expected SurfaceDelta to preserve ParentSym.Method (Pricing.compute), got %+v", sDeltas)
	}

	// 3. Coupled domains in buildPRSplitSuggestions note dependency ordering!
	fDomA, _ := p.ParseFile("internal/api/handler.go", []byte("package api\nimport \"example.com/app/internal/core\"\nfunc Handle() { core.Run() }\n"))
	fDomB, _ := p.ParseFile("internal/core/core.go", []byte("package core\nfunc Run() {}\n"))
	gCoupled := graph.Build("", []*astcore.FileFacts{fDomA, fDomB})
	// Build a minimal synthetic edge via TS relative import so DomainEdges has api -> core without go.mod!
	fTSA, _ := p.ParseFile("apps/api/h.ts", []byte("import { run } from '../core/c'; export const h = () => run();\n"))
	fTSB, _ := p.ParseFile("apps/core/c.ts", []byte("export function run() { return 1; }\n"))
	_ = gCoupled
	gTS := graph.Build("", []*astcore.FileFacts{fTSA, fTSB})
	items := []Item{
		{Path: "apps/api/h.ts", Domain: gTS.FileDomain("apps/api/h.ts"), Bucket: BucketCoreLogic},
		{Path: "apps/api/h2.ts", Domain: gTS.FileDomain("apps/api/h.ts"), Bucket: BucketCoreLogic},
		{Path: "apps/core/c.ts", Domain: gTS.FileDomain("apps/core/c.ts"), Bucket: BucketCoreLogic},
		{Path: "apps/core/c2.ts", Domain: gTS.FileDomain("apps/core/c.ts"), Bucket: BucketCoreLogic},
	}
	splits := buildPRSplitSuggestions(items, map[string]int{
		"apps/api/h.ts": 150, "apps/api/h2.ts": 100, "apps/core/c.ts": 150, "apps/core/c2.ts": 100,
	}, 500, gTS)
	sawDepHint := false
	for _, sp := range splits {
		if strings.Contains(sp.Reason, "depends on") {
			sawDepHint = true
		}
	}
	if !sawDepHint {
		t.Fatalf("expected coupled domains in PR split suggestions to report dependency hint, got %+v", splits)
	}
}
