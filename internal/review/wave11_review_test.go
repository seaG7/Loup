package review

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
)

func TestWave11A_SymbolLevelUntouchedCallersAndVerdictBanner(t *testing.T) {
	p := astcore.NewParser()
	apiBase := []byte("package api\nfunc Used() {}\nfunc Unused() {}\n")
	apiHead := []byte("package api\nfunc Used(x int) {}\nfunc Unused() {}\n")
	callerA := []byte("package consumer\nimport \"example.com/app/internal/api\"\nfunc Run() { api.Used(1) }\n")
	callerB := []byte("package other\nimport \"example.com/app/internal/api\"\nfunc Run() { api.Unused() }\n")

	bfAPI, _ := p.ParseFile("internal/api/api.go", apiBase)
	hfAPI, _ := p.ParseFile("internal/api/api.go", apiHead)
	hfA, _ := p.ParseFile("internal/consumer/run.go", callerA)
	hfB, _ := p.ParseFile("internal/other/run.go", callerB)

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/app\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	repoFiles := []*astcore.FileFacts{hfAPI, hfA, hfB}
	g := graph.Build(dir, repoFiles)

	pkt := BuildWithOptions(
		[]gitrepo.FileChange{{Path: "internal/api/api.go", Kind: gitrepo.ChangeModified}},
		map[string]*astcore.FileFacts{"internal/api/api.go": bfAPI},
		map[string]*astcore.FileFacts{"internal/api/api.go": hfAPI},
		nil, g,
		BuildOptions{
			RepoFiles: repoFiles,
			Risk:      model.RiskSummary{Tier: "medium", Score: 45},
		},
	)

	// Symbol-level untouched callers: only consumer/run.go calls Used(), NOT other/run.go which calls Unused()!
	if len(pkt.UntouchedCallers) != 1 || pkt.UntouchedCallers[0] != "internal/consumer/run.go" {
		t.Fatalf("expected symbol-level UntouchedCallers=[internal/consumer/run.go], got %v", pkt.UntouchedCallers)
	}
	if !strings.Contains(pkt.FormatText(), "LOUP COMMIT REVIEW: QUICK SCAN") {
		t.Fatalf("expected 1-line QUICK SCAN verdict banner in FormatText:\n%s", pkt.FormatText())
	}
	if !strings.Contains(pkt.FormatMarkdown(), "## Loup Commit Review: QUICK SCAN") {
		t.Fatalf("expected 1-line QUICK SCAN verdict banner in FormatMarkdown:\n%s", pkt.FormatMarkdown())
	}

	// Verify removed symbol untouched callers (using qualifier verification so unrelated errors.New() does not false-positive!)
	remBase := []byte("package api\nfunc New() {}\nfunc Survive() {}\n")
	remHead := []byte("package api\nfunc Survive() {}\n")
	remCaller := []byte("package consumer\nimport \"example.com/app/internal/api\"\nfunc CallOld() { api.New() }\n")
	unrelatedCaller := []byte("package other\nimport \"errors\"\nimport \"example.com/app/internal/api\"\nfunc CallOther() { api.Survive(); _ = errors.New(\"x\") }\n")

	bfRem, _ := p.ParseFile("internal/api/api.go", remBase)
	hfRem, _ := p.ParseFile("internal/api/api.go", remHead)
	hfRemCaller, _ := p.ParseFile("internal/consumer/old.go", remCaller)
	hfUnrel, _ := p.ParseFile("internal/other/other.go", unrelatedCaller)
	remFiles := []*astcore.FileFacts{hfRem, hfRemCaller, hfUnrel}
	gRem := graph.Build(dir, remFiles)
	pktRem := BuildWithOptions(
		[]gitrepo.FileChange{{Path: "internal/api/api.go", Kind: gitrepo.ChangeModified}},
		map[string]*astcore.FileFacts{"internal/api/api.go": bfRem},
		map[string]*astcore.FileFacts{"internal/api/api.go": hfRem},
		nil, gRem,
		BuildOptions{RepoFiles: remFiles, Risk: model.RiskSummary{Tier: "medium", Score: 40}},
	)
	if len(pktRem.UntouchedCallers) != 1 || pktRem.UntouchedCallers[0] != "internal/consumer/old.go" {
		t.Fatalf("expected removed-symbol UntouchedCallers=[internal/consumer/old.go] (excluding errors.New), got %v", pktRem.UntouchedCallers)
	}

	// Verify Go interface method addition & functions containing `chan struct{}` are treated as breaking,
	// while top-level Go struct field additions stay non-breaking!
	if !isBreakingSurfaceDelta(SurfaceDeltaItem{Kind: "export", Action: "changed", Name: "Store", BeforeSig: "type Store interface { Get() }", AfterSig: "type Store interface { Get(); Put() }"}) {
		t.Fatalf("expected Go interface signature change to be breaking")
	}
	if !isBreakingSurfaceDelta(SurfaceDeltaItem{Kind: "export", Action: "changed", Name: "Watch", BeforeSig: "func Watch(done <-chan struct{})", AfterSig: "func Watch(done <-chan struct{}, n int)"}) {
		t.Fatalf("expected func taking <-chan struct{} signature change to be breaking")
	}
	if isBreakingSurfaceDelta(SurfaceDeltaItem{Kind: "export", Action: "changed", Name: "Config", BeforeSig: "type Config struct { A int }", AfterSig: "type Config struct { A int; B int }"}) {
		t.Fatalf("expected Go struct field addition to be non-breaking")
	}
}
