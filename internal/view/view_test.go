package view

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/graph"
)

func TestViewMermaidSanitizationHubDeclutteringAndScope(t *testing.T) {
	// Create 6 domains where 5 of them import "internal/model" (fan-in = 5 >= 60% of 5 -> Hub!)
	// Plus include a domain named "internal/end" (Mermaid reserved keyword!) to prove synthetic IDs work.
	imp := func(targets ...string) []astcore.ImportSpec {
		out := make([]astcore.ImportSpec, len(targets))
		for i, tgt := range targets {
			out[i] = astcore.ImportSpec{Target: tgt}
		}
		return out
	}
	files := []*astcore.FileFacts{
		{Path: "internal/model/m.go", Lang: astcore.LangGo},
		{Path: "internal/end/e.go", Lang: astcore.LangGo, Imports: imp("github.com/x/y/internal/model")},
		{Path: "internal/auth/a.go", Lang: astcore.LangGo, Imports: imp("github.com/x/y/internal/model", "github.com/x/y/internal/end")},
		{Path: "internal/billing/b.go", Lang: astcore.LangGo, Imports: imp("github.com/x/y/internal/model", "github.com/x/y/internal/auth")},
		{Path: "internal/api/api.go", Lang: astcore.LangGo, Imports: imp("github.com/x/y/internal/model", "github.com/x/y/internal/billing")},
		{Path: "internal/worker/w.go", Lang: astcore.LangGo, Imports: imp("github.com/x/y/internal/model")},
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module github.com/x/y\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	g := graph.Build(dir, files)

	mermaidOut := Render(g, Options{Format: "mermaid"})
	if !strings.Contains(mermaidOut, "flowchart TD") {
		t.Fatalf("expected mermaid flowchart TD, got:\n%s", mermaidOut)
	}
	if !strings.Contains(mermaidOut, `n1[`) {
		t.Errorf("expected synthetic node IDs (n1, n2, ...), got:\n%s", mermaidOut)
	}
	if !strings.Contains(mermaidOut, "_Shared foundation (fan-in >= 45%): `internal/model`_") {
		t.Errorf("expected internal/model to be Hub-decluttered, got:\n%s", mermaidOut)
	}

	asciiOut := Render(g, Options{Format: "ascii", Scope: "internal/auth"})
	if !strings.Contains(asciiOut, "internal/auth") || !strings.Contains(asciiOut, "internal/billing") {
		t.Errorf("expected scoped ASCII view to include internal/auth and direct neighbor internal/billing, got:\n%s", asciiOut)
	}
	if strings.Contains(asciiOut, "internal/worker") {
		t.Errorf("scoped ASCII view leaked unrelated domain internal/worker:\n%s", asciiOut)
	}

	// Sanitizer must escape quotes, brackets, parens, angle brackets!
	san := sanitizeMermaidLabel(`pkg/[id]("a<b>")`)
	if strings.ContainsAny(san, `"[]()<>`) {
		t.Errorf("unsanitized mermaid chars remain: %q", san)
	}

	// Wave 7: Stratified ASCII file drill-down, RenderFlow (--flow), and RenderDiff (--diff)!
	if !strings.Contains(asciiOut, "[files in internal/auth") || !strings.Contains(asciiOut, "internal/auth/a.go") {
		t.Errorf("expected real file-level drill-down in scoped ASCII view:\n%s", asciiOut)
	}
	flowOut := RenderFlow(g, "internal/api/api.go", "ascii")
	if !strings.Contains(flowOut, "internal/api/api.go") || !strings.Contains(flowOut, "internal/billing") {
		t.Errorf("expected RenderFlow to trace handler -> downstream domains:\n%s", flowOut)
	}
	flowMermaid := RenderFlow(g, "internal/api/api.go", "mermaid")
	if !strings.Contains(flowMermaid, "flowchart LR") {
		t.Errorf("expected RenderFlow mermaid LR:\n%s", flowMermaid)
	}
	diffOut := RenderDiff(g, DiffSummaryInput{
		BaseRef:      "HEAD~1",
		HeadRef:      "HEAD",
		ChangedFiles: []string{"internal/auth/a.go"},
		Format:       "ascii",
	})
	if !strings.Contains(diffOut, "[Changed Domains]") || !strings.Contains(diffOut, "internal/billing") {
		t.Errorf("expected RenderDiff to list changed domains and 1-hop blast:\n%s", diffOut)
	}
}
