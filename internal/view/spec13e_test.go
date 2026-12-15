package view

import (
	"fmt"
	"strings"
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/graph"
)

func TestSpec13E_MermaidELKOptInOnly(t *testing.T) {
	// Build a graph with 14 domains (>= 12 threshold)
	var files []*astcore.FileFacts
	for i := range 14 {
		files = append(files, &astcore.FileFacts{
			Path: fmt.Sprintf("pkg/mod%02d/file.go", i),
			Lang: "go",
		})
	}
	g := graph.Build(t.TempDir(), files)

	// Default (UseELK: false) MUST NOT emit `layout: elk` frontmatter!
	defOut := Render(g, Options{Format: "mermaid", MaxNodes: 20})
	if strings.Contains(defOut, "layout: elk") {
		t.Fatalf("default Mermaid render must NOT emit layout: elk frontmatter:\n%s", defOut)
	}

	// Explicit opt-in (UseELK: true) DOES emit `layout: elk`!
	elkOut := Render(g, Options{Format: "mermaid", MaxNodes: 20, UseELK: true})
	if !strings.Contains(elkOut, "layout: elk") {
		t.Fatalf("opt-in UseELK Mermaid render expected layout: elk frontmatter:\n%s", elkOut)
	}
}
