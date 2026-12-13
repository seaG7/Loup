package graph

import (
	"slices"
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/model"
)

func TestAttachDocsAndPersonalizedCentrality(t *testing.T) {
	files := []*astcore.FileFacts{
		{
			Path: "internal/auth/token.go",
			Lang: astcore.LangGo,
			Symbols: []astcore.SymbolDecl{
				{Name: "RotateRefreshToken", Kind: "func", Exported: true, StartLine: 10, EndLine: 25},
			},
		},
		{
			Path: "internal/api/login.go",
			Lang: astcore.LangGo,
			Imports: []astcore.ImportSpec{
				{Target: "example.com/app/internal/auth"},
			},
		},
		{
			Path: "internal/billing/invoice.go",
			Lang: astcore.LangGo,
		},
	}
	g := Build("", files)

	notes := []model.KBNote{
		{
			ID:           "auth-token-rotation",
			File:         "docs/kb/auth-token-rotation.md",
			Title:        "Refresh Token Rotation",
			Status:       "active",
			AppliesPaths: []string{"internal/auth/**"},
			AppliesSyms:  []string{"internal/auth/token.go#RotateRefreshToken"},
		},
	}
	sections := []model.DocSection{
		{
			ID:             "README.md#auth",
			SourceFile:     "README.md",
			Heading:        "Auth",
			StartLine:      5,
			EndLine:        12,
			ReferencedPath: []string{"internal/auth/token.go"},
		},
	}

	g.AttachDocs(sections, notes)

	docsForAuth := g.DocsForFile("internal/auth/token.go")
	if !slices.Contains(docsForAuth, "kb:docs/kb/auth-token-rotation.md") || !slices.Contains(docsForAuth, "doc:README.md#L5") {
		t.Fatalf("expected CSR EdgeDocuments on internal/auth/token.go, got: %v", docsForAuth)
	}
	if !MatchGlobPath("internal/**/auth/*.go", "internal/v2/auth/token.go") || MatchGlobPath("internal/**/auth/*.go", "internal/v2/billing/token.go") {
		t.Fatalf("MatchGlobPath recursive glob check failed")
	}
	if got := g.DocsForFile("internal/billing/invoice.go"); len(got) != 0 {
		t.Fatalf("unexpected doc edges on unrelated billing file: %v", got)
	}

	// Personalized PageRank seeded on internal/auth/token.go must rank auth/login FAR above unrelated billing!
	ppr := g.PersonalizedCentrality([]string{"internal/auth/token.go"})
	if ppr["internal/auth/token.go"] <= ppr["internal/billing/invoice.go"] {
		t.Fatalf("expected PPR(auth/token.go) > PPR(billing/invoice.go), got %v", ppr)
	}
}
