package mapgen

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
)

func TestMapgenZeroXSSCSPSecurityAndStandaloneHTML(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/m\n\ngo 1.24\n"), 0o644)
	files := []*astcore.FileFacts{
		{
			Path:      "internal/auth/token.go",
			Lang:      astcore.LangGo,
			LineCount: 850,
			Symbols:   []astcore.SymbolDecl{{Name: "Rotate", Kind: "func", Exported: true}},
			Routes:    []astcore.RouteDecl{{Method: "POST", Path: "/v1/auth/refresh", Line: 12}},
		},
		{
			Path:      "internal/api/handler.go",
			Lang:      astcore.LangGo,
			LineCount: 120,
			Imports:   []astcore.ImportSpec{{Target: "example.com/m/internal/auth"}},
		},
	}
	g := graph.Build(dir, files)

	// Adversarial XSS payload injected in RepoName, KBNote title, and domain summary!
	ir := BuildIR(Input{
		RepoName: `demo</script><script>alert(1)</script>`,
		Graph:    g,
		Files:    files,
		Notes: []model.KBNote{{
			ID:           "xss-note",
			File:         "docs/kb/xss.md",
			Title:        `</script><img src=x onerror=alert(1)>`,
			Summary:      `<b>bold</b> & "quoted"`,
			Status:       "active",
			AppliesPaths: []string{"internal/auth/**"},
		}},
		Config:       config.Default(),
		ChangedFiles: []string{"internal/auth/token.go"},
		SigDeltas:    map[string][]string{"internal/auth/token.go": {"func Rotate() -> func Rotate(ctx)"}},
		ReworkByDomain: map[string]float64{
			"internal/auth": 0.38,
		},
	})

	htmlOut, err := RenderHTML(ir)
	if err != nil {
		t.Fatalf("RenderHTML failed: %v", err)
	}
	// 1. Strict CSP with zero external CDNs
	if !strings.Contains(htmlOut, `default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data: blob:;`) {
		t.Fatalf("missing strict offline CSP header in map.html")
	}
	// 2. Zero raw `</script>` inside embedded JSON or title (only the 2 legitimate closing tags of the template!)
	if strings.Count(strings.ToLower(htmlOut), "</script>") != 2 {
		t.Fatalf("XSS RISK: unexpected </script> count=%d in rendered map.html!", strings.Count(strings.ToLower(htmlOut), "</script>"))
	}
	if strings.Contains(htmlOut, "<img src=x onerror=alert(1)>") {
		t.Fatalf("XSS RISK: unescaped HTML payload leaked into map.html!")
	}
	// 3. Zero innerHTML & zero <foreignObject> in template!
	if strings.Contains(htmlOut, "innerHTML") || strings.Contains(htmlOut, "foreignObject") {
		t.Fatalf("map.html must NEVER use innerHTML or foreignObject!")
	}
	// 4. WriteFile succeeds cleanly
	outPath := filepath.Join(dir, "map.html")
	if err := WriteFile(outPath, ir); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if st, err := os.Stat(outPath); err != nil || st.Size() < 4000 {
		t.Fatalf("expected non-empty map.html, err=%v", err)
	}

	// 5. Wave 7 Red-Team regression: RepoName containing `__LOUP_MAP_JSON__` MUST NOT corrupt JSON script tag!
	trickyIR := BuildIR(Input{RepoName: "__LOUP_MAP_JSON__", Graph: g, Files: files, Config: config.Default()})
	trickyHTML, err := RenderHTML(trickyIR)
	if err != nil {
		t.Fatalf("RenderHTML tricky: %v", err)
	}
	if !strings.Contains(trickyHTML, `<script id="loup-ir" type="application/json">{"repo_name":`) {
		t.Fatalf("single-pass template replacement failed when RepoName contained __LOUP_MAP_JSON__!")
	}
}
