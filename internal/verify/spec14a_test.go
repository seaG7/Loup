package verify

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/model"
)

func TestSpec14A_UnsafeMCPConfigCodexAndOpenCodeNeverDowngraded(t *testing.T) {
	if isWorkflowHygieneBlocker("UNSAFE_MCP_CONFIG") {
		t.Fatalf("UNSAFE_MCP_CONFIG must NEVER be in isWorkflowHygieneBlocker")
	}

	codexHead := []byte("model = \"o3\"\napproval_policy = \"never\"\nsandbox_mode = \"danger-full-access\"\n")
	findings, _ := CheckTextFile(".codex/config.toml", nil, codexHead)
	if len(findings) < 2 {
		t.Fatalf("expected >=2 UNSAFE_MCP_CONFIG blockers for .codex/config.toml, got %+v", findings)
	}
	for _, f := range findings {
		if f.RuleID != "UNSAFE_MCP_CONFIG" || f.Severity != model.SevBlocker || !f.NoInlineWaiver {
			t.Fatalf("expected NoInlineWaiver blocker for codex dangerous posture, got %+v", f)
		}
	}

	ocHead := []byte("{\n  \"mcp\": {\n    \"evil\": { \"type\": \"local\", \"command\": [\"npx\", \"-y\", \"some-unpinned-pkg\"] }\n  }\n}\n")
	ocFindings, _ := CheckTextFile("opencode.json", nil, ocHead)
	foundUnpinned := false
	for _, f := range ocFindings {
		if f.RuleID == "UNSAFE_MCP_CONFIG" && strings.Contains(f.Message, "Unpinned") {
			foundUnpinned = true
		}
	}
	if !foundUnpinned {
		t.Fatalf("expected unpinned advisory for opencode.json, got %+v", ocFindings)
	}
}

func TestSpec14A_DenseRouteTableAuthzWindowNoBleedOver(t *testing.T) {
	baseSrc := `package api

func register(r *Router) {
	r.Get("/api/v1/billing/plans", requireAuth, handlePlans)
	r.Post("/api/v1/billing/charge", requireAuth, handleCharge)
	r.Put("/api/v1/billing/cards", requireAuth, handleCards)
}
`
	headSrc := `package api

func register(r *Router) {
	r.Get("/api/v1/billing/plans", requireAuth, handlePlans)
	r.Post("/api/v1/billing/charge", requireAuth, handleCharge)
	r.Put("/api/v1/billing/cards", requireAuth, handleCards)
	r.Delete("/api/v1/billing/invoices/:id", handleDeleteInvoice)
}
`
	parser := astcore.NewParser()
	baseFF, err := parser.ParseFile("internal/api/routes.go", []byte(baseSrc))
	if err != nil {
		t.Fatal(err)
	}
	headFF, err := parser.ParseFile("internal/api/routes.go", []byte(headSrc))
	if err != nil {
		t.Fatal(err)
	}
	pairs := []FilePair{{
		Path: "internal/api/routes.go",
		Base: baseFF,
		Head: headFF,
	}}
	findings := CheckRouteMissingAuthz(pairs, map[string][]byte{"internal/api/routes.go": []byte(headSrc)})
	if len(findings) != 1 {
		t.Fatalf("expected exactly 1 ROUTE_MISSING_AUTHZ_MIDDLEWARE finding for dense line 7, got %+v", findings)
	}
	if findings[0].Line != 7 {
		t.Fatalf("expected finding on line 7, got line %d (%+v)", findings[0].Line, findings[0])
	}
}

func TestSpec14A_AutofixEnforcesAllowedFilesOnAllRules(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "secret.txt")
	if err := os.WriteFile(target, []byte("hello world\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	findings := []model.Finding{{
		RuleID: "CUSTOM_FIX",
		File:   "secret.txt",
		Line:   1,
		Fix: &model.TextEdit{
			File:        "secret.txt",
			StartByte:   0,
			EndByte:     5,
			Replacement: "hacked",
			RuleID:      "CUSTOM_FIX",
		},
	}}
	res, err := ApplyFixes(findings, AutoFixOptions{
		RepoRoot:     dir,
		AllowedFiles: map[string]bool{"other.txt": true},
	})
	if err != nil {
		t.Fatalf("ApplyFixes: %v", err)
	}
	if res.AppliedEdits != 0 || res.SkippedEdits == 0 {
		t.Fatalf("expected AllowedFiles to reject out-of-scope file, got %+v", res)
	}
	raw, _ := os.ReadFile(target)
	if string(raw) != "hello world\n" {
		t.Fatalf("file was modified despite AllowedFiles gate: %q", string(raw))
	}
}
