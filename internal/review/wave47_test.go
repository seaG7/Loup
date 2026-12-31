package review

import (
	"strings"
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
)

func TestWave47_C3_ReviewEnrichmentsAndAgentFormat(t *testing.T) {
	p := astcore.NewParser()
	f1, _ := p.ParseFile("internal/billing/pay.go", []byte("package billing\nfunc Charge() {}\n"))
	f2, _ := p.ParseFile("internal/auth/login.go", []byte("package auth\nfunc Login() {}\n"))
	g := graph.Build("", []*astcore.FileFacts{f1, f2})

	changes := []gitrepo.FileChange{
		{Path: "internal/billing/pay.go", Kind: gitrepo.ChangeModified},
		{Path: "internal/auth/login.go", Kind: gitrepo.ChangeModified},
		{Path: "web/__snapshots__/app.test.tsx.snap", Kind: gitrepo.ChangeModified},
	}
	findings := []model.Finding{
		{RuleID: "SUPPRESSION_SPIKE", Severity: model.SevAdvisory, File: "internal/billing/pay.go", Line: 1, Message: "spike"},
		{RuleID: "FILE_WIDE_LINT_DISABLE", Severity: model.SevBlocker, File: "internal/billing/pay.go", Line: 1, Message: "file wide", OverriddenBy: "loup:allow"},
		{RuleID: "PROD_STUB_PLACEHOLDER", Severity: model.SevBlocker, File: "internal/auth/login.go", Line: 2, Message: "stub"},
	}
	pkt := BuildWithOptions(
		changes,
		map[string]*astcore.FileFacts{},
		map[string]*astcore.FileFacts{"internal/billing/pay.go": f1, "internal/auth/login.go": f2},
		findings,
		g,
		BuildOptions{
			RepoFiles:          []*astcore.FileFacts{f1, f2},
			WorkingFiles:       []string{"internal/billing/pay.go", "internal/auth/login.go"},
			Rework14dFiles:     []string{"internal/billing/pay.go"},
			WorktreeCollisions: []string{"sibling worktree also edited internal/auth/login.go"},
		},
	)
	// 1 unwaived SUPPRESSION_SPIKE + 1 waived FILE_WIDE_LINT_DISABLE (must NOT double-count to 3!)
	if pkt.SuppressionPressure != 2 || pkt.SnapshotUpdates != 1 || len(pkt.UntestedProdFiles) != 2 || len(pkt.ScopeScatter) < 2 {
		t.Fatalf("unexpected review enrichments: supp=%d snap=%d untested=%v scatter=%v",
			pkt.SuppressionPressure, pkt.SnapshotUpdates, pkt.UntestedProdFiles, pkt.ScopeScatter)
	}
	agentOut := pkt.FormatAgentWithBudget(1000)
	for _, want := range []string{"REVIEW ", "BLOCKER PROD_STUB_PLACEHOLDER", "SCATTER:", "UNTESTED:", "suppressions=2", "snapshots=1", "rework14d=1", "worktree_collisions=1"} {
		if !strings.Contains(agentOut, want) {
			t.Errorf("FormatAgentWithBudget missing %q:\n%s", want, agentOut)
		}
	}
}
