package verify

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
)

func TestBacktestRulesHandlesAddedExportsBoundaryAndContextCancel(t *testing.T) {
	dir := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Dev", "GIT_AUTHOR_EMAIL=dev@example.com",
			"GIT_COMMITTER_NAME=Dev", "GIT_COMMITTER_EMAIL=dev@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}
	writeF := func(rel, content string) {
		t.Helper()
		full := filepath.Join(dir, filepath.FromSlash(rel))
		_ = os.MkdirAll(filepath.Dir(full), 0o755)
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	runGit("init")
	writeF("go.mod", "module example.com/bt\n\ngo 1.24\n")
	writeF("pkg/core/core.go", "package core\nfunc Base() int { return 1 }\n")
	writeF("pkg/app/app.go", "package app\nfunc Run() int { return 0 }\n")
	runGit("add", ".")
	runGit("commit", "-m", "init")

	// Commit 2: add exported function in pkg/api without touching pkg/client (triggers co_change_guard)
	writeF("pkg/api/api.go", "package api\nfunc Endpoint() string { return \"v1\" }\n")
	runGit("add", ".")
	runGit("commit", "-m", "add api export")

	// Commit 3: unexported helper in pkg/api without touching pkg/client (MUST NOT trigger exported_signature!)
	writeF("pkg/api/api.go", "package api\nfunc Endpoint() string { return helper() }\nfunc helper() string { return \"v1\" }\n")
	runGit("add", ".")
	runGit("commit", "-m", "add unexported api helper")

	// Commit 4: core imports app (violates boundary_deny)
	writeF("pkg/core/core.go", "package core\nimport \"example.com/bt/pkg/app\"\nfunc Base() int { return app.Run() }\n")
	runGit("add", ".")
	runGit("commit", "-m", "core imports app")

	repo, err := gitrepo.Open(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	parser := astcore.NewParser()
	var facts []*astcore.FileFacts
	for _, rel := range []string{"pkg/core/core.go", "pkg/app/app.go", "pkg/api/api.go"} {
		raw, _ := os.ReadFile(filepath.Join(dir, filepath.FromSlash(rel)))
		if ff, pErr := parser.ParseFile(rel, raw); pErr == nil && ff != nil {
			facts = append(facts, ff)
		}
	}
	g := graph.Build(dir, facts)

	specs := []model.RuleSpec{
		{
			ID:       "api-needs-client",
			Kind:     model.RuleCoChangeGuard,
			Scope:    []string{"pkg/api/**"},
			Target:   []string{"pkg/client/**"},
			Trigger:  "exported_signature",
			Severity: model.SevAdvisory,
		},
		{
			ID:          "core-no-app",
			Kind:        model.RuleBoundaryDeny,
			Scope:       []string{"pkg/core/**"},
			DenyTargets: []string{"pkg/app/**"},
			MaxHops:     1,
			Severity:    model.SevBlocker,
		},
	}

	results, err := BacktestRules(t.Context(), repo, g, specs, 10)
	if err != nil {
		t.Fatalf("BacktestRules failed: %v", err)
	}
	if len(results) != 2 {
		t.Fatalf("expected 2 results, got %d", len(results))
	}
	if results[0].Hits != 1 || results[0].CommitsChecked < 3 {
		t.Errorf("expected co_change_guard to hit ONLY the exported-signature commit (1 hit), got %+v", results[0])
	}
	if results[1].Hits < 1 {
		t.Errorf("expected boundary_deny to hit historical import commit, got %+v", results[1])
	}

	// Cancelled context MUST return context.Canceled cleanly.
	cancelCtx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := BacktestRules(cancelCtx, repo, g, specs, 10); err == nil {
		t.Fatalf("expected error on cancelled context")
	}
}
