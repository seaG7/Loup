package worktree

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
)

func runGitWT(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=Dev",
		"GIT_AUTHOR_EMAIL=dev@example.com",
		"GIT_COMMITTER_NAME=Dev",
		"GIT_COMMITTER_EMAIL=dev@example.com",
	)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v failed in %s: %v\n%s", args, dir, err, string(out))
	}
}

func writeWTFile(t *testing.T, root, rel, content string) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestCheckConflictsBidirectionalSemanticAndCoChange(t *testing.T) {
	base := t.TempDir()
	mainDir := filepath.Join(base, "main-wt")
	otherDir := filepath.Join(base, "other-wt")
	if err := os.MkdirAll(mainDir, 0o755); err != nil {
		t.Fatal(err)
	}

	runGitWT(t, mainDir, "init", "-b", "main")
	writeWTFile(t, mainDir, "go.mod", "module example.com/wt\n\ngo 1.24\n")
	writeWTFile(t, mainDir, "pkg/model/types.go", "package model\n\ntype Order struct{ ID string }\n")
	writeWTFile(t, mainDir, "pkg/engine/run.go", "package engine\n\nimport \"example.com/wt/pkg/model\"\n\nfunc Run(o model.Order) string { return o.ID }\n")
	writeWTFile(t, mainDir, "pkg/api/schema.go", "package api\n\nfunc Schema() string { return \"v1\" }\n")
	writeWTFile(t, mainDir, "pkg/client/sdk.go", "package client\n\nfunc Fetch() string { return \"v1\" }\n")
	runGitWT(t, mainDir, "add", ".")
	runGitWT(t, mainDir, "commit", "-m", "initial")

	// Create sibling worktree on branch feat/agent-b
	runGitWT(t, mainDir, "worktree", "add", "-b", "feat/agent-b", otherDir)
	t.Cleanup(func() {
		cmd := exec.Command("git", "worktree", "remove", "--force", otherDir)
		cmd.Dir = mainDir
		_ = cmd.Run()
	})

	// Build CSR graph (pkg/engine/run.go imports pkg/model/types.go).
	parser := astcore.NewParser()
	var facts []*astcore.FileFacts
	for _, rel := range []string{"pkg/model/types.go", "pkg/engine/run.go", "pkg/api/schema.go", "pkg/client/sdk.go"} {
		raw, err := os.ReadFile(filepath.Join(mainDir, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatal(err)
		}
		f, err := parser.ParseFile(rel, raw)
		if err != nil {
			t.Fatal(err)
		}
		facts = append(facts, f)
	}
	g := graph.Build(mainDir, facts)

	// In other worktree (feat/agent-b): COMMIT a change to provider pkg/model/types.go AND edit pkg/api/schema.go!
	writeWTFile(t, otherDir, "pkg/model/types.go", "package model\n\ntype Order struct{ ID string; Total int }\n")
	runGitWT(t, otherDir, "add", "pkg/model/types.go")
	runGitWT(t, otherDir, "commit", "-m", "agent-b modifies model provider")
	writeWTFile(t, otherDir, "pkg/api/schema.go", "package api\n\nfunc Schema() string { return \"v2\" }\n")

	// In main worktree (on default branch main): edit consumer pkg/engine/run.go AND pkg/client/sdk.go!
	writeWTFile(t, mainDir, "pkg/engine/run.go", "package engine\n\nimport \"example.com/wt/pkg/model\"\n\nfunc Run(o model.Order) string { return \"ok:\" + o.ID }\n")
	writeWTFile(t, mainDir, "pkg/client/sdk.go", "package client\n\nfunc Fetch() string { return \"v2\" }\n")

	curRepo, err := gitrepo.Open(t.Context(), mainDir)
	if err != nil {
		t.Fatal(err)
	}
	curChanges, err := curRepo.DiffWorkingTree(t.Context(), "HEAD")
	if err != nil {
		t.Fatal(err)
	}

	customRules := []model.RuleSpec{{
		ID:       "api-client-sync",
		Kind:     model.RuleCoChangeGuard,
		Scope:    []string{"pkg/api/**"},
		Target:   []string{"pkg/client/**"},
		Severity: model.SevAdvisory,
	}}

	conflicts, err := CheckConflicts(t.Context(), curRepo, "main", curChanges, g, customRules)
	if err != nil {
		t.Fatalf("CheckConflicts failed: %v", err)
	}

	var sawSemantic, sawCoChange bool
	for _, c := range conflicts {
		switch c.Kind {
		case "contract_consumer_collision":
			sawSemantic = true
		case "co_change_overlap":
			sawCoChange = true
		}
	}
	if !sawSemantic {
		t.Errorf("expected REVERSE contract_consumer_collision (other committed provider edit, cur edited consumer), got: %+v", conflicts)
	}
	if !sawCoChange {
		t.Errorf("expected SYMMETRIC co_change_overlap (other touched Scope, cur touched Target), got: %+v", conflicts)
	}

	// Also verify direct file overlap (blocker!) when both worktrees touch pkg/api/schema.go.
	writeWTFile(t, mainDir, "pkg/api/schema.go", "package api\n\nfunc Schema() string { return \"v3\" }\n")
	curChanges2, err := curRepo.DiffWorkingTree(t.Context(), "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	conflicts2, err := CheckConflicts(t.Context(), curRepo, "main", curChanges2, g, customRules)
	if err != nil {
		t.Fatal(err)
	}
	sawDirect := false
	for _, c := range conflicts2 {
		if c.Kind == "direct_file_overlap" && c.Severity == "blocker" {
			sawDirect = true
		}
	}
	if !sawDirect {
		t.Errorf("expected blocker direct_file_overlap on pkg/api/schema.go, got: %+v", conflicts2)
	}
}

func TestWave2A_CheckConflictsWithExportsReadOnlyOnCleanTree(t *testing.T) {
	mainDir := t.TempDir()
	runGitWT(t, mainDir, "init", "-b", "main")
	writeWTFile(t, mainDir, "go.mod", "module example.com/wt\n\ngo 1.24\n")
	runGitWT(t, mainDir, "add", ".")
	runGitWT(t, mainDir, "commit", "-m", "init")
	curRepo, err := gitrepo.Open(t.Context(), mainDir)
	if err != nil {
		t.Fatal(err)
	}
	conflicts, err := CheckConflictsWithExports(t.Context(), curRepo, "main", nil, nil, nil, nil)
	if err != nil {
		t.Fatalf("CheckConflictsWithExports failed on clean single worktree: %v", err)
	}
	if len(conflicts) != 0 {
		t.Fatalf("expected 0 conflicts on clean single worktree, got %+v", conflicts)
	}
}
