package docs

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSpec14C_MigrateContextFilesSafeDryRunApplyAndForce(t *testing.T) {
	dir := t.TempDir()
	longBilling := strings.Repeat("Always validate currency codes and idempotency keys in `internal/billing/charge.go` and `internal/billing/refund.go` before persisting invoices.\n", 26)
	agents := "# Project Guide\n\nKeep commits small.\n\n<!-- loup:auto:start -->\n## Auto Commands\n- `go test ./...`\n<!-- loup:auto:end -->\n\n## Billing Invariants\n\n" + longBilling + "\n## General Tips\n\nUse `loup ctx`.\n"
	if err := os.WriteFile(filepath.Join(dir, "AGENTS.md"), []byte(agents), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. Dry-run MUST NOT write any files
	dry, err := MigrateContextFiles(dir, nil, MigrateOptions{Apply: false})
	if err != nil {
		t.Fatalf("dry-run migrate: %v", err)
	}
	if !dry.DryRun || len(dry.Actions) == 0 || len(dry.FilesWritten) != 0 {
		t.Fatalf("unexpected dry-run result: %+v", dry)
	}
	if _, err := os.Stat(filepath.Join(dir, "docs", "kb", "billing.md")); !os.IsNotExist(err) {
		t.Fatalf("dry-run wrote docs/kb/billing.md!")
	}

	// 2. Apply creates docs/kb/billing.md and preserves preamble + loup:auto block in AGENTS.md!
	app, err := MigrateContextFiles(dir, nil, MigrateOptions{Apply: true})
	if err != nil {
		t.Fatalf("apply migrate: %v", err)
	}
	if len(app.FilesWritten) != 2 {
		t.Fatalf("expected 2 files written, got %+v", app)
	}
	kbRaw, err := os.ReadFile(filepath.Join(dir, "docs", "kb", "billing.md"))
	if err != nil || !strings.Contains(string(kbRaw), "## Billing Invariants") {
		t.Fatalf("missing extracted billing KB note: err=%v raw=%q", err, string(kbRaw))
	}
	agRaw, _ := os.ReadFile(filepath.Join(dir, "AGENTS.md"))
	if !strings.Contains(string(agRaw), "# Project Guide") ||
		!strings.Contains(string(agRaw), "<!-- loup:auto:start -->") ||
		!strings.Contains(string(agRaw), "docs/kb/billing.md") {
		t.Fatalf("updated AGENTS.md missing preamble, auto block, or pointer:\n%s", string(agRaw))
	}

	// 3. Re-running with existing docs/kb/billing.md refuses overwrite unless --force!
	_ = os.WriteFile(filepath.Join(dir, "AGENTS.md"), []byte(agents), 0o644)
	noForce, err := MigrateContextFiles(dir, nil, MigrateOptions{Apply: true, Force: false})
	if err != nil {
		t.Fatal(err)
	}
	if len(noForce.FilesWritten) != 0 || len(noForce.Actions) == 0 || !strings.Contains(noForce.Actions[0].SkipReason, "--force") {
		t.Fatalf("expected skip without --force, got %+v", noForce)
	}
}
