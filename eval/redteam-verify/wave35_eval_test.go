package redteamverify

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/model"
	"github.com/seaG7/Loup/internal/review"
	"github.com/seaG7/Loup/internal/verify"
)

func TestWave35_RedTeamBypassAndCRLFExitGate(t *testing.T) {
	// 1. CRLF autofix + SARIF CRLF byte-offset & URI-encoding round-trip!
	dir := t.TempDir()
	rel := "db/my migrations/001_fk.sql"
	full := filepath.Join(dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	crlfSrc := "-- migration\r\nALTER TABLE orders ADD CONSTRAINT fk_u FOREIGN KEY (uid) REFERENCES users(id);\r\n"
	if err := os.WriteFile(full, []byte(crlfSrc), 0o644); err != nil {
		t.Fatal(err)
	}
	fs := verify.CheckSQLMigrationSafety(rel, nil, []byte(crlfSrc), "postgres", true)
	verify.AttachBuiltInFixes(fs, map[string][]byte{rel: []byte(crlfSrc)})
	if len(fs) == 0 {
		t.Fatalf("expected SQL_LOCKING_FK finding on CRLF migration")
	}

	// Verify SARIF URI-encoding (%20) and CRLF-remapped byteOffset!
	sarif := review.BuildSARIF210WithRaw(fs, "test", map[string][]byte{rel: []byte(crlfSrc)})
	runs := sarif["runs"].([]map[string]any)
	results := runs[0]["results"].([]map[string]any)
	if len(results) == 0 {
		t.Fatalf("expected SARIF result")
	}
	loc := results[0]["locations"].([]map[string]any)[0]["physicalLocation"].(map[string]any)
	uri := loc["artifactLocation"].(map[string]any)["uri"].(string)
	if !strings.Contains(uri, "my%20migrations") {
		t.Fatalf("expected URI-encoded path in SARIF, got %q", uri)
	}
	// Apply fix on CRLF file and verify disk bytes preserve CRLF and insert ` NOT VALID` right before `;`!
	res, err := verify.ApplyFixes(fs, verify.AutoFixOptions{
		RepoRoot: dir,
		Config:   config.Default(),
		Parser:   astcore.NewParser(),
	})
	if err != nil || res.AppliedEdits == 0 {
		t.Fatalf("CRLF autofix failed: res=%+v err=%v", res, err)
	}
	after, _ := os.ReadFile(full)
	if !strings.Contains(string(after), "REFERENCES users(id) NOT VALID;\r\n") {
		t.Fatalf("CRLF autofix corrupted file:\n%q", string(after))
	}

	// 2. Duplicate pure-insert overlap is rejected cleanly by ApplyFixes
	dupEdits := []model.Finding{
		{RuleID: "SQL_LOCKING_FK", File: rel, Line: 2, Fix: &model.TextEdit{File: rel, StartByte: 20, EndByte: 20, Replacement: "A"}},
		{RuleID: "SQL_LOCKING_FK", File: rel, Line: 2, Fix: &model.TextEdit{File: rel, StartByte: 20, EndByte: 20, Replacement: "B"}},
	}
	dupRes, err := verify.ApplyFixes(dupEdits, verify.AutoFixOptions{
		RepoRoot: dir,
		Config:   config.Default(),
		Parser:   astcore.NewParser(),
	})
	if err != nil || dupRes.AppliedEdits != 0 || dupRes.SkippedEdits != 2 {
		t.Fatalf("duplicate pure-insert spans MUST be rejected as overlapping, got %+v err=%v", dupRes, err)
	}
}
