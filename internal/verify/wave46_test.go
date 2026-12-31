package verify

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seaG7/Loup/internal/model"
)

func TestWave46_C2_AutofixAllowedFilesEnvAndNewBuiltIns(t *testing.T) {
	dir := t.TempDir()

	// 1. ENV_VAR_UNDOCUMENTED targeting .env.example succeeds even when .env.example is NOT in AllowedFiles!
	envPath := filepath.Join(dir, ".env.example")
	if err := os.WriteFile(envPath, []byte("EXISTING=1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	envFindings := []model.Finding{{
		RuleID: "ENV_VAR_UNDOCUMENTED",
		File:   "app/config.go",
		Line:   10,
		Fix: &model.TextEdit{
			File:        ".env.example",
			StartByte:   len("EXISTING=1\n"),
			EndByte:     len("EXISTING=1\n"),
			Replacement: "NEW_API_URL=\n",
			RuleID:      "ENV_VAR_UNDOCUMENTED",
		},
	}}
	res, err := ApplyFixes(envFindings, AutoFixOptions{
		RepoRoot:     dir,
		AllowedFiles: map[string]bool{"app/config.go": true},
	})
	if err != nil || res.AppliedEdits != 1 {
		t.Fatalf("expected ENV_VAR_UNDOCUMENTED autofix on .env.example applied, got res=%+v err=%v", res, err)
	}
	gotEnv, _ := os.ReadFile(envPath)
	if !strings.Contains(string(gotEnv), "NEW_API_URL=") {
		t.Fatalf("expected NEW_API_URL= appended to .env.example, got %q", string(gotEnv))
	}

	// 2. GHA_PERMISSIONS_WRITE_ALL autofix replaces write-all with contents: read
	wfDir := filepath.Join(dir, ".github", "workflows")
	_ = os.MkdirAll(wfDir, 0o755)
	wfRel := ".github/workflows/ci.yml"
	wfSrc := "name: CI\non: [push]\npermissions: write-all\njobs:\n  build:\n    runs-on: ubuntu-latest\n"
	_ = os.WriteFile(filepath.Join(dir, filepath.FromSlash(wfRel)), []byte(wfSrc), 0o644)
	ghaFindings := []model.Finding{{RuleID: "GHA_PERMISSIONS_WRITE_ALL", File: wfRel, Line: 3}}
	AttachBuiltInFixes(ghaFindings, map[string][]byte{wfRel: []byte(wfSrc)})
	if ghaFindings[0].Fix == nil {
		t.Fatalf("expected GHA_PERMISSIONS_WRITE_ALL autofix attached")
	}
	resGHA, err := ApplyFixes(ghaFindings, AutoFixOptions{RepoRoot: dir, AllowedFiles: map[string]bool{wfRel: true}})
	if err != nil || resGHA.AppliedEdits != 1 {
		t.Fatalf("expected GHA_PERMISSIONS_WRITE_ALL autofix applied, got res=%+v err=%v", resGHA, err)
	}
	gotWF, _ := os.ReadFile(filepath.Join(dir, filepath.FromSlash(wfRel)))
	if strings.Contains(string(gotWF), "write-all") || !strings.Contains(string(gotWF), "contents: read") {
		t.Fatalf("unexpected patched workflow:\n%s", string(gotWF))
	}

	// 3. Pytest xfail / pytest.skip / Node { skip: true } / { only: true } / debugger; / breakpoint() / SQL CHECK NOT VALID
	pySrc := "@pytest.mark.xfail(reason='flaky')\ndef test_a():\n    x = 1\n    pytest.skip('wip')\n    assert x == 1\n"
	if ed := buildRemoveTestSkipEdit("tests/test_a.py", pySrc, 1); ed == nil {
		t.Fatal("expected autofix for @pytest.mark.xfail")
	}
	if ed := buildRemoveTestSkipEdit("tests/test_a.py", pySrc, 4); ed == nil {
		t.Fatal("expected autofix for pytest.skip inside multi-line body")
	}
	jsSrc := "test('works', { skip: true }, () => { expect(1).toBe(1); });\ntest('only', { only: true }, () => {});\n"
	if ed := buildRemoveTestSkipEdit("src/a.test.ts", jsSrc, 1); ed == nil || ed.Replacement != "" {
		t.Fatalf("expected autofix stripping { skip: true }, got %+v", ed)
	}
	if ed := buildRemoveTestOnlyEdit("src/a.test.ts", jsSrc, 2); ed == nil || ed.Replacement != "" {
		t.Fatalf("expected autofix stripping { only: true }, got %+v", ed)
	}
	dbgSrc := "function f() {\n  debugger;\n  return 1;\n}\n"
	if ed := buildRemoveDebugBreakpointEdit("src/f.ts", dbgSrc, 2); ed == nil {
		t.Fatal("expected autofix for debugger;")
	}
	pyDbg := "def f():\n    x = 1\n    breakpoint()\n    pdb.set_trace()\n    return x\n"
	if ed := buildRemoveDebugBreakpointEdit("src/f.py", pyDbg, 3); ed == nil {
		t.Fatal("expected autofix for breakpoint()")
	}
	if ed := buildRemoveDebugBreakpointEdit("src/f.py", pyDbg, 4); ed == nil {
		t.Fatal("expected autofix for pdb.set_trace()")
	}
	sqlSrc := "ALTER TABLE users ADD CONSTRAINT chk_age CHECK (age > 0);\n"
	if ed := buildInsertSQLCheckNotValidEdit("migrations/001.sql", sqlSrc, 1); ed == nil || ed.Replacement != " NOT VALID" {
		t.Fatalf("expected NOT VALID autofix on CHECK constraint, got %+v", ed)
	}
	// MF-11 & NIT-7 regressions:
	if ed := buildRemoveDebugBreakpointEdit("src/f.py", "def f():\n    x = 1\n    import pdb; pdb.set_trace(); save_user()\n", 3); ed != nil {
		t.Fatalf("MF-11: must NOT delete line with trailing save_user() after import pdb; pdb.set_trace(): %+v", ed)
	}
	if ed := buildInsertSQLCheckNotValidEdit("migrations/002.sql", "ALTER TABLE users ADD COLUMN check_status text;\n", 1); ed != nil {
		t.Fatalf("NIT-7: column named check_status must NOT receive CHECK NOT VALID autofix: %+v", ed)
	}
}
