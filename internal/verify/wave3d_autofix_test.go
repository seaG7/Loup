package verify

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/model"
)

func TestWave3D_BuiltInAutoFix12PlusRulesLFAndCRLFRoundTrip(t *testing.T) {
	ids := BuiltInAutoFixRuleIDs()
	if len(ids) < 12 {
		t.Fatalf("Wave 3 Exit Gate requires >= 12 built-in autofix rules, got %d: %v", len(ids), ids)
	}

	type fixCase struct {
		ruleID    string
		file      string
		src       string
		line      int
		fixTests  bool
		wantGone  string
		wantAdded string
	}
	cases := []fixCase{
		{
			ruleID:    "CHATBOT_RESIDUE",
			file:      "pkg/handler.go",
			src:       "package pkg\n// Certainly! Here is the updated handler.\nfunc Run() int { return 1 }\n",
			line:      2,
			wantGone:  "Certainly! Here is",
			wantAdded: "func Run() int { return 1 }",
		},
		{
			ruleID:    "PROD_DEBUG_LEFTOVER",
			file:      "app/worker.py",
			src:       "def run(x):\n    if x > 0:\n        breakpoint()\n        return x\n    return 0\n",
			line:      3,
			wantGone:  "breakpoint()",
			wantAdded: "return x",
		},
		{
			ruleID:    "TEST_ONLY_ADDED",
			file:      "src/calc.test.ts",
			src:       "test.only('adds', () => { expect(1 + 1).toBe(2); });\n",
			line:      1,
			fixTests:  true,
			wantGone:  ".only(",
			wantAdded: "test('adds'",
		},
		{
			ruleID:    "TEST_SKIP_ADDED",
			file:      "pkg/calc_test.go",
			src:       "package pkg\nimport \"testing\"\nfunc TestAdd(t *testing.T) {\n\tt.Skip(\"flaky\")\n\tif 1+1 != 2 { t.Fatal(\"bad\") }\n}\n",
			line:      4,
			fixTests:  true,
			wantGone:  "t.Skip",
			wantAdded: "if 1+1 != 2",
		},
		{
			ruleID:    "SNAPSHOT_AUTO_UPDATE_FLAG",
			file:      "package.json",
			src:       "{\n  \"scripts\": {\n    \"test\": \"vitest run --updateSnapshot\"\n  }\n}\n",
			line:      3,
			wantGone:  "--updateSnapshot",
			wantAdded: "\"vitest run\"",
		},
		{
			ruleID:    "SQL_MISSING_LOCK_TIMEOUT",
			file:      "migrations/001.sql",
			src:       "ALTER TABLE users ADD COLUMN bio TEXT;\n",
			line:      1,
			wantAdded: "SET lock_timeout = '2s';",
		},
		{
			ruleID:    "SQL_LOCKING_INDEX",
			file:      "migrations/002.sql",
			src:       "CREATE INDEX idx_users_email ON users (email);\n",
			line:      1,
			wantAdded: "CREATE INDEX CONCURRENTLY idx_users_email",
		},
		{
			ruleID:    "RULES_FILE_BACKDOOR",
			file:      "pkg/clean.go",
			src:       "package pkg\n// clean\u200Bcomment\nfunc OK() {}\n",
			line:      2,
			wantGone:  "\u200B",
			wantAdded: "// cleancomment",
		},
		{
			ruleID:    "UI_TRANSITION_ALL",
			file:      "web/Btn.tsx",
			src:       "export function Btn() { return <button className=\"transition-all hover:bg-primary\">Go</button>; }\n",
			line:      1,
			wantGone:  "transition-all",
			wantAdded: "transition-colors",
		},
		{
			ruleID:    "FOCUS_OUTLINE_REMOVED",
			file:      "web/Input.tsx",
			src:       "export function Input() { return <input className=\"px-2 outline-none\" />; }\n",
			line:      1,
			wantAdded: "focus-visible:ring-2",
		},
		{
			ruleID:    "UNUSED_LOUP_ALLOW",
			file:      "pkg/clean2.go",
			src:       "package pkg\n// loup:allow SILENT_ERROR_FALLBACK stale\nfunc OK() int { return 1 }\n",
			line:      2,
			wantGone:  "loup:allow",
			wantAdded: "func OK() int { return 1 }",
		},
	}

	parser := astcore.NewParser()
	for _, eol := range []struct {
		label string
		sep   string
	}{{"LF", "\n"}, {"CRLF", "\r\n"}} {
		for _, tc := range cases {
			t.Run(eol.label+"/"+tc.ruleID, func(t *testing.T) {
				dir := t.TempDir()
				rawStr := strings.ReplaceAll(tc.src, "\n", eol.sep)
				full := filepath.Join(dir, filepath.FromSlash(tc.file))
				if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(full, []byte(rawStr), 0o644); err != nil {
					t.Fatal(err)
				}

				var f model.Finding
				switch tc.ruleID {
				case "PROD_DEBUG_LEFTOVER":
					ff, _ := parser.ParseFile(tc.file, []byte(tc.src))
					fs := CheckCodeSlop([]FilePair{{Path: tc.file, Head: ff}},
						map[string][]byte{tc.file: []byte(rawStr)},
						map[string]map[int]string{tc.file: {tc.line: strings.Split(tc.src, "\n")[tc.line-1]}}, nil, false)
					for _, cand := range fs {
						if cand.RuleID == tc.ruleID {
							f = cand
							break
						}
					}
					if f.RuleID == "" {
						t.Fatalf("%s: CheckCodeSlop failed to emit finding", tc.ruleID)
					}
				case "SQL_LOCKING_INDEX":
					fs := CheckSQLMigrationSafety(tc.file, nil, []byte(rawStr), "postgres", true)
					AttachBuiltInFixes(fs, map[string][]byte{tc.file: []byte(rawStr)})
					for _, cand := range fs {
						if cand.RuleID == tc.ruleID {
							f = cand
							break
						}
					}
					if f.RuleID == "" {
						t.Fatalf("%s: CheckSQLMigrationSafety failed to emit finding", tc.ruleID)
					}
				case "UNUSED_LOUP_ALLOW":
					f = model.Finding{RuleID: tc.ruleID, Severity: model.SevAdvisory, File: tc.file, Line: tc.line}
					f.Fix = buildRemoveCommentLineEdit(tc.file, tc.src, tc.line)
				default:
					fs := []model.Finding{{RuleID: tc.ruleID, Severity: model.SevBlocker, File: tc.file, Line: tc.line}}
					AttachBuiltInFixes(fs, map[string][]byte{tc.file: []byte(rawStr)})
					f = fs[0]
				}
				if f.Fix == nil {
					t.Fatalf("%s: expected non-nil TextEdit", tc.ruleID)
				}

				// Verify test-file rules are denied without FixTests=true!
				if tc.fixTests {
					denied, err := ApplyFixes([]model.Finding{f}, AutoFixOptions{RepoRoot: dir, FixTests: false, Parser: parser})
					if err != nil {
						t.Fatal(err)
					}
					if denied.AppliedEdits != 0 || denied.SkippedEdits != 1 {
						t.Fatalf("%s: expected test file edit denied when FixTests=false, got %+v", tc.ruleID, denied)
					}
				}

				res, err := ApplyFixes([]model.Finding{f}, AutoFixOptions{RepoRoot: dir, FixTests: tc.fixTests, Parser: parser})
				if err != nil {
					t.Fatalf("%s: ApplyFixes failed: %v", tc.ruleID, err)
				}
				if res.AppliedEdits != 1 {
					t.Fatalf("%s: expected AppliedEdits=1, got %+v", tc.ruleID, res)
				}
				patchedBytes, err := os.ReadFile(full)
				if err != nil {
					t.Fatal(err)
				}
				patched := string(patchedBytes)
				if eol.sep == "\r\n" && strings.Contains(patched, "\n") && !strings.Contains(patched, "\r\n") {
					t.Fatalf("%s: CRLF line endings were not preserved:\n%q", tc.ruleID, patched)
				}
				if tc.wantGone != "" && strings.Contains(patched, tc.wantGone) {
					t.Fatalf("%s: expected %q removed, got:\n%s", tc.ruleID, tc.wantGone, patched)
				}
				if tc.wantAdded != "" && !strings.Contains(patched, tc.wantAdded) {
					t.Fatalf("%s: expected %q present, got:\n%s", tc.ruleID, tc.wantAdded, patched)
				}
				// Verify 0 syntax ErrorSpans after patch!
				if ff, pErr := parser.ParseFile(tc.file, patchedBytes); pErr == nil && ff != nil && len(ff.ErrorSpans) > 0 {
					t.Fatalf("%s: patched file has syntax ErrorSpans: %+v\n%s", tc.ruleID, ff.ErrorSpans, patched)
				}
			})
		}
	}

	// Safety check: CHATBOT_RESIDUE must NOT delete an executable code line that merely has a trailing comment!
	if ed := buildRemoveChatbotLineEdit("pkg/a.go", "package pkg\nx := compute() // Certainly! Here is the updated value\n", 2); ed != nil {
		t.Fatalf("CHATBOT_RESIDUE autofix must NOT delete executable code line: %+v", ed)
	}
	// Safety check: Python sole statement under `if:` (including comment + blank lines) MUST NOT be deleted!
	pySole := []string{"def f(x):", "    if x:  # guard", "", "        breakpoint()", "    return 1"}
	if isSafeSingleLineDebugRemoval("app/f.py", pySole, 4, nil) {
		t.Fatalf("isSafeSingleLineDebugRemoval must refuse deleting sole indented line under Python `if: # guard`")
	}
	// Safety check: trailing executable code on same line MUST NOT be deleted!
	if isSafeSingleLineDebugRemoval("src/a.ts", []string{"console.log(x); saveOrder(order);"}, 1, nil) {
		t.Fatalf("must refuse deleting console.log line with trailing executable code")
	}
	if isSafeSingleLineDebugRemoval("src/a.ts", []string{"debugger; return compute();"}, 1, nil) {
		t.Fatalf("must refuse deleting debugger line with trailing executable code")
	}
	if ed := buildRemoveTestSkipEdit("pkg/a_test.go", "package pkg\nfunc TestA(t *testing.T) {\n\tt.Skip(\"flaky\"); assert(t)\n}\n", 3); ed != nil {
		t.Fatalf("TEST_SKIP_ADDED must refuse deleting line with trailing assertion: %+v", ed)
	}
	// Safety check: SQL_MISSING_LOCK_TIMEOUT preserves UTF-8 BOM at byte 0!
	bomSQL := "\xef\xbb\xbfALTER TABLE users ADD COLUMN bio TEXT;\n"
	bomEd := buildInsertSQLLockTimeoutEdit("migrations/003.sql", bomSQL, 1)
	if bomEd == nil || bomEd.StartByte != 3 {
		t.Fatalf("expected UTF-8 BOM preserved (StartByte=3), got %+v", bomEd)
	}
	// Safety check: SQL_LOCKING_INDEX handles CREATE UNIQUE INDEX, refuses START TRANSACTION;, and skips already-CONCURRENTLY
	startTxSQL := "START TRANSACTION;\nCREATE INDEX idx_tx ON users (email);\nCOMMIT;\n"
	if ed := buildInsertSQLConcurrentlyEdit("migrations/004.sql", startTxSQL, 2); ed != nil {
		t.Fatalf("SQL_LOCKING_INDEX must refuse CONCURRENTLY inside START TRANSACTION: %+v", ed)
	}
	uniqSQL := "CREATE UNIQUE INDEX idx_u ON users (email);\n"
	if ed := buildInsertSQLConcurrentlyEdit("migrations/005.sql", uniqSQL, 1); ed == nil || uniqSQL[:ed.StartByte]+ed.Replacement+uniqSQL[ed.EndByte:] != "CREATE UNIQUE INDEX CONCURRENTLY idx_u ON users (email);\n" {
		t.Fatalf("SQL_LOCKING_INDEX failed on CREATE UNIQUE INDEX: %+v", ed)
	}
	// Safety check: SNAPSHOT_AUTO_UPDATE_FLAG strips ONLY the snapshot flag and refuses non-snapshot deletions / .git paths!
	dockerLine := "run: docker compose run -u root app vitest --updateSnapshot\n"
	snapEd := buildRemoveSnapshotUpdateFlagEdit(".github/workflows/ci.yml", dockerLine, 1)
	if snapEd == nil {
		t.Fatal("expected snapshot flag edit on docker + vitest --updateSnapshot")
	}
	patchedDocker := dockerLine[:snapEd.StartByte] + dockerLine[snapEd.EndByte:]
	if patchedDocker != "run: docker compose run -u root app vitest\n" {
		t.Fatalf("expected docker `-u root` preserved and `--updateSnapshot` stripped, got %q", patchedDocker)
	}
	fooLine := "run: foo-u bar --updateSnapshot\n"
	fooEd := buildRemoveSnapshotUpdateFlagEdit(".github/workflows/ci.yml", fooLine, 1)
	if fooEd == nil || fooLine[:fooEd.StartByte]+fooLine[fooEd.EndByte:] != "run: foo-u bar\n" {
		t.Fatalf("must not corrupt `foo-u`, got ed=%+v", fooEd)
	}
	eqLine := `"test": "vitest --update-snapshots=true"` + "\n"
	if eqEd := buildRemoveSnapshotUpdateFlagEdit("package.json", eqLine, 1); eqEd != nil {
		t.Fatalf("must not partially corrupt `--update-snapshots=true`, got %+v", eqEd)
	}
	// Verify ApplyFixes rejects arbitrary deletions masquerading as SNAPSHOT_AUTO_UPDATE_FLAG and rejects .git/config
	secDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(secDir, "package.json"), []byte("{\"name\":\"app\"}\n"), 0o644)
	_ = os.MkdirAll(filepath.Join(secDir, ".git"), 0o755)
	_ = os.WriteFile(filepath.Join(secDir, ".git", "config"), []byte("[core]\n"), 0o644)
	badRes, err := ApplyFixes([]model.Finding{
		{RuleID: "SNAPSHOT_AUTO_UPDATE_FLAG", File: "package.json", Fix: &model.TextEdit{File: "package.json", StartByte: 1, EndByte: 13, Replacement: "", RuleID: "SNAPSHOT_AUTO_UPDATE_FLAG"}},
		{RuleID: "SNAPSHOT_AUTO_UPDATE_FLAG", File: ".git/config", Fix: &model.TextEdit{File: ".git/config", StartByte: 0, EndByte: 6, Replacement: "", RuleID: "SNAPSHOT_AUTO_UPDATE_FLAG"}},
	}, AutoFixOptions{RepoRoot: secDir, Parser: parser})
	if err != nil {
		t.Fatal(err)
	}
	if badRes.AppliedEdits != 0 || badRes.SkippedEdits != 2 {
		t.Fatalf("expected ApplyFixes to block forged SNAPSHOT_AUTO_UPDATE_FLAG edits, got %+v", badRes)
	}
}

func TestWave3D_CSharpTaintSanitizersAndPropertyNoFP(t *testing.T) {
	cases := []struct {
		name string
		src  string
	}{
		{
			name: "int_parse",
			src:  "public class Repo { public void Get(HttpContext ctx) { var id = int.Parse(ctx.Request.Query[\"id\"]); new SqlCommand(\"SELECT * FROM Users WHERE Id=\" + id); } }\n",
		},
		{
			name: "guid_parse",
			src:  "public class Repo { public void Get(HttpContext ctx) { var id = Guid.Parse(ctx.Request.Query[\"id\"]); new SqlCommand(\"SELECT * FROM Users WHERE Id=\" + id); } }\n",
		},
		{
			name: "convert_to_int32",
			src:  "public class Repo { public void Get(HttpContext ctx) { var id = Convert.ToInt32(ctx.Request.Query[\"id\"]); new SqlCommand(\"SELECT * FROM Users WHERE Id=\" + id); } }\n",
		},
		{
			name: "numeric_cast",
			src:  "public class Repo { public void Get(HttpContext ctx) { var id = (int)ctx.Request.Query[\"id\"]; new SqlCommand(\"SELECT * FROM Users WHERE Id=\" + id); } }\n",
		},
		{
			name: "path_get_filename",
			src:  "public class Repo { public void Get(HttpContext ctx) { var id = Path.GetFileName(ctx.Request.Query[\"id\"]); new SqlCommand(\"SELECT * FROM Users WHERE Id=\" + id); } }\n",
		},
		{
			name: "unrelated_property_access_cfg_id",
			src:  "public class Repo { public void Get(HttpContext ctx, Cfg cfg) { var id = ctx.Request.Query[\"id\"]; new SqlCommand(\"SELECT * FROM Users WHERE Id=\" + cfg.id); } }\n",
		},
		{
			name: "parameterized_sql",
			src:  "public class Repo { public void Get(HttpContext ctx) { var id = ctx.Request.Query[\"id\"]; new SqlCommand(\"SELECT * FROM Users WHERE Id=@id\"); } }\n",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fs := CheckIntrafileTaint("Services/SafeRepo.cs", nil, []byte(tc.src))
			if len(fs) != 0 {
				t.Fatalf("%s: expected 0 taint FPs, got %+v", tc.name, fs)
			}
		})
	}
}
