package verify

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
)

func TestV2FrontierSlopAndRustUnwrap(t *testing.T) {
	// 1. TS console + fallback return -> BROAD_ERROR_SWALLOW_FALLBACK (AdvisoryOnly: true)
	tsBad := []byte("export function load() {\n  try {\n    return fetchData();\n  } catch (e) {\n    console.error(e);\n    return null;\n  }\n}\n")
	fs := CheckSilentFallbacks("src/load.ts", nil, tsBad)
	if len(fs) != 1 || fs[0].RuleID != "BROAD_ERROR_SWALLOW_FALLBACK" || !fs[0].AdvisoryOnly {
		t.Fatalf("expected 1 AdvisoryOnly BROAD_ERROR_SWALLOW_FALLBACK for TS, got: %+v", fs)
	}
	// TS catch with rethrow -> 0 findings
	tsGood := []byte("export function load() {\n  try {\n    return fetchData();\n  } catch (e) {\n    console.error(e);\n    throw e;\n  }\n}\n")
	if fs := CheckSilentFallbacks("src/load.ts", nil, tsGood); len(fs) != 0 {
		t.Fatalf("TS catch with rethrow should not trigger: %+v", fs)
	}

	// 2. Go high-risk `_ = db.Exec(...)` vs benign `_ = json.Unmarshal(...)`
	goBad := []byte("package store\nfunc Save() {\n\t_ = db.Exec(\"DELETE FROM t WHERE id = 1\")\n}\n")
	fs = CheckSilentFallbacks("internal/store/save.go", nil, goBad)
	if len(fs) != 1 || fs[0].RuleID != "BROAD_ERROR_SWALLOW_FALLBACK" || !fs[0].AdvisoryOnly {
		t.Fatalf("expected BROAD_ERROR_SWALLOW_FALLBACK on `_ = db.Exec`, got: %+v", fs)
	}
	goBenign := []byte("package store\nfunc Parse(b []byte) {\n\t_ = json.Unmarshal(b, &v)\n}\n")
	if fs := CheckSilentFallbacks("internal/store/parse.go", nil, goBenign); len(fs) != 0 {
		t.Fatalf("benign `_ = json.Unmarshal` must not trigger: %+v", fs)
	}

	// 3. Python bare except returning None
	pyBad := []byte("def fetch():\n    try:\n        return call()\n    except Exception as e:\n        print(e)\n        return None\n")
	fs = CheckSilentFallbacks("app/client.py", nil, pyBad)
	if len(fs) != 1 || fs[0].RuleID != "BROAD_ERROR_SWALLOW_FALLBACK" || !fs[0].AdvisoryOnly {
		t.Fatalf("expected BROAD_ERROR_SWALLOW_FALLBACK on Python broad except, got: %+v", fs)
	}

	// 4. Rust `.unwrap()` in prod vs exempt contexts (lock, LazyLock, main.rs, #[cfg(test)])
	rsBad := []byte("pub fn parse_port(s: &str) -> u16 {\n    s.parse::<u16>().unwrap()\n}\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn t() { let _ = \"1\".parse::<u16>().unwrap(); }\n}\n")
	fs = CheckSilentFallbacks("src/config.rs", nil, rsBad)
	if len(fs) != 1 || fs[0].RuleID != "RUST_UNWRAP_IN_PROD" || !fs[0].AdvisoryOnly || fs[0].Line != 2 {
		t.Fatalf("expected 1 AdvisoryOnly RUST_UNWRAP_IN_PROD on line 2 (skipping #[cfg(test)]), got: %+v", fs)
	}
	rsExempt := []byte("static RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(\"a\").unwrap());\npub fn lock_it(m: &Mutex<i32>) { let _g = m.lock().unwrap(); }\n")
	if fs := CheckSilentFallbacks("src/sync.rs", nil, rsExempt); len(fs) != 0 {
		t.Fatalf("exempt Rust LazyLock / .lock().unwrap() must not trigger: %+v", fs)
	}
	if fs := CheckSilentFallbacks("src/main.rs", nil, rsBad); len(fs) != 0 {
		t.Fatalf("src/main.rs must be exempt from RUST_UNWRAP_IN_PROD: %+v", fs)
	}
}

func TestV2OrphanedInternalExportAndCommentMasking(t *testing.T) {
	dir := t.TempDir()
	mustWrite := func(rel, body string) {
		t.Helper()
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite("go.mod", "module example.com/app\n\ngo 1.24\n")
	aSrc := `package foo

// TODO: remove unusedHelper soon
func unusedHelper(x int) int {
	a := x + 1
	b := a * 2
	c := b - 3
	return c
}

func DeadInternalExport(x int) int {
	a := x + 1
	b := a * 2
	c := b - 3
	return c
}

func UsedInternalExport(x int) int {
	a := x + 1
	b := a * 2
	c := b - 3
	return c
}
`
	bSrc := `package bar

import "example.com/app/internal/foo"

func Run() int {
	return foo.UsedInternalExport(1)
}
`
	mustWrite("internal/foo/a.go", aSrc)
	mustWrite("internal/bar/b.go", bSrc)

	p := astcore.NewParser()
	fa, _ := p.ParseFile("internal/foo/a.go", []byte(aSrc))
	fb, _ := p.ParseFile("internal/bar/b.go", []byte(bSrc))
	allFiles := []*astcore.FileFacts{fa, fb}
	g := graph.Build(dir, allFiles)

	fs := CheckAlgorithmicReviewV2(dir, []FilePair{{Path: "internal/foo/a.go", Base: nil, Head: fa}}, allFiles, g)
	foundPriv := false
	foundDeadExp := false
	foundUsedExp := false
	for _, f := range fs {
		if f.RuleID == "ORPHANED_NEW_SYMBOL" && f.File == "internal/foo/a.go" {
			foundPriv = true
		}
		if f.RuleID == "ORPHANED_EXPORT_INTERNAL" {
			if !f.AdvisoryOnly {
				t.Fatalf("ORPHANED_EXPORT_INTERNAL must be AdvisoryOnly: %+v", f)
			}
			if containsWholeWord(f.Message, "DeadInternalExport") {
				foundDeadExp = true
			}
			if containsWholeWord(f.Message, "UsedInternalExport") {
				foundUsedExp = true
			}
		}
	}
	if !foundPriv {
		t.Fatalf("comment mention `// TODO: remove unusedHelper` masked ORPHANED_NEW_SYMBOL! findings=%+v", fs)
	}
	if !foundDeadExp {
		t.Fatalf("expected ORPHANED_EXPORT_INTERNAL for DeadInternalExport, findings=%+v", fs)
	}
	if foundUsedExp {
		t.Fatalf("UsedInternalExport is called by direct dependent internal/bar/b.go and must NOT trigger: %+v", fs)
	}
}

func TestV2PrivateRegistryParsing(t *testing.T) {
	var npm PrivateRegistryConfig
	mergeNPMRC(&npm, []byte("# comment\n@corp:registry = \"https://npm.corp.internal/\"\nregistry = \"https://registry.npmjs.org/\"\n"))
	if !npm.skipsPackage("npm", "@corp/ui") {
		t.Fatal("expected @corp/ui to be skipped by scoped registry")
	}
	if npm.skipsPackage("npm", "lodash") {
		t.Fatal("expected lodash NOT to be skipped when quoted global registry is default registry.npmjs.org")
	}

	var cargoNoReplace PrivateRegistryConfig
	mergeCargoConfig(&cargoNoReplace, []byte("[registries.corp]\nindex = \"sparse+https://cargo.corp.internal/\"\n"))
	if cargoNoReplace.CargoReplaceCratesIO {
		t.Fatal("unrelated [registries.corp] must NOT disable crates.io checks")
	}
	var cargoReplace PrivateRegistryConfig
	mergeCargoConfig(&cargoReplace, []byte("[source.crates-io]\nreplace-with = \"vendored-sources\"\n"))
	if !cargoReplace.CargoReplaceCratesIO {
		t.Fatal("expected [source.crates-io] replace-with to skip public crates.io probes")
	}
}

func TestV2SQLTruncateDeleteUpdateAndPostgresLock(t *testing.T) {
	sqlSrc := []byte(`
TRUNCATE TABLE sessions;
DELETE FROM audit_logs;
UPDATE accounts SET active = false;
DELETE FROM audit_logs WHERE id = 1;
ALTER TABLE users ALTER COLUMN age TYPE bigint;
ALTER TABLE users ADD CONSTRAINT chk_age CHECK (age >= 0);
`)
	fs := CheckSQLMigrationSafety("migrations/020_danger.sql", nil, sqlSrc, "postgres", true)
	rulesSeen := make(map[string]int)
	for _, f := range fs {
		rulesSeen[f.RuleID]++
		if f.RuleID == "SQL_LOCKING_INDEX" && (!f.AdvisoryOnly || f.Severity != model.SevAdvisory) {
			t.Fatalf("Postgres locking ALTER must be AdvisoryOnly: %+v", f)
		}
	}
	if rulesSeen["SQL_DESTRUCTIVE_DROP"] != 3 {
		t.Fatalf("expected 3 SQL_DESTRUCTIVE_DROP (TRUNCATE + unbounded DELETE + unbounded UPDATE, NOT bounded DELETE), got %d: %+v", rulesSeen["SQL_DESTRUCTIVE_DROP"], fs)
	}
	if rulesSeen["SQL_LOCKING_INDEX"] != 2 {
		t.Fatalf("expected 2 Postgres SQL_LOCKING_INDEX advisories (ALTER TYPE + CHECK without NOT VALID), got %d: %+v", rulesSeen["SQL_LOCKING_INDEX"], fs)
	}
}

func TestV2OpenAPIMethodMatching(t *testing.T) {
	oas := []byte("openapi: 3.0.0\npaths:\n  /api/users:\n    get:\n      summary: list\n  /api/items:\n    $ref: './items.yaml'\n")
	paths, methods, hasRef := extractOpenAPIRoutes(oas)
	if !paths["/api/users"] || !methods["/api/users"]["GET"] || methods["/api/users"]["POST"] {
		t.Fatalf("unexpected OpenAPI method map: paths=%v methods=%v", paths, methods)
	}
	if !hasRef["/api/items"] {
		t.Fatalf("expected $ref detection on /api/items: %v", hasRef)
	}
}

func TestV2DeletedExportedTypesAndGoTestCallers(t *testing.T) {
	dir := t.TempDir()
	mustWrite := func(rel, body string) {
		t.Helper()
		full := filepath.Join(dir, filepath.FromSlash(rel))
		_ = os.MkdirAll(filepath.Dir(full), 0o755)
		_ = os.WriteFile(full, []byte(body), 0o644)
	}
	mustWrite("go.mod", "module example.com/app\n\ngo 1.24\n")
	baseA := "package foo\ntype OldConfig struct { Port int }\nfunc OldFunc(x int) int { return x }\n"
	headA := "package foo\ntype NewConfig struct { Port int }\nfunc NewFunc(x int) int { return x }\n"
	callerB := "package bar\nimport \"example.com/app/internal/foo\"\nfunc Init(c foo.OldConfig) int { return c.Port }\n"
	samePkgTest := "package foo\nimport \"testing\"\nfunc TestSame(t *testing.T) { _ = OldFunc(1) }\n"
	extPkgTest := "package foo_test\nimport \"testing\"\nfunc TestExt(t *testing.T) { _ = OldFunc(1) }\n"

	mustWrite("internal/foo/a.go", headA)
	mustWrite("internal/bar/b.go", callerB)
	mustWrite("internal/foo/a_test.go", samePkgTest)
	mustWrite("internal/foo/ext_test.go", extPkgTest)

	p := astcore.NewParser()
	bA, _ := p.ParseFile("internal/foo/a.go", []byte(baseA))
	hA, _ := p.ParseFile("internal/foo/a.go", []byte(headA))
	hB, _ := p.ParseFile("internal/bar/b.go", []byte(callerB))
	hSameT, _ := p.ParseFile("internal/foo/a_test.go", []byte(samePkgTest))
	hExtT, _ := p.ParseFile("internal/foo/ext_test.go", []byte(extPkgTest))

	allFiles := []*astcore.FileFacts{hA, hB, hSameT, hExtT}
	g := graph.Build(dir, allFiles)
	fs := CheckAlgorithmicReviewV2AtRef(context.Background(), nil, dir, "", []FilePair{{Path: "internal/foo/a.go", Base: bA, Head: hA}}, allFiles, g)

	foundBrokenType := false
	foundSameTest := false
	foundExtTestFP := false
	for _, f := range fs {
		if f.RuleID == "PARTIAL_REFACTOR_BROKEN_TYPE" && f.File == "internal/bar/b.go" && f.AdvisoryOnly {
			foundBrokenType = true
		}
		if f.RuleID == "PARTIAL_REFACTOR_BROKEN_CALLER" && f.File == "internal/foo/a_test.go" {
			foundSameTest = true
		}
		if f.RuleID == "PARTIAL_REFACTOR_BROKEN_CALLER" && f.File == "internal/foo/ext_test.go" {
			foundExtTestFP = true
		}
	}
	if !foundBrokenType {
		t.Fatalf("expected AdvisoryOnly PARTIAL_REFACTOR_BROKEN_TYPE in internal/bar/b.go, got: %+v", fs)
	}
	if !foundSameTest {
		t.Fatalf("expected PARTIAL_REFACTOR_BROKEN_CALLER in same-pkg internal/foo/a_test.go, got: %+v", fs)
	}
	if foundExtTestFP {
		t.Fatalf("external `package foo_test` must NOT false-positive on unqualified same-dir call: %+v", fs)
	}
}

func TestV2MutateRoundRobinAndSafeRelational(t *testing.T) {
	src := []byte("package a\nfunc Check(x int, ch chan int) bool {\n\tch <- x\n\treturn x < 10\n}\n")
	muts := GenerateASTDiffMutants("a.go", nil, src, 8)
	if len(muts) != 1 || muts[0].Line != 4 || muts[0].Description != "< -> <=" {
		t.Fatalf("expected single safe `< -> <=` mutant on line 4 (skipping `ch <- x`), got: %+v", muts)
	}
	rr := selectMutantsRoundRobin([][]Mutant{
		{{File: "a.go", Line: 1}, {File: "a.go", Line: 2}},
		{{File: "b.go", Line: 1}, {File: "b.go", Line: 2}},
	}, 3)
	if len(rr) != 3 || rr[0].File != "a.go" || rr[1].File != "b.go" || rr[2].File != "a.go" {
		t.Fatalf("expected round-robin [a, b, a], got: %+v", rr)
	}
}
