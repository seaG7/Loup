package verify

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/model"
)

func initWave2TestRepo(t *testing.T, files map[string]string) *gitrepo.Repo {
	t.Helper()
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
	runGit("init")
	for rel, content := range files {
		full := filepath.Join(dir, filepath.FromSlash(rel))
		_ = os.MkdirAll(filepath.Dir(full), 0o755)
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	runGit("add", ".")
	runGit("commit", "-m", "init")
	repo, err := gitrepo.Open(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	return repo
}

func TestWave2C_BuiltinTaintDefaultOffOptInOnAndSASTSuppression(t *testing.T) {
	baseGo := "package api\nimport (\n\t\"database/sql\"\n\t\"net/http\"\n)\nfunc Handler(db *sql.DB, r *http.Request) {\n\t_ = db\n\t_ = r\n}\n"
	vulnGo := "package api\nimport (\n\t\"database/sql\"\n\t\"net/http\"\n\t\"os\"\n)\nfunc Handler(db *sql.DB, r *http.Request) {\n\tid := r.FormValue(\"id\")\n\t_, _ = db.Query(\"SELECT * FROM \" + os.Getenv(\"TBL\") + \" WHERE id=\" + id)\n}\n"

	repo := initWave2TestRepo(t, map[string]string{
		"go.mod":     "module example.com/taint\n\ngo 1.24\n",
		"api/api.go": baseGo,
	})
	if err := os.WriteFile(filepath.Join(repo.TopLevel, "api/api.go"), []byte(vulnGo), 0o644); err != nil {
		t.Fatal(err)
	}
	changes := []gitrepo.FileChange{{Path: "api/api.go", Kind: gitrepo.ChangeModified}}
	parser := astcore.NewParser()

	hasTaint := func(rep *Report) bool {
		for _, f := range rep.Findings {
			if f.RuleID == "TAINT_SQL_OR_CMD_INJECTION" {
				return true
			}
		}
		return false
	}

	// 1. Default BuiltinTaint=false -> 0 taint findings
	cfgOff := config.Default()
	repOff, err := Run(t.Context(), repo, parser, changes, Options{
		BaseRef: "HEAD", Stage: string(StagePR), Config: cfgOff, TrustedPolicyLoaded: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if hasTaint(repOff) {
		t.Fatalf("expected 0 TAINT_SQL_OR_CMD_INJECTION when BuiltinTaint=false, got %+v", repOff.Findings)
	}

	// 2. Opt-in BuiltinTaint=true -> catches HTTP injection even when concatenated with os.Getenv!
	cfgOn := config.Default()
	cfgOn.Verify.BuiltinTaint = true
	repOn, err := Run(t.Context(), repo, parser, changes, Options{
		BaseRef: "HEAD", Stage: string(StagePR), Config: cfgOn, TrustedPolicyLoaded: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !hasTaint(repOn) {
		t.Fatalf("expected TAINT_SQL_OR_CMD_INJECTION when BuiltinTaint=true, got %+v", repOn.Findings)
	}

	// 3. Configured SAST adapter that did NOT execute must NOT suppress BuiltinTaint
	cfgOptSAST := cfgOn
	cfgOptSAST.Adapters = []config.AdapterSpec{{Name: "semgrep", Domain: "sast", Optional: false}}
	repOpt, err := Run(t.Context(), repo, parser, changes, Options{
		BaseRef: "HEAD", Stage: string(StagePR), Config: cfgOptSAST, TrustedPolicyLoaded: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !hasTaint(repOpt) {
		t.Fatalf("unexecuted SAST adapter must NOT suppress BuiltinTaint")
	}

	// 4. Executed SAST adapter (populated SupersededRules covering api/**) suppresses BuiltinTaint
	repSup, err := Run(t.Context(), repo, parser, changes, Options{
		BaseRef:             "HEAD",
		Stage:               string(StagePR),
		Config:              cfgOn,
		SupersededRules:     map[string][]string{"TAINT_SQL_OR_CMD_INJECTION": {"api/**"}},
		TrustedPolicyLoaded: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if hasTaint(repSup) {
		t.Fatalf("executed SAST adapter covering api/** should suppress BuiltinTaint, got %+v", repSup.Findings)
	}

	// 5. Tampering check: disabling builtin_taint in loup.toml during a code commit triggers RULE_TAMPERING_IN_CODE_COMMIT
	baseTOML := []byte("[verify]\nbuiltin_taint = true\n")
	headTOML := []byte("[verify]\nbuiltin_taint = false\n")
	tamp := CheckRuleTamperingWithTOML([]string{"loup.toml", "api/api.go"}, baseTOML, headTOML)
	if len(tamp) == 0 || tamp[0].RuleID != "RULE_TAMPERING_IN_CODE_COMMIT" {
		t.Fatalf("expected RULE_TAMPERING_IN_CODE_COMMIT when toggling builtin_taint with code edit, got %+v", tamp)
	}
}

func TestWave2C_AridNodePruningGoAndCST(t *testing.T) {
	// Go: logging/fmt.Errorf/debug-only if are skipped; fmt.Sprintf, else branch, and debugEndpointEnabled are NOT skipped!
	baseGo := "package calc\nimport (\n\t\"fmt\"\n\t\"log\"\n)\nfunc Eval(n int, debug, debugEndpointEnabled bool) int { return n }\n"
	headGo := `package calc
import (
	"fmt"
	"log"
)
func Eval(n int, debug, debugEndpointEnabled bool) int {
	log.Println(n > 0)
	_ = fmt.Errorf("bad %v", n == 0)
	if debug {
		_ = n > 1
	}
	if debug {
		_ = n > 2
	} else {
		if n > 10 {
			return 1
		}
	}
	if debugEndpointEnabled {
		if n > 20 {
			return 2
		}
	}
	_ = fmt.Sprintf("k:%v", n > 30)
	return n
}
`
	muts := GenerateASTDiffMutants("calc/calc.go", []byte(baseGo), []byte(headGo), 20)
	mutLines := make(map[int]bool)
	for _, m := range muts {
		mutLines[m.Line] = true
	}
	if mutLines[7] || mutLines[8] || mutLines[10] {
		t.Errorf("expected arid lines (7 log, 8 fmt.Errorf, 10 debug-only if) to be skipped, got lines %v", mutLines)
	}
	if !mutLines[15] {
		t.Errorf("expected production else branch line 15 (`n > 10`) NOT to be pruned, got lines %v", mutLines)
	}
	if !mutLines[20] {
		t.Errorf("expected security-relevant `debugEndpointEnabled` branch line 20 (`n > 20`) NOT to be pruned, got lines %v", mutLines)
	}
	if !mutLines[24] {
		t.Errorf("expected domain logic inside `fmt.Sprintf` line 24 (`n > 30`) NOT to be pruned, got lines %v", mutLines)
	}

	// TS CST: multi-line logger.info(\n x > 0\n) and plain `if (debug)` MUST be pruned,
	// while negated `if (!cfg.debug)` and compound `if (isAdmin || cfg.debug)` MUST NOT be pruned!
	baseTS := "export function run(x: number, debug: boolean, isAdmin: boolean, cfg: any) {\n  logger.info(\n    'ok'\n  );\n  return x;\n}\n"
	headTS := "export function run(x: number, debug: boolean, isAdmin: boolean, cfg: any) {\n  logger.info(\n    x > 0\n  );\n  if (debug) {\n    const a = x > 5;\n  }\n  if (!cfg.debug) {\n    if (x > 10) return 1;\n  }\n  if (isAdmin || cfg.debug) {\n    if (x > 20) return 2;\n  }\n  return x;\n}\n"
	tsMuts := GenerateASTDiffMutants("web/run.ts", []byte(baseTS), []byte(headTS), 20)
	tsLines := make(map[int]bool)
	for _, m := range tsMuts {
		tsLines[m.Line] = true
	}
	if tsLines[3] || tsLines[6] {
		t.Errorf("expected multi-line logger.info (line 3) and debug-only if (line 6) to be pruned in TS CST, got %v", tsLines)
	}
	if !tsLines[9] || !tsLines[12] {
		t.Errorf("expected negated !cfg.debug (line 9) and compound isAdmin || cfg.debug (line 12) NOT to be pruned, got %v", tsLines)
	}

	// Rust CST: println!(x > 0) is macro_invocation and MUST be pruned!
	baseRS := "pub fn run(x: i32) -> i32 {\n    x\n}\n"
	headRS := "pub fn run(x: i32) -> i32 {\n    println!(\"{}\", x > 0);\n    if x > 10 { return 1; }\n    x\n}\n"
	rsMuts := GenerateASTDiffMutants("src/lib.rs", []byte(baseRS), []byte(headRS), 20)
	rsLines := make(map[int]bool)
	for _, m := range rsMuts {
		rsLines[m.Line] = true
	}
	if rsLines[2] {
		t.Errorf("expected Rust println! macro_invocation (line 2) to be pruned, got %v", rsLines)
	}
	if !rsLines[3] {
		t.Errorf("expected Rust production condition (line 3) to be mutated, got %v", rsLines)
	}
}

func TestWave2C_PlaceholderPersonaExemptionAndUIOptInGate(t *testing.T) {
	// 1. Placeholder persona: fires on prod literal; 0 FP on comments, trailing comments, examples/, OpenAPI example:, slop_code.go
	added := map[string]map[int]string{
		"app/user.go":       {5: `const defaultName = "Sarah Chen"`},
		"app/comment.go":    {3: `// e.g. "Jane Doe" for illustration`},
		"app/trailing.go":   {4: `name := u.Name // e.g. "Jane Doe"`},
		"api/openapi.yaml":  {9: `example: Acme Corp`},
		"examples/demo.go":  {2: `const org = "Acme Corp"`},
		"verify/slop_x.go":  {4: `"sarah chen", "jane doe"`},
		"app/user_test.go":  {8: `name := "Sarah Chen"`},
	}
	findings := CheckCodeSlop(nil, nil, added, nil, false)
	if len(findings) != 1 || findings[0].RuleID != "PLACEHOLDER_PERSONA_IN_PROD" || findings[0].File != "app/user.go" {
		t.Fatalf("expected exactly 1 PLACEHOLDER_PERSONA_IN_PROD in app/user.go, got %+v", findings)
	}

	// 2. Plain architecture DESIGN.md (no YAML design frontmatter) MUST NOT opt into CheckUIMechanics/CheckDesignTokenDrift!
	baseTSX := "export function Btn() { return <button>Hi</button>; }\n"
	badTSX := "export function Btn() { return <button className=\"outline-none bg-[#2563eb]\">Hi</button>; }\n"
	repo := initWave2TestRepo(t, map[string]string{
		"DESIGN.md":    "# Architecture Design\n\nThis backend uses PostgreSQL.\n",
		"web/Btn.tsx":  baseTSX,
	})
	if err := os.WriteFile(filepath.Join(repo.TopLevel, "web/Btn.tsx"), []byte(badTSX), 0o644); err != nil {
		t.Fatal(err)
	}
	changes := []gitrepo.FileChange{{Path: "web/Btn.tsx", Kind: gitrepo.ChangeModified}}
	parser := astcore.NewParser()
	repOff, err := Run(t.Context(), repo, parser, changes, Options{
		BaseRef: "HEAD", Stage: string(StagePR), Config: config.Default(), TrustedPolicyLoaded: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range repOff.Findings {
		if f.RuleID == "FOCUS_OUTLINE_REMOVED" || f.RuleID == "RAW_COLOR_BYPASS" {
			t.Fatalf("plain architecture DESIGN.md falsely enabled UI check %s: %+v", f.RuleID, f)
		}
	}

	// 3. Opt-in via YAML frontmatter DESIGN.md activates UI mechanics & token drift checks
	repoOpt := initWave2TestRepo(t, map[string]string{
		"DESIGN.md":   "---\nstrict_tokens: true\ncolors:\n  - bg-primary\n---\n# Design System\n",
		"web/Btn.tsx": baseTSX,
	})
	if err := os.WriteFile(filepath.Join(repoOpt.TopLevel, "web/Btn.tsx"), []byte(badTSX), 0o644); err != nil {
		t.Fatal(err)
	}
	repOn, err := Run(t.Context(), repoOpt, parser, changes, Options{
		BaseRef: "HEAD", Stage: string(StagePR), Config: config.Default(), TrustedPolicyLoaded: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	foundUI := false
	for _, f := range repOn.Findings {
		if f.RuleID == "FOCUS_OUTLINE_REMOVED" || f.RuleID == "RAW_COLOR_BYPASS" {
			foundUI = true
			break
		}
	}
	if !foundUI {
		t.Fatalf("expected opt-in YAML DESIGN.md to enable UI checks, got %+v", repOn.Findings)
	}
}

func TestWave2D_ApplyDemotedAdvisoriesNeverSuppressesBlockers(t *testing.T) {
	in := []model.Finding{
		{RuleID: "NOISY_ADVISORY", Severity: model.SevAdvisory, File: "a.go", Line: 1},
		{RuleID: "KEEP_ADVISORY", Severity: model.SevAdvisory, File: "a.go", Line: 2},
		{RuleID: "RAW_SECRET_IN_CODE", Severity: model.SevBlocker, HardBlocker: true, File: "a.go", Line: 3},
		{RuleID: "TEST_DELETED", Severity: model.SevBlocker, File: "a.go", Line: 4},
		{RuleID: "NOISY_ADVISORY", Severity: model.SevBlocker, File: "a.go", Line: 5},
		{RuleID: "PROD_STUB_PLACEHOLDER", Severity: model.SevAdvisory, File: "a.go", Line: 6}, // workflow-hygiene blocker even if advisory!
	}
	demoted := []string{"NOISY_ADVISORY", "RAW_SECRET_IN_CODE", "TEST_DELETED", "PROD_STUB_PLACEHOLDER"}
	out, _ := applyDemotedAdvisories(nil, false, demoted, in)
	if len(out) != 5 {
		t.Fatalf("expected ONLY the SevAdvisory NOISY_ADVISORY to be suppressed (5 remaining), got %d: %+v", len(out), out)
	}
	for _, f := range out {
		if f.RuleID == "NOISY_ADVISORY" && f.Severity == model.SevAdvisory {
			t.Fatalf("demoted advisory was not suppressed: %+v", f)
		}
	}
}
