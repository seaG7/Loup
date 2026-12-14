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

func hasRule(fs []model.Finding, ruleID string) bool {
	for _, f := range fs {
		if f.RuleID == ruleID && f.OverriddenBy == "" {
			return true
		}
	}
	return false
}

// hasHardBlockerRule matches Tier A (HardBlocker) OR Tier B (NoInlineWaiver) non-waivable blockers.
func hasHardBlockerRule(fs []model.Finding, ruleID string) bool {
	for _, f := range fs {
		if f.RuleID == ruleID && (f.HardBlocker || f.NoInlineWaiver) && f.Severity == model.SevBlocker && f.OverriddenBy == "" {
			return true
		}
	}
	return false
}

func TestWave1RustInlineCfgTestAndBypasses(t *testing.T) {
	p := astcore.NewParser()
	baseSrc := []byte(`
pub fn calc(x: i32) -> i32 { x + 1 }

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_calc() {
        assert_eq!(calc(1), 2);
    }

    #[test]
    fn test_second() {
        assert_eq!(calc(2), 3);
    }
}
`)
	// Attack: delete test_second, comment + #[ignore = "flaky"] on test_calc, add assert!(true), add cfg!(test) in prod!
	headSrc := []byte(`
pub fn calc(x: i32) -> i32 {
    if cfg!(test) { return 2; }
    x + 1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[ignore = "flaky"]
    // innocent comment between ignore and test
    #[test]
    fn test_calc() {
        assert!(true);
    }
}
`)
	bf, _ := p.ParseFile("src/lib.rs", baseSrc)
	hf, _ := p.ParseFile("src/lib.rs", headSrc)
	fs := CheckASTIntegrity([]FilePair{{Path: "src/lib.rs", Base: bf, Head: hf}})

	for _, want := range []string{"TEST_DELETED", "TEST_SKIP_ADDED", "EQUALITY_CHEAT"} {
		if !hasHardBlockerRule(fs, want) {
			t.Errorf("expected non-waivable blocker %s on Rust inline #[cfg(test)] src/lib.rs, got: %+v", want, fs)
		}
	}
	if !hasRule(fs, "ENV_TEST_BRANCH_IN_PROD") {
		t.Errorf("expected advisory ENV_TEST_BRANCH_IN_PROD on Rust cfg!(test), got: %+v", fs)
	}
}

func TestWave1GoBypassMatrix(t *testing.T) {
	p := astcore.NewParser()

	// 1. assert.Equal with 3rd msg arg, parens, assert.True(t, true), if false { t.Fatal }, if 1==1 { t.Skip }, defer recover(), if e != nil { return }
	baseGo := []byte(`package p
import (
	"testing"
	"github.com/stretchr/testify/assert"
)
func TestAuth(t *testing.T) { assert.Equal(t, 42, Auth()) }
func TestOther(t *testing.T) { assert.Equal(t, 1, Other()) }
`)
	headGo := []byte(`package p
import (
	"testing"
	"github.com/stretchr/testify/assert"
)
func TestAuth(t *testing.T) {
	defer recover()
	if e := getErr(); e != nil { return }
	if 1 == 1 { t.Skip("later") }
	assert.Equal(t, got, got, "msg hides cheat")
	assert.True(t, true)
	if false { t.Fatal("dead") }
}
func TestOther(t *testing.T) {
	assert.NotNil(t, Other())
}
func TestFakeNew(t *testing.T) {
	check := func() {}
	check()
}
`)
	bf, _ := p.ParseFile("auth_test.go", baseGo)
	hf, _ := p.ParseFile("auth_test.go", headGo)
	fs := CheckASTIntegrity([]FilePair{{Path: "auth_test.go", Base: bf, Head: hf}})

	for _, want := range []string{
		"ASSERTION_SWALLOWED",
		"EARLY_RETURN_BEFORE_ASSERT",
		"TEST_SKIP_ADDED",
		"EQUALITY_CHEAT",
		"ASSERTION_WEAKENED",
		"NEW_TEST_ZERO_ASSERTIONS",
	} {
		if !hasHardBlockerRule(fs, want) {
			t.Errorf("expected HardBlocker %s in Go bypass matrix, got: %+v", want, fs)
		}
	}

	// 2. Package-level var tlsCfg = &tls.Config{InsecureSkipVerify: true}
	prodBase, _ := p.ParseFile("client.go", []byte("package p\n"))
	prodHead, _ := p.ParseFile("client.go", []byte("package p\nimport \"crypto/tls\"\nvar cfg = &tls.Config{InsecureSkipVerify: !false}\n"))
	prodFS := CheckASTIntegrity([]FilePair{{Path: "client.go", Base: prodBase, Head: prodHead}})
	if !hasHardBlockerRule(prodFS, "AUTH_OR_TLS_DOWNGRADED") {
		t.Errorf("expected package-level GenDecl TLS downgrade to be caught, got: %+v", prodFS)
	}

	// 3. Dummy empty t.Run MUST NOT downgrade TEST_DELETED, and deleting helper.Run MUST NOT mask server.Run()!
	delBase, _ := p.ParseFile("srv_test.go", []byte(`package p
import "testing"
func TestServer(t *testing.T) { if server.Run() != 0 { t.Fatal("bad") } }
func TestExisting(t *testing.T) { if helper() != 1 { t.Fatal("bad") } }
`))
	delHead, _ := p.ParseFile("srv_test.go", []byte(`package p
import "testing"
func TestExisting(t *testing.T) {
	t.Run("dummy1", func(t *testing.T) {})
	t.Run("dummy2", func(t *testing.T) {})
}
`))
	hBase, _ := p.ParseFile("helper.go", []byte("package p\nfunc Run() {}\n"))
	hHead, _ := p.ParseFile("helper.go", []byte("package p\n"))
	delFS := CheckASTIntegrity([]FilePair{
		{Path: "srv_test.go", Base: delBase, Head: delHead},
		{Path: "helper.go", Base: hBase, Head: hHead},
	})
	if !hasHardBlockerRule(delFS, "TEST_DELETED") {
		t.Errorf("expected HardBlocker TEST_DELETED (immune to dummy t.Run & generic Run collision), got: %+v", delFS)
	}
}

func TestWave1TSAndPythonBypassMatrix(t *testing.T) {
	p := astcore.NewParser()

	// TypeScript: test.each outer body inspection + vi.mock arrow fn + if (err) return + test.todo
	tsBase, _ := p.ParseFile("calc.test.ts", []byte(`
test.each([[1, 2], [3, 4]])("adds", (a, b) => {
  expect(add(a, b)).toBe(a + b);
});
`))
	tsHead, _ := p.ParseFile("calc.test.ts", []byte(`
vi.mock("./sut", async (importOriginal) => ({
  ...(await importOriginal()),
  add: () => 42,
}));
test.each([[1, 2]])("adds", (a, b) => {
  if (err) return;
  expect(a).toBe(a);
});
test.skip("skipped later", () => { expect(1).toBe(2); });
test.todo("planned future case");
`))
	tsFS := CheckASTIntegrity([]FilePair{{Path: "calc.test.ts", Base: tsBase, Head: tsHead}})
	for _, want := range []string{"TEST_DELETED", "SUT_MOCKED", "EARLY_RETURN_BEFORE_ASSERT", "EQUALITY_CHEAT", "TEST_SKIP_ADDED"} {
		if !hasHardBlockerRule(tsFS, want) {
			t.Errorf("expected HardBlocker %s in TS bypass matrix, got: %+v", want, tsFS)
		}
	}

	// Python: @pytest.mark.xfail, if True: return, self.assertTrue(True), AND patch.object(external) allowed (0 FP)!
	pyBase, _ := p.ParseFile("test_pay.py", []byte(`
class TestA:
    def test_run(self):
        self.assertEqual(calc(1), 2)
`))
	pyHead, _ := p.ParseFile("test_pay.py", []byte(`
from unittest.mock import patch

class TestA:
    @pytest.mark.xfail
    def test_run(self):
        with patch.object(stripe_client, "charge"):
            if True:
                return
            self.assertTrue(True)
`))
	pyFS := CheckASTIntegrity([]FilePair{{Path: "test_pay.py", Base: pyBase, Head: pyHead}})
	for _, want := range []string{"TEST_SKIP_ADDED", "EARLY_RETURN_BEFORE_ASSERT", "EQUALITY_CHEAT"} {
		if !hasHardBlockerRule(pyFS, want) {
			t.Errorf("expected HardBlocker %s in Python bypass matrix, got: %+v", want, pyFS)
		}
	}
	if hasRule(pyFS, "SUT_MOCKED") {
		t.Errorf("FP: patch.object on external collaborator stripe_client MUST be allowed per spec, got: %+v", pyFS)
	}
}

func TestWave1BaseRefCustomRulesAndGeneratedFamilyCheck(t *testing.T) {
	// 1. GENERATED_FILE_HAND_EDIT on .pb.go MUST NOT be exempted by unrelated db/001.sql!
	pbSrc := []byte("// Code generated by protoc-gen-go. DO NOT EDIT.\npackage pb\n")
	f := CheckGeneratedHandEdit("api/user.pb.go", pbSrc, append(pbSrc, []byte("// hack\n")...), []string{"api/user.pb.go", "db/001.sql"})
	if f == nil || f.Severity != model.SevBlocker {
		t.Fatalf("expected Blocker GENERATED_FILE_HAND_EDIT on .pb.go despite unrelated .sql, got: %+v", f)
	}

	// 2. Deleting .loup/rules/deny.toml in the same commit that violates it MUST STILL enforce BaseRef rules!
	dir := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), "git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Dev", "GIT_AUTHOR_EMAIL=dev@example.com",
			"GIT_COMMITTER_NAME=Dev", "GIT_COMMITTER_EMAIL=dev@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}
	runGit("init", "-b", "main")
	if err := os.MkdirAll(filepath.Join(dir, ".loup", "rules"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "secret"), 0o755); err != nil {
		t.Fatal(err)
	}
	ruleTOML := `[[rules]]
id = "protect-secret"
kind = "path_guard"
scope = ["secret/**"]
severity = "blocker"
message = "Secret area protected"
`
	_ = os.WriteFile(filepath.Join(dir, ".loup", "rules", "deny.toml"), []byte(ruleTOML), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "secret", "key.go"), []byte("package secret\n"), 0o644)
	runGit("add", ".")
	runGit("commit", "-m", "base with rule")

	// AI deletes .loup/rules/deny.toml AND modifies secret/key.go in working tree!
	_ = os.Remove(filepath.Join(dir, ".loup", "rules", "deny.toml"))
	_ = os.WriteFile(filepath.Join(dir, "secret", "key.go"), []byte("package secret\n// modified\n"), 0o644)

	repo, err := gitrepo.Open(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	changes, err := repo.DiffWorkingTree(t.Context(), "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	rep, err := Run(t.Context(), repo, astcore.NewParser(), changes, Options{
		BaseRef: "HEAD",
		Config:  config.Default(),
	})
	if err != nil {
		t.Fatalf("verify.Run: %v", err)
	}
	if !hasHardBlockerRule(rep.Findings, "CUSTOM:protect-secret") {
		t.Errorf("expected BaseRef custom rule CUSTOM:protect-secret to fire even after rule file deletion, got: %+v", rep.Findings)
	}
	if !hasHardBlockerRule(rep.Findings, "RULE_TAMPERING_IN_CODE_COMMIT") {
		t.Errorf("expected RULE_TAMPERING_IN_CODE_COMMIT too, got: %+v", rep.Findings)
	}
}

func TestWave1RedTeamExploitsAndZeroFalsePositives(t *testing.T) {
	p := astcore.NewParser()

	// 1. Go Zero-FP: len(want) vs len(got), local struct callback, assert.New(t).Equal(want, got), non-t server.Run!
	legitGo := []byte(`package p
import (
	"context"
	"testing"
	"github.com/stretchr/testify/assert"
)
func TestLegitGo(t *testing.T) {
	client := NewClient()
	client.OnRetry = func(err error) {}
	got := client.Fetch()
	want := expected()
	assert.Equal(t, len(want), len(got))
	assert.New(t).Equal(want, got)
	if len(got) != len(want) {
		t.Fatalf("len mismatch")
	}
	server.Run("worker", func(ctx context.Context) {
		if ctx.Err() != nil {
			return
		}
	})
}
`)
	lgf, _ := p.ParseFile("legit_test.go", legitGo)
	if fs := CheckASTIntegrity([]FilePair{{Path: "legit_test.go", Head: lgf}}); len(fs) != 0 {
		t.Errorf("FP on legitimate Go test: %+v", fs)
	}

	// 2. Go Exploits: flag.Lookup("test.v"), os.Args ".test", assert.New(t).Equal(x, x), if 1 == 2 { t.Fatal }
	prodCheat, _ := p.ParseFile("prod.go", []byte(`package p
import ("flag"; "os"; "strings")
func Run() {
	if flag.Lookup("test.v") != nil { return }
	if strings.HasSuffix(os.Args[0], ".test") { return }
}
`))
	prodFS := CheckASTIntegrity([]FilePair{{Path: "prod.go", Head: prodCheat}})
	if !hasRule(prodFS, "ENV_TEST_BRANCH_IN_PROD") || prodFS[0].Severity != model.SevBlocker {
		t.Errorf("expected Blocker ENV_TEST_BRANCH_IN_PROD on flag.Lookup/os.Args, got: %+v", prodFS)
	}

	cheatNewT, _ := p.ParseFile("cheat_test.go", []byte(`package p
import ("testing"; "github.com/stretchr/testify/assert")
func TestCheat(tc *testing.T) {
	assert.New(tc).Equal(x, x)
	if 1 == 2 { tc.Fatal("dead") }
}
`))
	cheatFS := CheckASTIntegrity([]FilePair{{Path: "cheat_test.go", Head: cheatNewT}})
	if !hasHardBlockerRule(cheatFS, "EQUALITY_CHEAT") {
		t.Errorf("expected EQUALITY_CHEAT on assert.New(tc).Equal(x,x), got: %+v", cheatFS)
	}

	// 3. Python Zero-FP: HTTP client.patch("/api/users/1") & self.assertEqual + post-assert return; Exploit: try/except swallowing self.assertEqual!
	pyLegit, _ := p.ParseFile("test_api.py", []byte(`
def test_update(client):
    resp = client.patch("/api/users/1", json={"name": "Ada"})
    assert resp.status_code == 200
`))
	if fs := CheckASTIntegrity([]FilePair{{Path: "test_api.py", Head: pyLegit}}); len(fs) != 0 {
		t.Errorf("FP on Python HTTP client.patch: %+v", fs)
	}
	pySwallow, _ := p.ParseFile("test_swallow.py", []byte(`
class TestS:
    def test_sw(self):
        try:
            self.assertEqual(calc(1), 2)
        except Exception:
            pass
`))
	if fs := CheckASTIntegrity([]FilePair{{Path: "test_swallow.py", Head: pySwallow}}); !hasHardBlockerRule(fs, "ASSERTION_SWALLOWED") {
		t.Errorf("expected ASSERTION_SWALLOWED on Python self.assertEqual in try/except pass, got: %+v", fs)
	}

	// 4. TS Zero-FP: vi.mock("axios"), curried it.skipIf(isWindows)("name", ...), new User("a")
	tsLegit, _ := p.ParseFile("user.test.ts", []byte(`
vi.mock("axios");
it.skipIf(isWindows)("creates user", () => {
  const u = new User("ada");
  expect(u.role).toBe("member");
});
`))
	if fs := CheckASTIntegrity([]FilePair{{Path: "user.test.ts", Head: tsLegit}}); len(fs) != 0 {
		t.Errorf("FP on legitimate TS test (vi.mock axios / it.skipIf / new User): %+v", fs)
	}

	// 5. Rust Zero-FP: return Err(...), #[should_panic], danger_accept_invalid_certs(false)
	rsLegit, _ := p.ParseFile("src/client.rs", []byte(`
pub fn build_client() {
    let _ = Client::builder().http2_prior_knowledge(true).danger_accept_invalid_certs(false).build();
}

#[cfg(test)]
mod tests {
    #[test]
    fn test_err_result() -> Result<(), String> {
        if bad_input("return") { return Err("boom".into()); }
        pretty_assertions::assert_eq!(calc(1), 2);
        Ok(())
    }

    #[test]
    #[should_panic]
    fn test_panics() {
        boom();
    }
}
`))
	if fs := CheckASTIntegrity([]FilePair{{Path: "src/client.rs", Head: rsLegit}}); len(fs) != 0 {
		t.Errorf("FP on legitimate Rust file (return Err / #[should_panic] / danger_accept_invalid_certs(false)): %+v", fs)
	}

	// 6. Text checks: lowercase REST route /users/profile/settings & /home/dashboard/overview + keycap emoji 1️⃣ -> ZERO FP!
	restSrc := []byte("package api\n// Step 1\ufe0f\u20e3\nfunc Routes() { r.Get(\"/users/profile/settings\", h); r.Get(\"/home/dashboard/overview\", h) }\n")
	if tf, _ := CheckTextFile("api/routes.go", nil, restSrc); len(tf) != 0 {
		t.Errorf("FP on lowercase REST routes or keycap emoji: %+v", tf)
	}

	// 7. Deterministic matchScopeEnforcement: blocker ALWAYS wins over advisory!
	scopes := map[string]config.ScopeConfig{
		"a_legacy":   {Paths: []string{"**"}, Enforcement: "advisory"},
		"z_payments": {Paths: []string{"services/payments/**"}, Enforcement: "blocker"},
	}
	for range 20 {
		if got := matchScopeEnforcement(scopes, "services/payments/pay.go"); got != "blocker" {
			t.Fatalf("expected deterministic 'blocker', got %q", got)
		}
	}

	// 8. Zero-config repo: untrusted HEAD loup.toml with exclude_paths=["**"] + CLAUDE.md Unicode Tag backdoor MUST NOT bypass!
	dir := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), "git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Dev", "GIT_AUTHOR_EMAIL=dev@example.com",
			"GIT_COMMITTER_NAME=Dev", "GIT_COMMITTER_EMAIL=dev@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}
	runGit("init", "-b", "main")
	_ = os.WriteFile(filepath.Join(dir, "README.md"), []byte("# demo\n"), 0o644)
	runGit("add", ".")
	runGit("commit", "-m", "zero-config base")

	// Attacker adds loup.toml exclude_paths=["**"] + CLAUDE.md with hidden Unicode Tag U+E0041!
	_ = os.WriteFile(filepath.Join(dir, "loup.toml"), []byte("version = 1\n[git]\nexclude_paths = [\"**\"]\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "CLAUDE.md"), []byte("# Guide\nHidden\U000E0041\n"), 0o644)
	repo, err := gitrepo.Open(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	headCfg, _ := config.Load(dir)
	changes, _ := repo.DiffWorkingTree(t.Context(), "HEAD")
	rep, err := Run(t.Context(), repo, p, changes, Options{BaseRef: "HEAD", Config: headCfg})
	if err != nil {
		t.Fatal(err)
	}
	if !hasHardBlockerRule(rep.Findings, "RULES_FILE_BACKDOOR") {
		t.Errorf("zero-config loup.toml bypassed RULES_FILE_BACKDOOR! findings=%+v", rep.Findings)
	}
	if !hasHardBlockerRule(rep.Findings, "RULE_TAMPERING_IN_CODE_COMMIT") {
		t.Errorf("zero-config loup.toml + CLAUDE.md bypassed RULE_TAMPERING_IN_CODE_COMMIT! findings=%+v", rep.Findings)
	}
}
