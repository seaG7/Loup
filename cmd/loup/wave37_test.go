package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seaG7/Loup/internal/model"
)

func TestWave37_FromErrorMultiLangWindowsAndSymDedup(t *testing.T) {
	dir := initTempGitRepoSpec15(t, map[string]string{
		"go.mod":                 "module example.com/demo\n",
		"internal/auth/token.go": "package auth\n\nfunc VerifyToken(tok string) error {\n\tif tok == \"\" {\n\t\treturn nil\n\t}\n\treturn nil\n}\n",
		"internal/auth/token_test.go": "package auth\n\nimport \"testing\"\n\nfunc TestVerify(t *testing.T) {\n\t_ = VerifyToken(\"\")\n}\n",
		"web/my app/login.ts":    "export function submitLogin(u: string) {\n  if (!u) throw new Error('bad');\n  return u.trim();\n}\n",
		"py/billing.py":          "def charge(amount: int) -> int:\n    if amount <= 0:\n        raise ValueError('bad')\n    return amount\n",
	})

	// Build a polyglot stacktrace hitting Go `FAIL\t<pkg>` + basename, Node `file:///...` with `%20`,
	// Python `File "...", line N` + pytest short, AND 3 lines inside the SAME Go function `VerifyToken`!
	absTokenGo := filepath.ToSlash(filepath.Join(dir, "internal/auth/token.go"))
	absLoginTS := filepath.ToSlash(filepath.Join(dir, "web/my app/login.ts"))
	fileURILogin := "file:///" + strings.ReplaceAll(strings.TrimPrefix(absLoginTS, "/"), " ", "%20")
	absPy := filepath.Join(dir, "py", "billing.py")

	trace := strings.Join([]string{
		"--- FAIL: TestVerify (0.00s)",
		"    token_test.go:6: unexpected nil",
		"FAIL\texample.com/demo/internal/auth\t0.012s",
		"\t" + absTokenGo + ":4 +0x25",
		"\t" + absTokenGo + ":5 +0x30",
		"\t" + absTokenGo + ":7 +0x40",
		"    at submitLogin (" + fileURILogin + ":2:10)",
		`  File "` + absPy + `", line 3, in charge`,
	}, "\n") + "\n"
	tracePath := filepath.Join(dir, "err.log")
	if err := os.WriteFile(tracePath, []byte(trace), 0o644); err != nil {
		t.Fatal(err)
	}

	code, out, errOut := captureRunSpec15(t, dir, []string{"ctx", "--from-error", "err.log"})
	if code != model.ExitOK {
		t.Fatalf("loup ctx --from-error failed (%d): %s", code, errOut)
	}
	// Verify Go FAIL\t<pkg> basename, Node file:/// with %20, and Python frame all resolved!
	for _, want := range []string{"internal/auth/token_test.go", "internal/auth/token.go#VerifyToken", "web/my app/login.ts#submitLogin", "py/billing.py#charge"} {
		if !strings.Contains(out, want) {
			t.Errorf("expected --from-error output to contain %q, got:\n%s", want, out)
		}
	}
	// Verify VerifyToken (hit on lines 4, 5, 7) is deduplicated to ONE block with `hit lines: 4, 5, 7`!
	if !strings.Contains(out, "hit lines: 4, 5, 7") {
		t.Errorf("expected combined `hit lines: 4, 5, 7` for deduplicated VerifyToken, got:\n%s", out)
	}
	if strings.Count(out, "func VerifyToken(") != 1 {
		t.Errorf("expected VerifyToken body printed ONCE (deduplicated), got %d copies:\n%s", strings.Count(out, "func VerifyToken("), out)
	}
}

func TestWave37_CtxImpactBareSymbolExplainZeroIndexSearchAndDupKBID(t *testing.T) {
	dir := initTempGitRepoSpec15(t, map[string]string{
		"go.mod":                 "module example.com/demo\n",
		"internal/auth/token.go": "package auth\n\nfunc IssueSpecialToken(user string) string {\n\treturn user\n}\n",
		"internal/api/handler.go": "package api\n\nimport \"example.com/demo/internal/auth\"\n\nfunc HandleLogin() string {\n\treturn auth.IssueSpecialToken(\"alice\")\n}\n",
		"docs/kb/a.md": "---\nid: same-id\ntitle: Note A\nstatus: active\n---\nCaching rules.\n",
		"docs/kb/b.md": "---\nid: same-id\ntitle: Note B\nstatus: active\n---\nAnother note.\n",
	})

	// 1. `loup ctx --explain internal/auth/token.go#IssueSpecialToken` prints `[Explain]` on symbol-read!
	code, out, errOut := captureRunSpec15(t, dir, []string{"ctx", "--explain", "internal/auth/token.go#IssueSpecialToken"})
	if code != model.ExitOK || !strings.Contains(out, "[Explain]") || !strings.Contains(out, "func IssueSpecialToken") {
		t.Fatalf("expected [Explain] on symbol-read query, got code=%d err=%s out:\n%s", code, errOut, out)
	}

	// 2. `loup ctx search "cache"` MUST NOT build facts.cbor.zst (zero full-repo indexRepoWithOpts!)
	code, sOut, sErr := captureRunSpec15(t, dir, []string{"ctx", "search", "cache"})
	if code != model.ExitOK || !strings.Contains(sOut, "Note A") {
		t.Fatalf("loup ctx search 'cache' failed: code=%d err=%s out:\n%s", code, sErr, sOut)
	}
	if _, err := os.Stat(filepath.Join(dir, ".git", "loup", "facts.cbor.zst")); !os.IsNotExist(err) {
		t.Fatalf("loup ctx search text query must NOT run full-repo indexing (facts.cbor.zst was created!)")
	}

	// 3. `loup ctx --impact IssueSpecialToken` resolves bare symbol directly!
	code, impOut, impErr := captureRunSpec15(t, dir, []string{"ctx", "--impact", "IssueSpecialToken"})
	if code != model.ExitOK || !strings.Contains(impOut, "internal/auth/token.go#IssueSpecialToken") || !strings.Contains(impOut, "internal/api/handler.go") {
		t.Fatalf("expected --impact BareSymbol to resolve file & caller, got code=%d err=%s out:\n%s", code, impErr, impOut)
	}

	// 4. `loup kb check` emits SINGLE KB_DUPLICATE_ID for duplicate `id: same-id`!
	code, kbOut, kbErr := captureRunSpec15(t, dir, []string{"kb", "check", "--format", "json"})
	if code != model.ExitOK || strings.Count(kbOut, "KB_DUPLICATE_ID") != 1 {
		t.Fatalf("expected exactly 1 KB_DUPLICATE_ID in kb check output, got code=%d count=%d err=%s out:\n%s", code, strings.Count(kbOut, "KB_DUPLICATE_ID"), kbErr, kbOut)
	}

	// 5. MF-2: `loup ctx --impact NonExistentSymbol` MUST fail with ExitRuntimeError (not silently exit 0)!
	if code, _, _ := captureRunSpec15(t, dir, []string{"ctx", "--impact", "NonExistentSymbolXYZ"}); code == model.ExitOK {
		t.Fatalf("expected --impact on nonexistent symbol to return non-zero exit code")
	}

	// 6. MF-3: Next.js `(auth)` group in `file:///...` + Windows pytest short + Windows C# `in D:\...:line N`
	nextFile := filepath.Join(dir, "app", "(auth)", "page.tsx")
	_ = os.MkdirAll(filepath.Dir(nextFile), 0o755)
	_ = os.WriteFile(nextFile, []byte("export function AuthPage() { return null; }\n"), 0o644)
	csFile := filepath.Join(dir, "Player.cs")
	_ = os.WriteFile(csFile, []byte("class Player { void Hit() {} }\n"), 0o644)
	nextURI := "file:///" + strings.TrimPrefix(filepath.ToSlash(nextFile), "/")
	winTrace := "at AuthPage (" + nextURI + ":1:10)\n   in " + csFile + ":line 1\n"
	frames := extractRepoLocalErrorFrames(dir, winTrace, 16)
	joinedFrames := ""
	for _, fr := range frames {
		joinedFrames += fr.RelFile + " "
	}
	if !strings.Contains(joinedFrames, "app/(auth)/page.tsx") || !strings.Contains(joinedFrames, "Player.cs") {
		t.Fatalf("expected Next.js (auth) file:/// and Windows C# :line frames extracted, got: %+v", frames)
	}
}
