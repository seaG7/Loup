package digest

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestV3Block4CompactStreamSecretTeeRecallAndFilters(t *testing.T) {
	// 1. Dual-Mode ClassifyCommand + Compact-Stream
	mode, cls := ClassifyCommand([]string{"git", "status"})
	if mode != "compact" || cls != "git status" {
		t.Fatalf("expected compact/git status, got %s/%s", mode, cls)
	}
	rawStatus := []byte("On branch feat/v3\nChanges not staged for commit:\n  modified: a.go\n  modified: b.go\nUntracked files:\n  c.go\n")
	compact, used := CompactStream([]string{"git", "status"}, rawStatus, 1000, nil)
	if !used || !strings.Contains(compact, "summary: staged=0 unstaged=2 untracked=1") {
		t.Fatalf("expected compact git status summary, used=%v out:\n%s", used, compact)
	}

	// 2. Secret-bearing commands are hard-exempt from tee storage
	if !IsSecretBearingCommand([]string{"env"}) || !IsSecretBearingCommand([]string{"kubectl", "get", "secret", "db"}) || !IsSecretBearingCommand([]string{"cat", ".env.local"}) {
		t.Fatalf("expected secret-bearing commands to be hard-exempt")
	}
	cacheDir := t.TempDir()
	if id, err := SaveWrapLog(cacheDir, []string{"env"}, []byte("SECRET=1234567890")); err != nil || id != "" {
		t.Fatalf("secret-bearing command must not write tee log, got id=%q err=%v", id, err)
	}

	// 3. Zstd Tee scrubs secrets & Recall validates ID + lines/grep/tail
	rawLog := "line1 ok\nAuthorization: Bearer super_secret_token_99999\nline3 AKIA1234567890ABCDEF\nline4 failure here\n"
	id, err := SaveWrapLog(cacheDir, []string{"go", "test", "./..."}, []byte(rawLog))
	if err != nil || len(id) != 12 {
		t.Fatalf("SaveWrapLog failed: id=%q err=%v", id, err)
	}
	// Path traversal ID must be rejected
	if _, err := RecallWrapLog(cacheDir, "../etc/passwd", 0, 0, "", 10); err == nil {
		t.Fatalf("expected invalid wrap log id to be rejected")
	}
	recalled, err := RecallWrapLog(cacheDir, id, 1, 4, "", 0)
	if err != nil {
		t.Fatalf("RecallWrapLog lines: %v", err)
	}
	if strings.Contains(recalled, "super_secret_token_99999") || strings.Contains(recalled, "AKIA1234567890ABCDEF") {
		t.Fatalf("expected secrets scrubbed before tee write, got:\n%s", recalled)
	}
	grepped, err := RecallWrapLog(cacheDir, id, 0, 0, "failure", 0)
	if err != nil || !strings.Contains(grepped, "4: line4 failure here") {
		t.Fatalf("RecallWrapLog grep failed: err=%v out=%q", err, grepped)
	}

	// 4. Declarative filters.toml + DoS quantifier guard
	goodToml := []byte(`
[[filters]]
name = "strip-debug"
match_command = "mytool"
strip = ["^DEBUG:"]
max_lines = 2
drop_blank = true
`)
	filters, err := ParseWrapFilters(goodToml)
	if err != nil || len(filters) != 1 {
		t.Fatalf("ParseWrapFilters failed: %v", err)
	}
	out, used := CompactStream([]string{"mytool", "run"}, []byte("DEBUG: skip\nINFO: keep1\nINFO: keep2\nINFO: keep3\n"), 1000, filters)
	if !used || strings.Contains(out, "DEBUG:") || !strings.Contains(out, "keep1") || !strings.Contains(out, "+1 lines omitted") {
		t.Fatalf("expected declarative filter to strip DEBUG & cap at 2 lines, got:\n%s", out)
	}

	for _, badPat := range []string{`a{500}`, `((a{99}){99}){99}`, `a{20}b{20}`} {
		evilToml := []byte("[[filters]]\nmatch_command = \"x\"\nstrip = [\"" + badPat + "\"]\n")
		if _, err := ParseWrapFilters(evilToml); err == nil {
			t.Fatalf("expected unsafe quantifier pattern %q in filters.toml to be rejected", badPat)
		}
	}
	_ = filepath.Join(cacheDir, "wrap-logs")
	_ = os.RemoveAll(cacheDir)
}
