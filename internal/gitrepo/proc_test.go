package gitrepo

import (
	"context"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestGitNeutralLocaleEnvParity(t *testing.T) {
	// Warm git binary resolution BEFORE narrowing PATH so we never poison process-wide gitResolveOnce!
	var bin string
	var extra []string
	if runtime.GOOS == "windows" {
		bin, extra = resolveGitBinary()
		t.Setenv("HOME", "")
		t.Setenv("USERPROFILE", `C:\Users\loup-test-user`)
		t.Setenv("PATH", `C:\Windows\System32`)
	}
	env := gitNeutralLocaleEnv("")
	var hasLC, hasLang, hasHome, hasPath bool
	var homeVal, pathVal string
	for _, kv := range env {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		switch {
		case k == "LC_ALL" && v == "C":
			hasLC = true
		case k == "LANG" && v == "C":
			hasLang = true
		case strings.EqualFold(k, "HOME"):
			hasHome = true
			homeVal = v
		case strings.EqualFold(k, "PATH"):
			hasPath = true
			pathVal = v
		}
	}
	if !hasLC || !hasLang {
		t.Fatalf("expected LC_ALL=C and LANG=C in gitNeutralLocaleEnv")
	}
	if runtime.GOOS == "windows" {
		if !hasHome || homeVal != `C:\Users\loup-test-user` {
			t.Fatalf("expected HOME backfilled from USERPROFILE on Windows, got %q (present=%v)", homeVal, hasHome)
		}
		if len(extra) > 0 {
			if !hasPath || !strings.Contains(strings.ToLower(pathVal), "mingw64") {
				t.Fatalf("expected mingw64 bin prepended to PATH when resolving %q directly, got PATH=%q", bin, pathVal)
			}
		}
	}
}

func TestRunGitCmdWithTreeKillRespectsDeadline(t *testing.T) {
	tmp := t.TempDir()
	// Use a harmless git command that blocks reading stdin (cat-file --batch) with a tight deadline.
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel()

	r, err := Open(ctx, ".")
	if err != nil {
		// Fallback to a fresh init repo inside tmp if test is run outside a git repo.
		_ = tmp
		t.Skip("not inside a git repository")
	}
	cmd := newGitCommand(ctx, r.TopLevel, "cat-file", "--batch")
	pr, pw, pErr := os.Pipe()
	if pErr != nil {
		t.Fatal(pErr)
	}
	defer pr.Close()
	defer pw.Close()
	cmd.Stdin = pr

	start := time.Now()
	runErr := runGitCmdWithTreeKill(ctx, cmd)
	elapsed := time.Since(start)
	if runErr == nil {
		t.Fatalf("expected error on deadline cancellation")
	}
	if elapsed > 2*time.Second {
		t.Fatalf("deadline cancellation took too long (%v); tree-kill should abort promptly", elapsed)
	}
}
