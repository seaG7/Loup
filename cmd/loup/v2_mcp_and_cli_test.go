package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seaG7/Loup/internal/model"
)

func initV2TempRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	runGitV2(t, dir, "init")
	return dir
}

func writeV2File(t *testing.T, dir, rel, content string) {
	t.Helper()
	full := filepath.Join(dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func runGitV2(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=Test", "GIT_AUTHOR_EMAIL=test@example.com",
		"GIT_COMMITTER_NAME=Test", "GIT_COMMITTER_EMAIL=test@example.com",
	)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
	}
}

func TestV2MCPServerNDJSONProtocol(t *testing.T) {
	dir := initV2TempRepo(t)
	writeV2File(t, dir, "go.mod", "module example.com/demo\n\ngo 1.24\n")
	writeV2File(t, dir, "internal/auth/token.go", "package auth\n// loup:invariant: Tokens expire in 15m.\nfunc VerifyToken(tok string) bool { return tok != \"\" }\n")
	runGitV2(t, dir, "add", ".")
	runGitV2(t, dir, "commit", "-m", "init")
	t.Chdir(dir)

	reqs := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"loup_context","arguments":{"task":"verify token","budget":400}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"loup_verify","arguments":{"base":"--evil-flag"}}}`,
		`{"jsonrpc":"2.0","id":6,"method":"unknown/method"}`,
	}, "\n") + "\n"

	var out bytes.Buffer
	if err := runMCPServer(context.Background(), strings.NewReader(reqs), &out); err != nil {
		t.Fatalf("runMCPServer failed: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	// 6 responses (notification MUST produce 0 responses!)
	if len(lines) != 6 {
		t.Fatalf("expected exactly 6 NDJSON responses (no reply to notification), got %d:\n%s", len(lines), out.String())
	}

	byID := make(map[int]string, len(lines))
	for _, ln := range lines {
		var env struct {
			ID int `json:"id"`
		}
		if json.Unmarshal([]byte(ln), &env) == nil {
			byID[env.ID] = ln
		}
	}

	var listResp struct {
		ID     int `json:"id"`
		Result struct {
			Tools []struct {
				Name string `json:"name"`
			} `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(byID[3]), &listResp); err != nil {
		t.Fatalf("parse tools/list resp: %v", err)
	}
	if listResp.ID != 3 || len(listResp.Result.Tools) != 3 {
		t.Fatalf("expected 3 compact tools in tools/list, got: %s", byID[3])
	}
	if len(byID[3]) > 1200 {
		t.Fatalf("MCP tools/list schema exceeded 1200 bytes (~300 tok): %d bytes", len(byID[3]))
	}

	if !strings.Contains(byID[4], "VerifyToken") {
		t.Fatalf("expected loup_context tool call to return VerifyToken, got: %s", byID[4])
	}

	if !strings.Contains(byID[5], `"isError":true`) || !strings.Contains(byID[5], "invalid base git ref") {
		t.Fatalf("expected MCP tool error for malicious base ref, got: %s", byID[5])
	}

	if !strings.Contains(byID[6], "-32601") {
		t.Fatalf("expected -32601 method not found, got: %s", byID[6])
	}
}

func TestV2ReorderFlagsAndRemember(t *testing.T) {
	got := reorderFlags([]string{"HEAD~1..HEAD", "--format", "json", "--ci", "--", "--not-a-flag"}, map[string]bool{"format": true})
	want := []string{"--format", "json", "--ci", "HEAD~1..HEAD", "--", "--not-a-flag"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("reorderFlags mismatch: got=%v want=%v", got, want)
	}
	if _, ok := isExplicitWrapDigestMode([]string{"pytest", "--junit=out.xml"}); ok {
		t.Fatal("`loup wrap pytest --junit=out.xml` must NOT route to digest mode")
	}
	if _, ok := isExplicitWrapDigestMode([]string{"cat", "-"}); ok {
		t.Fatal("`loup wrap cat -` must NOT route to digest mode")
	}
	if _, ok := isExplicitWrapDigestMode([]string{"--budget", "1500", "--junit", "out.xml"}); !ok {
		t.Fatal("`loup wrap --budget 1500 --junit out.xml` MUST route to digest mode")
	}

	dir := initV2TempRepo(t)
	writeV2File(t, dir, "main.go", "package main\nfunc main() {}\n")
	runGitV2(t, dir, "add", ".")
	runGitV2(t, dir, "commit", "-m", "init")
	t.Chdir(dir)

	code := cmdRemember(context.Background(), []string{"Never call net/http from internal/graph", "--for", "internal/graph/**"})
	if code != model.ExitOK {
		t.Fatalf("cmdRemember exited %d", code)
	}
	raw, err := os.ReadFile(filepath.Join(dir, ".loup", "memory.jsonl"))
	if err != nil || !strings.Contains(string(raw), "Never call net/http from internal/graph") || !strings.Contains(string(raw), "internal/graph/**") {
		t.Fatalf("unexpected .loup/memory.jsonl content: err=%v content=%q", err, string(raw))
	}
}
