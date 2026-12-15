package main

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestV3Block1MicroMCPv2ToolsAndSecurity(t *testing.T) {
	dir := initV2TempRepo(t)
	writeV2File(t, dir, "go.mod", "module example.com/mcpdemo\n\ngo 1.24\n")
	writeV2File(t, dir, "internal/auth/token.go", "package auth\n// VerifyToken validates signed JWTs.\nfunc VerifyToken(tok string) bool { return tok == \"valid_jwt_marker\" }\n")
	writeV2File(t, dir, "cmd/api/handler.go", "package api\nimport \"example.com/mcpdemo/internal/auth\"\nfunc HandleAuth(t string) bool { return auth.VerifyToken(t) }\n")
	runGitV2(t, dir, "add", ".")
	runGitV2(t, dir, "commit", "-m", "init")
	t.Chdir(dir)

	reqs := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`,
		`{"jsonrpc":"2.0","id":2,"method":"resources/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"loup_symbol","arguments":{"mode":"read","file":"internal/auth/token.go","name":"VerifyToken"}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"loup_symbol","arguments":{"mode":"refs","file":"internal/auth/token.go","name":"VerifyToken"}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"loup_symbol","arguments":{"mode":"trace","file":"cmd/api/handler.go","name":"HandleAuth"}}}`,
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"loup_search","arguments":{"query":"valid_jwt_marker"}}}`,
		`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"loup_memory","arguments":{"action":"save","scope":"internal/auth/**","text":"Should fail read-only"}}}`,
	}, "\n") + "\n"

	var out bytes.Buffer
	if err := runMCPServer(context.Background(), strings.NewReader(reqs), &out); err != nil {
		t.Fatalf("runMCPServer: %v", err)
	}
	byID := make(map[int]string)
	for _, ln := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		var env struct {
			ID int `json:"id"`
		}
		if json.Unmarshal([]byte(ln), &env) == nil {
			byID[env.ID] = ln
		}
	}

	if !strings.Contains(byID[1], "2025-06-18") {
		t.Fatalf("expected 2025-06-18 protocol negotiation, got: %s", byID[1])
	}
	if !strings.Contains(byID[2], "loup://repo-map") {
		t.Fatalf("expected resources/list to expose loup://repo-map, got: %s", byID[2])
	}
	if !strings.Contains(byID[3], "valid_jwt_marker") {
		t.Fatalf("expected loup_symbol(read) to return VerifyToken body, got: %s", byID[3])
	}
	if !strings.Contains(byID[4], "cmd/api/handler.go") {
		t.Fatalf("expected loup_symbol(refs) to find cmd/api/handler.go caller, got: %s", byID[4])
	}
	if !strings.Contains(byID[5], "VerifyToken") {
		t.Fatalf("expected loup_symbol(trace) to trace HandleAuth -> VerifyToken, got: %s", byID[5])
	}
	if !strings.Contains(byID[6], "internal/auth/token.go") {
		t.Fatalf("expected loup_search to find file by body string literal, got: %s", byID[6])
	}
	// Default read-only MCP MUST block loup_memory(save)!
	if !strings.Contains(byID[7], `"isError":true`) || !strings.Contains(byID[7], "--allow-memory-write") {
		t.Fatalf("expected read-only MCP to block loup_memory(save), got: %s", byID[7])
	}

	// Spec 13D: Default read-only MCP MUST omit auto_fix from schema and refuse loup_verify(auto_fix:true)!
	roReqs := strings.Join([]string{
		`{"jsonrpc":"2.0","id":10,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"loup_verify","arguments":{"auto_fix":true}}}`,
		`{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"loup_verify","arguments":{"stage":"local"}}}`,
	}, "\n") + "\n"
	var roOut bytes.Buffer
	if err := runMCPServer(context.Background(), strings.NewReader(roReqs), &roOut); err != nil {
		t.Fatalf("runMCPServer roReqs: %v", err)
	}
	roByID := make(map[int]string)
	for _, ln := range strings.Split(strings.TrimSpace(roOut.String()), "\n") {
		var env struct {
			ID int `json:"id"`
		}
		if json.Unmarshal([]byte(ln), &env) == nil {
			roByID[env.ID] = ln
		}
	}
	if strings.Contains(roByID[10], `"auto_fix"`) {
		t.Fatalf("read-only MCP tools/list must omit auto_fix property: %s", roByID[10])
	}
	if !strings.Contains(roByID[11], `"isError":true`) || !strings.Contains(roByID[11], "--allow-autofix") {
		t.Fatalf("read-only MCP must refuse loup_verify(auto_fix:true), got: %s", roByID[11])
	}
	if !strings.Contains(roByID[12], `\"verdict\"`) {
		t.Fatalf("expected loup_verify to return compact AgentFixPacket JSON, got: %s", roByID[12])
	}
}
