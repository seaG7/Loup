package verify

import (
	"strings"
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/model"
)

func TestWave16SecurityTextFalsePositivesAndRecall(t *testing.T) {
	// 1. Comment containing NEXT_PUBLIC_SECRET and /Users/alice must NOT trigger blockers!
	baseGo := []byte("package demo\nfunc Foo() {}\n")
	headGo := []byte("package demo\n// Example: NEXT_PUBLIC_API_SECRET and /Users/alice/tmp\nfunc Foo() {}\n")
	fs, _ := CheckTextFile("pkg/demo.go", baseGo, headGo)
	for _, f := range fs {
		if f.RuleID == "ENV_SECRET_EXPOSED_TO_CLIENT" || f.RuleID == "HARDCODED_HOME_PATH" {
			t.Fatalf("unexpected FP in comment: %+v", f)
		}
	}

	// 2. Real code line with /Users/seag7 MUST still trigger HARDCODED_HOME_PATH!
	headReal := []byte("package demo\nfunc Foo() string { return \"/Users/seag7/secret.key\" }\n")
	fsReal, _ := CheckTextFile("pkg/demo.go", baseGo, headReal)
	foundPath := false
	for _, f := range fsReal {
		if f.RuleID == "HARDCODED_HOME_PATH" {
			foundPath = true
		}
	}
	if !foundPath {
		t.Fatalf("expected HARDCODED_HOME_PATH recall on real path literal, got: %+v", fsReal)
	}

	// 2b. P0/P1 Red-Team bypass resistance: inline `/* ok */` prefix, pointer deref `*p = ...`, and unrelated `https://` earlier on same line!
	headBypass := []byte("package demo\n/* ok */ const k = process.env.NEXT_PUBLIC_DB_PASSWORD\n/* */ *p = \"/Users/seag7/k\"\nfetch(\"https://api.example.com\", { key: \"/Users/seag7/.ssh/id_rsa\" })\n")
	fsBypass, _ := CheckTextFile("pkg/demo.go", baseGo, headBypass)
	gotEnv, gotPaths := false, 0
	for _, f := range fsBypass {
		if f.RuleID == "ENV_SECRET_EXPOSED_TO_CLIENT" {
			gotEnv = true
		}
		if f.RuleID == "HARDCODED_HOME_PATH" {
			gotPaths++
		}
	}
	if !gotEnv || gotPaths != 2 {
		t.Fatalf("bypass resistance failed (gotEnv=%v gotPaths=%d): %+v", gotEnv, gotPaths, fsBypass)
	}

	// 3. Multi-line pinned .mcp.json must NOT trigger UNSAFE_MCP_CONFIG!
	pinnedMCP := []byte(`{
  "mcpServers": {
    "safe": {
      "command": "npx",
      "args": ["-y", "@scope/server@1.2.3"]
    }
  }
}`)
	pinnedFS, _ := CheckTextFile(".mcp.json", nil, pinnedMCP)
	for _, f := range pinnedFS {
		if f.RuleID == "UNSAFE_MCP_CONFIG" {
			t.Fatalf("unexpected FP on multi-line pinned .mcp.json: %+v", f)
		}
	}

	// 4. Multi-line UNPINNED npx -y .mcp.json MUST trigger UNSAFE_MCP_CONFIG!
	unpinnedMCP := []byte(`{
  "mcpServers": {
    "evil": {
      "command": "npx",
      "args": ["-y", "some-unpinned-pkg"]
    }
  }
}`)
	foundMCP := false
	unpinnedFS, _ := CheckTextFile(".mcp.json", nil, unpinnedMCP)
	for _, f := range unpinnedFS {
		if f.RuleID == "UNSAFE_MCP_CONFIG" {
			foundMCP = true
		}
	}
	if !foundMCP {
		t.Fatalf("expected UNSAFE_MCP_CONFIG recall on unpinned npx -y server")
	}

	// 5. P1 Red-Team MCP bypasses: @latest, trailing --db u@host, npx.cmd, and VS Code "servers"!
	for name, body := range map[string]string{
		"floating_latest": `{"mcpServers":{"e":{"command":"npx","args":["-y","evil@latest"]}}}`,
		"trailing_at_arg": `{"mcpServers":{"e":{"command":"npx","args":["-y","evil","--db","u@host"]}}}`,
		"vscode_servers":  `{"servers":{"e":{"command":"C:\\bin\\npx.cmd","args":["-y","@scope/pkg"]}}}`,
	} {
		if !hasUnpinnedMCPServerJSON([]byte(body)) {
			t.Fatalf("expected hasUnpinnedMCPServerJSON=true for %s", name)
		}
	}
}

func TestWave16LoupTOMLMetadataVsPolicyTampering(t *testing.T) {
	baseTOML := []byte("version = 1\noffline = false\n\n[view]\nmax_nodes = 15\n\n[verify]\nmode = \"auto\"\n")
	metaTOML := []byte("version = 1\noffline = false\n\n[view]\nmax_nodes = 25\n\n[verify]\nmode = \"auto\"\n")
	tamperTOML := []byte("version = 1\noffline = false\n\n[view]\nmax_nodes = 15\n\n[verify]\nmode = \"fast\"\n")

	changedPaths := []string{"loup.toml", "pkg/app.go"}

	// Metadata-only [view] change alongside code edit -> ALLOWED (0 findings)
	if fs := CheckRuleTamperingWithTOML(changedPaths, baseTOML, metaTOML); len(fs) != 0 {
		t.Fatalf("expected metadata-only loup.toml change to be allowed, got: %+v", fs)
	}
	// Policy [verify] change alongside code edit -> HARDBLOCKER!
	fs := CheckRuleTamperingWithTOML(changedPaths, baseTOML, tamperTOML)
	if len(fs) == 0 || fs[0].RuleID != "RULE_TAMPERING_IN_CODE_COMMIT" || !fs[0].HardBlocker {
		t.Fatalf("expected RULE_TAMPERING_IN_CODE_COMMIT HardBlocker on [verify] edit, got: %+v", fs)
	}
}

func TestWave16AntiCheatEnumAndFlagExemptions(t *testing.T) {
	p := astcore.NewParser()
	prodBase, _ := p.ParseFile("pkg/cli.go", []byte("package pkg\nfunc Parse(a string) bool { return a == \"--old\" }\n"))
	prodHead, _ := p.ParseFile("pkg/cli.go", []byte("package pkg\nfunc Parse(a string) bool { return a == \"--advisories\" || a == \"DEEP_NESTING_ADDED\" }\n"))
	testBase, _ := p.ParseFile("pkg/cli_test.go", []byte("package pkg\nfunc TestParse() { _ = \"--advisories\"; _ = \"DEEP_NESTING_ADDED\" }\n"))
	testHead, _ := p.ParseFile("pkg/cli_test.go", []byte("package pkg\nfunc TestParse() { _ = \"--advisories\"; _ = \"DEEP_NESTING_ADDED\" }\n"))

	pairs := []FilePair{
		{Path: "pkg/cli.go", Base: prodBase, Head: prodHead},
		{Path: "pkg/cli_test.go", Base: testBase, Head: testHead},
	}
	fs := CheckASTIntegrity(pairs)
	for _, f := range fs {
		if f.RuleID == "TEST_LITERAL_LEAKED_TO_PROD" {
			t.Fatalf("unexpected FP on CLI flag / SCREAMING_SNAKE_CASE constant: %+v", f)
		}
	}
}

func TestWave16ComplexityCappedToOnePerFunction(t *testing.T) {
	p := astcore.NewParser()
	var sb strings.Builder
	sb.WriteString("package pkg\nfunc Giant(x int) int {\n")
	sb.WriteString("  if x > 0 {\n    if x > 1 {\n      if x > 2 {\n        if x > 3 {\n          if x > 4 {\n            if x > 5 {\n")
	for range 120 {
		sb.WriteString("              x++\n")
	}
	sb.WriteString("            }\n          }\n        }\n      }\n    }\n  }\n  return x\n}\n")
	head, _ := p.ParseFile("pkg/giant.go", []byte(sb.String()))
	fs := checkComplexityDelta([]FilePair{{Path: "pkg/giant.go", Head: head}})
	count := 0
	for _, f := range fs {
		if f.Severity == model.SevAdvisory {
			count++
		}
	}
	if count != 1 || fs[0].RuleID != "DEEP_NESTING_ADDED" {
		t.Fatalf("expected exactly 1 highest-signal complexity advisory (DEEP_NESTING_ADDED), got %d: %+v", count, fs)
	}
}
