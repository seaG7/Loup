package antislop_test

import (
	"context"
	"strings"
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/rules"
	"github.com/seaG7/Loup/internal/verify"
)

func TestSpec12BuiltinPackFixturesAllPass(t *testing.T) {
	pk, ok := rules.GetPack("code-slop-strict")
	if !ok || pk.Kind != "preset" {
		t.Fatalf("expected code-slop-strict built-in preset, got ok=%v pk=%+v", ok, pk)
	}
	for _, p := range rules.BuiltinPacks() {
		if p.Kind != "declarative" {
			continue
		}
		if errs := rules.RunFixtures(p.Rules); len(errs) > 0 {
			t.Fatalf("pack %s fixtures failed: %v", p.Name, errs)
		}
	}
}

func TestWave2B_CopySlopRemoved(t *testing.T) {
	// UI/copy slop packs were pruned under Kill Switch while code-slop-strict stays active.
	cases := []struct {
		pack string
		want bool
	}{
		{"copy-slop", false},
		{"ui-slop", false},
		{"code-slop-strict", true},
	}
	for _, tc := range cases {
		t.Run(tc.pack, func(t *testing.T) {
			if _, ok := rules.GetPack(tc.pack); ok != tc.want {
				t.Fatalf("GetPack(%q) ok=%v, want %v", tc.pack, ok, tc.want)
			}
		})
	}
}

func TestSpec12CodeSlopChatbotStubDebugAndZeroFPOnCLIAndTDD(t *testing.T) {
	// CLI `cmd/` files must be exempt from PROD_DEBUG_LEFTOVER
	cliCode := []byte("package main\nfunc main() {\n\tfmt.Println(\"DEBUG starting\")\n}\n")
	// Prod library file with chatbot residue + standalone console.log (autofixable!)
	libCode := []byte("// Certainly! Here is the updated handler.\nexport function run(x: number) {\n  console.log(x);\n  return x + 1;\n}\n")

	pairs := []verify.FilePair{
		{Path: "cmd/tool/main.go", Head: &astcore.FileFacts{Path: "cmd/tool/main.go", Lang: "go"}},
		{Path: "src/service.ts", Head: &astcore.FileFacts{Path: "src/service.ts", Lang: "typescript"}},
	}
	raws := map[string][]byte{
		"cmd/tool/main.go": cliCode,
		"src/service.ts":   libCode,
	}
	added := map[string]map[int]string{
		"cmd/tool/main.go": splitAddedMap(string(cliCode)),
		"src/service.ts":   splitAddedMap(string(libCode)),
	}

	findings := verify.CheckCodeSlop(pairs, raws, added, nil, false)
	hasChatbot := false
	hasDebugFix := false
	for _, f := range findings {
		if f.File == "cmd/tool/main.go" && f.RuleID == "PROD_DEBUG_LEFTOVER" {
			t.Fatalf("cmd/ CLI path must be exempt from PROD_DEBUG_LEFTOVER: %+v", f)
		}
		if f.RuleID == "CHATBOT_RESIDUE" {
			hasChatbot = true
		}
		if f.RuleID == "PROD_DEBUG_LEFTOVER" && f.Fix != nil {
			hasDebugFix = true
		}
	}
	if !hasChatbot || !hasDebugFix {
		t.Fatalf("expected CHATBOT_RESIDUE + autofixable PROD_DEBUG_LEFTOVER, got %+v", findings)
	}

	// Smoke check verify.Run with code-slop-strict pack flows cleanly into VerificationReceipt.PacksActive
	cfg := config.Default()
	cfg.Verify.Packs = []string{"code-slop-strict"}
	rep, err := verify.Run(context.Background(), nil, astcore.NewParser(), nil, verify.Options{
		Config: cfg,
	})
	if err != nil {
		t.Fatalf("verify.Run with packs failed: %v", err)
	}
	rec := verify.BuildVerificationReceipt(rep, "test", "a", "b", "c", nil)
	if strings.Join(rec.PacksActive, ",") != "code-slop-strict" {
		t.Fatalf("expected VerificationReceipt.PacksActive=[code-slop-strict], got %v", rec.PacksActive)
	}
}

func TestWave2B_PlaceholderUniversal(t *testing.T) {
	added := map[string]map[int]string{
		"src/profile.ts": {4: `export const demoUser = "Sarah Chen";`},
	}
	findings := verify.CheckCodeSlop(nil, nil, added, nil, false)
	if len(findings) != 1 || findings[0].RuleID != "PLACEHOLDER_PERSONA_IN_PROD" {
		t.Fatalf("expected universal PLACEHOLDER_PERSONA_IN_PROD in CheckCodeSlop, got %+v", findings)
	}
}

func splitAddedMap(s string) map[int]string {
	m := make(map[int]string)
	for i, ln := range strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n") {
		m[i+1] = ln
	}
	return m
}
