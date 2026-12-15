package antislop_test

import (
	"context"
	"strings"
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/design"
	"github.com/seaG7/Loup/internal/model"
	"github.com/seaG7/Loup/internal/rules"
	"github.com/seaG7/Loup/internal/verify"
)

func TestSpec12BuiltinPackFixturesAllPass(t *testing.T) {
	for _, pk := range rules.BuiltinPacks() {
		if pk.Kind != "declarative" {
			continue
		}
		for _, r := range pk.Rules {
			if err := rules.Validate(r); err != nil {
				t.Fatalf("pack %s rule %s invalid: %v", pk.Name, r.ID, err)
			}
		}
		if errs := rules.RunFixtures(pk.Rules); len(errs) > 0 {
			t.Fatalf("pack %s fixtures failed: %v", pk.Name, errs)
		}
		tomlStr, err := rules.EjectPackTOML(pk.Name)
		if err != nil {
			t.Fatalf("EjectPackTOML(%s) failed: %v", pk.Name, err)
		}
		parsed, err := rules.ParseBytes(pk.Name+".toml", []byte(tomlStr))
		if err != nil {
			t.Fatalf("re-parse ejected %s.toml failed: %v", pk.Name, err)
		}
		// Zero duplicate findings when BOTH `packs = [pk.Name]` AND ejected `.loup/rules/<pk>.toml` exist!
		resolved := rules.ResolveActiveRulesWithPacks([]string{pk.Name}, parsed)
		if len(resolved) != len(pk.Rules) {
			t.Fatalf("expected 0 duplicate rules on eject override for %s, got %d vs %d", pk.Name, len(resolved), len(pk.Rules))
		}
	}
}

func TestSpec12Layer2AndLayer3ZeroFPOnCleanNextJSShadcnAndTDD(t *testing.T) {
	prof := design.Discover(map[string][]byte{
		"app/globals.css": []byte(`
@theme {
  --color-*: initial;
  --color-primary: #2563eb;
  --color-background: #ffffff;
  --color-foreground: #09090b;
  --color-border: #e4e4e7;
}
`),
		"app/layout.tsx": []byte(`const geist = Geist({ variable: "--font-geist-sans" });`),
	}, []string{"app/globals.css", "app/layout.tsx", "components/ui/button.tsx"}, "")

	// Clean production TSX: uses semantic tokens, next/font var, status emerald (no --success token),
	// multi-line <Button> with layout-only classes, and rounded-full avatar!
	cleanTSX := []byte(`import { Button } from "@/components/ui/button"

export function ProfileCard() {
  return (
    <div className="bg-background text-foreground p-4 border border-border">
      <img className="rounded-full h-10 w-10" alt="User avatar" />
      <span className="text-emerald-600">Active</span>
      <span style={{ fontFamily: "var(--font-geist-sans)" }}>Member</span>
      <Button
        variant="default"
        className="mt-4 w-full sm:flex items-center gap-2"
      >
        Save
      </Button>
    </div>
  )
}
`)
	cst := astcore.ParseCST("app/profile.tsx", cleanTSX)
	defer cst.Release()

	added := map[string]map[int]string{"app/profile.tsx": splitAddedMap(string(cleanTSX))}
	rawByPath := map[string][]byte{"app/profile.tsx": cleanTSX}
	cstByPath := map[string]*astcore.ParsedCST{"app/profile.tsx": cst}

	uiMech := verify.CheckUIMechanics(rawByPath, added, cstByPath, prof)
	if len(uiMech) != 0 {
		t.Fatalf("expected 0 Layer 2 UI findings on clean Next.js/shadcn UI, got %+v", uiMech)
	}
	// Multi-line Prettier JSX: `outline-none` on line N, `focus-visible:ring-2` on line N+1 MUST yield 0 FP!
	prettierJSX := []byte(`export function Btn() {
  return (
    <button
      className="outline-none
        focus-visible:ring-2 focus-visible:ring-ring"
    >
      Submit
    </button>
  )
}
`)
	cstPrettier := astcore.ParseCST("app/btn.tsx", prettierJSX)
	defer cstPrettier.Release()
	if pm := verify.CheckUIMechanics(
		map[string][]byte{"app/btn.tsx": prettierJSX},
		map[string]map[int]string{"app/btn.tsx": splitAddedMap(string(prettierJSX))},
		map[string]*astcore.ParsedCST{"app/btn.tsx": cstPrettier},
		prof,
	); len(pm) != 0 {
		t.Fatalf("expected 0 FP on multi-line Prettier JSX outline-none + focus-visible, got %+v", pm)
	}
	drift := verify.CheckDesignTokenDrift(rawByPath, added, cstByPath, prof)
	if len(drift) != 0 {
		t.Fatalf("expected 0 Layer 3 token-drift findings on clean UI, got %+v", drift)
	}

	// Verify Layer 3 catches real restyle + raw hex + arbitrary px with nearest scale hint!
	sloppyTSX := []byte(`import { Button } from "@/components/ui/button"
export function Sloppy() {
  return (
    <div className="bg-[#2563eb] p-[17px]">
      <Button
        className="mt-2 bg-purple-600 rounded-full"
      >Go</Button>
    </div>
  )
}
`)
	cstSlop := astcore.ParseCST("app/sloppy.tsx", sloppyTSX)
	defer cstSlop.Release()
	driftSlop := verify.CheckDesignTokenDrift(
		map[string][]byte{"app/sloppy.tsx": sloppyTSX},
		map[string]map[int]string{"app/sloppy.tsx": splitAddedMap(string(sloppyTSX))},
		map[string]*astcore.ParsedCST{"app/sloppy.tsx": cstSlop},
		prof,
	)
	seen := make(map[string]bool)
	for _, f := range driftSlop {
		seen[f.RuleID] = true
	}
	for _, want := range []string{"RAW_COLOR_BYPASS", "ARBITRARY_DESIGN_VALUE", "UI_COMPONENT_RESTYLE"} {
		if !seen[want] {
			t.Fatalf("expected %s on sloppy UI, got %+v", want, driftSlop)
		}
	}
}

func TestSpec12CopySlopENRUAndZeroFPOnCleanProse(t *testing.T) {
	copyPack, ok := rules.GetPack("copy-slop")
	if !ok {
		t.Fatal("copy-slop pack missing")
	}

	// 1. Must catch Cyrillic `Ё/ё` with `×`, while allowing `1920×1080`, `width × height`, and `<button aria-label="Close">×</button>`
	slopMD := []byte("Надёжность × Лёгкость для продакшена.\n\nЭто не просто инструмент — а революционный прорыв, который выступает в качестве бесшовного решения.")
	cleanMD := []byte("Canvas 1920×1080 (width × height) and <button aria-label=\"Close\">×</button>.\nLoup runs locally in pure Go — fast and robust.\n```ts\n// Скорость × Качество inside code block is ignored\n```\n")

	slopFindings := rules.Evaluate(copyPack.Rules, rules.EvalContext{
		ChangedFiles: []string{"docs/pitch.md"},
		RawByPath:    map[string][]byte{"docs/pitch.md": slopMD},
	})
	seenSlop := make(map[string]bool)
	for _, f := range slopFindings {
		seenSlop[f.RuleID] = true
	}
	if !seenSlop["COPY_PROSE_TIMES_SIGN"] || !seenSlop["COPY_SLOP_CLUSTER"] {
		t.Fatalf("expected COPY_PROSE_TIMES_SIGN and COPY_SLOP_CLUSTER on EN/RU slop, got %+v", slopFindings)
	}

	cleanFindings := rules.Evaluate(copyPack.Rules, rules.EvalContext{
		ChangedFiles: []string{"docs/clean.md"},
		RawByPath:    map[string][]byte{"docs/clean.md": cleanMD},
	})
	if len(cleanFindings) != 0 {
		t.Fatalf("expected 0 copy-slop findings on clean prose/dimensions/code block, got %+v", cleanFindings)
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

	findings := verify.CheckCodeSlop(pairs, nil, raws, added, nil, false)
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

	// Verify Layer 3 emits 0 findings when repo has NO semantic design tokens
	emptyProf := model.DesignProfile{}
	if res := verify.CheckDesignTokenDrift(raws, added, nil, emptyProf); len(res) != 0 {
		t.Fatalf("expected 0 Layer 3 findings in repo without design tokens, got %+v", res)
	}
	// Verify Design Capsule is strictly empty on non-UI files
	if design.IsUIFile("internal/verify/engine.go") || !design.IsUIFile("src/components/Hero.tsx") {
		t.Fatalf("unexpected design.IsUIFile classification")
	}
	// Smoke check verify.Run with packs active flows cleanly into VerificationReceipt.PacksActive
	cfg := config.Default()
	cfg.Verify.Packs = []string{"ui-slop", "copy-slop"}
	rep, err := verify.Run(context.Background(), nil, astcore.NewParser(), nil, verify.Options{
		Config: cfg,
	})
	if err != nil {
		t.Fatalf("verify.Run with packs failed: %v", err)
	}
	rec := verify.BuildVerificationReceipt(rep, "test", "a", "b", "c", nil)
	if strings.Join(rec.PacksActive, ",") != "ui-slop,copy-slop" {
		t.Fatalf("expected VerificationReceipt.PacksActive=[ui-slop copy-slop], got %v", rec.PacksActive)
	}
}

func splitAddedMap(s string) map[int]string {
	m := make(map[int]string)
	for i, ln := range strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n") {
		m[i+1] = ln
	}
	return m
}
