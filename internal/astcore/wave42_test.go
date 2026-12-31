package astcore

import (
	"testing"
)

func TestWave42_B1_VueSvelteSyntheticDefaultComponent(t *testing.T) {
	p := NewParser()

	vueSrc := []byte(`<template><div class="card">Привет мир</div></template>
<script setup lang="ts">
import { ref } from 'vue'
const count = ref(0)
</script>
`)
	ff, err := p.ParseFile("src/components/UserCard.vue", vueSrc)
	if err != nil {
		t.Fatalf("ParseFile vue: %v", err)
	}
	foundDefault := false
	for _, s := range ff.Symbols {
		if s.IsDefaultExport && s.Name == "UserCard" && s.Kind == "component" && s.Exported {
			foundDefault = true
			break
		}
	}
	if !foundDefault {
		t.Fatalf("expected synthetic default component UserCard, got symbols: %+v", ff.Symbols)
	}

	// Template-only .vue (no <script>) must also synthesize default component symbol.
	tplOnly := []byte("<template><span>Static</span></template>\n")
	ff2, err := p.ParseFile("src/components/Badge.vue", tplOnly)
	if err != nil {
		t.Fatalf("ParseFile template-only vue: %v", err)
	}
	foundBadge := false
	for _, s := range ff2.Symbols {
		if s.IsDefaultExport && s.Name == "Badge" && s.Kind == "component" {
			foundBadge = true
		}
	}
	if !foundBadge {
		t.Fatalf("expected synthetic default component Badge for template-only SFC, got: %+v", ff2.Symbols)
	}

	// Svelte component
	svelteSrc := []byte(`<script lang="ts">
  export let label = "ok";
</script>
<button>{label}</button>
`)
	ff3, err := p.ParseFile("src/lib/ActionBtn.svelte", svelteSrc)
	if err != nil {
		t.Fatalf("ParseFile svelte: %v", err)
	}
	foundSvelte := false
	for _, s := range ff3.Symbols {
		if s.IsDefaultExport && s.Name == "ActionBtn" {
			foundSvelte = true
		}
	}
	if !foundSvelte {
		t.Fatalf("expected synthetic default component ActionBtn for svelte SFC, got: %+v", ff3.Symbols)
	}
}

func TestWave42_B8_ExtractSFCScriptBlockPreservesByteOffsets(t *testing.T) {
	// Include multi-byte UTF-8 characters in <template> before <script> to prove 1:1 byte-offset preservation!
	src := []byte("<template><div>Заголовок 🚀</div></template>\n<script lang=\"ts\">\nconst token = eval(\"1+1\")\n</script>\n")
	out, lang := extractSFCScriptBlock(src)
	if lang != LangTypeScript {
		t.Fatalf("expected LangTypeScript, got %s", lang)
	}
	if len(out) != len(src) {
		t.Fatalf("byte length mismatch: got %d, want %d", len(out), len(src))
	}
	needle := `eval("1+1")`
	origIdx := indexBytes(src, []byte(needle))
	outIdx := indexBytes(out, []byte(needle))
	if origIdx < 0 || origIdx != outIdx {
		t.Fatalf("byte offset mismatch for %q: orig=%d, out=%d", needle, origIdx, outIdx)
	}
}

func indexBytes(haystack, needle []byte) int {
	for i := 0; i+len(needle) <= len(haystack); i++ {
		ok := true
		for j := range needle {
			if haystack[i+j] != needle[j] {
				ok = false
				break
			}
		}
		if ok {
			return i
		}
	}
	return -1
}

func TestWave42_B7_PyASTRefsArgCountAndSpread(t *testing.T) {
	p := NewParser()
	src := []byte(`from mod import helper, variadic

helper(1, 2, 3)
variadic(1, *rest)
`)
	ff, err := p.ParseFile("app/main.py", src)
	if err != nil {
		t.Fatalf("ParseFile py: %v", err)
	}
	var gotHelper, gotVar *SymbolRef
	for i := range ff.Refs {
		r := &ff.Refs[i]
		if r.Kind != "call" {
			continue
		}
		if r.Name == "helper" {
			gotHelper = r
		}
		if r.Name == "variadic" {
			gotVar = r
		}
	}
	if gotHelper == nil || gotHelper.ArgCount != 3 || gotHelper.HasSpread {
		t.Fatalf("expected helper call ArgCount=3 HasSpread=false, got %+v", gotHelper)
	}
	if gotVar == nil || gotVar.ArgCount != 2 || !gotVar.HasSpread {
		t.Fatalf("expected variadic call ArgCount=2 HasSpread=true, got %+v", gotVar)
	}
}

func TestWave42_B10_ExactSkipLineAcrossCore3(t *testing.T) {
	p := NewParser()

	goSrc := []byte(`package foo

import "testing"

func TestAlpha(t *testing.T) {
	x := 1
	_ = x
	t.Skip("broken")
}
`)
	goFF, err := p.ParseFile("foo_test.go", goSrc)
	if err != nil {
		t.Fatalf("ParseFile go: %v", err)
	}
	if len(goFF.Tests) != 1 || goFF.Tests[0].SkipLine != 8 {
		t.Fatalf("expected Go SkipLine=8, got %+v", goFF.Tests)
	}

	pySrc := []byte(`import pytest

@pytest.mark.skip(reason="flaky")
def test_beta():
    assert 1 == 1
`)
	pyFF, err := p.ParseFile("test_beta.py", pySrc)
	if err != nil {
		t.Fatalf("ParseFile py: %v", err)
	}
	if len(pyFF.Tests) != 1 || pyFF.Tests[0].SkipLine != 3 {
		t.Fatalf("expected Python SkipLine=3, got %+v", pyFF.Tests)
	}

	tsSrc := []byte(`import { test, expect } from 'vitest'

test('gamma', () => {
  const a = 1
  test.skip()
  expect(a).toBe(1)
})
`)
	tsFF, err := p.ParseFile("gamma.test.ts", tsSrc)
	if err != nil {
		t.Fatalf("ParseFile ts: %v", err)
	}
	if len(tsFF.Tests) != 1 || tsFF.Tests[0].SkipLine != 5 {
		t.Fatalf("expected TS SkipLine=5, got %+v", tsFF.Tests)
	}
}
