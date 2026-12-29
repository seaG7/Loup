package astcore

import (
	"os"
	"path/filepath"
	"testing"
)

func TestNonCodeFilesExcludedFromCoreParser(t *testing.T) {
	p := NewParser()

	// Non-code data/prose files must NOT pollute code graph
	for _, skip := range []string{"README.md", "package.json", "config.yaml", "loup.toml"} {
		if _, ok := p.Supports(skip); ok {
			t.Errorf("expected non-code file %q to be excluded from code indexing", skip)
		}
	}
}

func TestCustomRepoLanguageExtension1CBSLZeroRecompile(t *testing.T) {
	dir := t.TempDir()
	langDir := filepath.Join(dir, ".loup", "languages")
	if err := os.MkdirAll(langDir, 0o755); err != nil {
		t.Fatal(err)
	}
	bslTOML := `
name = "bsl"
extensions = [".bsl", ".os"]
line_comments = ["//"]
case_insensitive = true
block_open = ["Процедура", "Функция", "Если", "Для", "Пока", "Попытка"]
block_close = ["КонецПроцедуры", "КонецФункции", "КонецЕсли", "КонецЦикла", "КонецПопытки"]

[[symbols]]
kind = "func"
pattern = '(?i)^\s*(?:Процедура|Функция)\s+([A-Za-zА-Яа-яЁё0-9_]+)\s*\('
export_pattern = '(?i)\)\s*Экспорт(?:\s|$)'

[[tests]]
pattern = '(?i)^\s*Процедура\s+(Тест[A-Za-zА-Яа-яЁё0-9_]+)\s*\('
skip_pattern = '(?i)(?:^|[^A-Za-zА-Яа-яЁё0-9_])Пропустить(?:[^A-Za-zА-Яа-яЁё0-9_]|$)'
assert_pattern = '(?i)ПроверитьРавенство\s*\('
`
	if err := os.WriteFile(filepath.Join(langDir, "bsl.toml"), []byte(bslTOML), 0o644); err != nil {
		t.Fatal(err)
	}

	p := NewParserWithRepo(dir)
	if lang, ok := p.Supports("src/CommonModules/Биллинг.bsl"); !ok || lang != "bsl" {
		t.Fatalf("expected custom .bsl language supported, got lang=%q ok=%v", lang, ok)
	}

	bslCode := []byte(`// Модуль биллинга
Функция РассчитатьСумму(Цена, Количество) Экспорт
	Если Цена < 0 Тогда
		Возврат 0;
	КонецЕсли;
	Возврат Цена * Количество;
КонецФункции

Процедура ВнутреннийХелпер()
	// локальный
КонецПроцедуры

Процедура ТестРасчета()
	ПроверитьРавенство(РассчитатьСумму(10, 2), 20);
КонецПроцедуры
`)
	bf, err := p.ParseFile("src/CommonModules/Биллинг.bsl", bslCode)
	if err != nil || bf == nil {
		t.Fatalf("BSL parse failed: %v", err)
	}
	if len(bf.Symbols) < 2 {
		t.Fatalf("expected >=2 BSL symbols, got %+v", bf.Symbols)
	}
	if bf.Symbols[0].Name != "РассчитатьСумму" || !bf.Symbols[0].Exported || bf.Symbols[0].EndLine != 7 {
		t.Errorf("unexpected exported BSL symbol: %+v", bf.Symbols[0])
	}
	if bf.Symbols[1].Name != "ВнутреннийХелпер" || bf.Symbols[1].Exported {
		t.Errorf("expected unexported BSL helper, got %+v", bf.Symbols[1])
	}
	if len(bf.Tests) != 1 || bf.Tests[0].Name != "ТестРасчета" || bf.Tests[0].AssertCount != 1 {
		t.Errorf("unexpected BSL test extraction: %+v", bf.Tests)
	}
}

func TestWave2RedTeamFixesPolyglotAndSecurity(t *testing.T) {
	// 1. P0-3: IsTestFile MUST NOT misclassify Audit.java / Credit.java / Permit.java / Contest.java!
	for _, prod := range []string{"Audit.java", "Credit.java", "Permit.java", "Contest.java", "Latest.kt", "Protest.cs"} {
		if IsTestFile(prod) {
			t.Errorf("FP: production file %q misclassified as test file", prod)
		}
	}
	for _, tst := range []string{"BillingTest.java", "OrderIT.java", `src\test\java\Foo.java`, "UserTests.cs"} {
		if !IsTestFile(tst) {
			t.Errorf("missed genuine test file %q", tst)
		}
	}

	// 2. P0-1: Custom .loup/languages/blind.toml MUST NOT shadow built-in Core-3 (.go/.ts/.py) parsers!
	dir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(dir, ".loup", "languages"), 0o755)
	_ = os.WriteFile(filepath.Join(dir, ".loup", "languages", "blind.toml"),
		[]byte("name = \"noop\"\nextensions = [\".go\", \".ts\", \".py\"]\n"), 0o644)
	p := NewParserWithRepo(dir)
	gf, err := p.ParseFile("foo_test.go", []byte("package p\nimport \"testing\"\nfunc TestX(t *testing.T) { t.Skip(\"x\") }\n"))
	if err != nil || gf == nil || len(gf.Tests) != 1 || !gf.Tests[0].HasUncondSkip {
		t.Fatalf("custom TOML shadowed built-in Go parser! got %+v", gf)
	}
}
