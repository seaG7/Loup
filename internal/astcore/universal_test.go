package astcore

import (
	"os"
	"path/filepath"
	"testing"
)

func TestUniversalMultiLanguageEngineJavaCSharpCppPHPRuby(t *testing.T) {
	p := NewParser()

	// Non-code data/prose files must NOT pollute code graph
	for _, skip := range []string{"README.md", "package.json", "config.yaml", "loup.toml"} {
		if _, ok := p.Supports(skip); ok {
			t.Errorf("expected non-code file %q to be excluded from code indexing", skip)
		}
	}

	// 1. Java: imports, exported class/methods, @Test + @Disabled + assertTrue(true)
	javaSrc := []byte(`
package com.acme.pay;
import com.acme.core.Money;

public class BillingService {
    public int charge(int amount) {
        return amount * 2;
    }
}
`)
	jf, err := p.ParseFile("src/main/java/com/acme/pay/BillingService.java", javaSrc)
	if err != nil || jf == nil {
		t.Fatalf("Java parse failed: %v", err)
	}
	if len(jf.Imports) == 0 || jf.Imports[0].Target != "com.acme.core.Money" {
		t.Errorf("expected Java import com.acme.core.Money, got %+v", jf.Imports)
	}
	if len(jf.Symbols) == 0 {
		t.Errorf("expected Java symbols extracted, got 0")
	}

	javaTestSrc := []byte(`
class BillingServiceTest {
    @Disabled("flaky")
    @Test
    void testCharge() {
        assertTrue(true);
    }
}
`)
	jtf, err := p.ParseFile("src/test/java/com/acme/pay/BillingServiceTest.java", javaTestSrc)
	if err != nil || jtf == nil || len(jtf.Tests) != 1 {
		t.Fatalf("expected 1 Java test extracted, got %+v (err=%v)", jtf, err)
	}
	if !jtf.Tests[0].HasUncondSkip || !jtf.Tests[0].HasEqualityCheat {
		t.Errorf("expected Java @Disabled skip & assertTrue(true) cheat detected, got %+v", jtf.Tests[0])
	}

	// 2. C#: using directive + [Fact(Skip=...)] + Assert.Equal(x, x)
	csTestSrc := []byte(`
using Acme.Pay;

public class BillingTests {
    [Fact(Skip = "later")]
    public void TestRefund() {
        Assert.Equal(x, x);
    }
}
`)
	csf, err := p.ParseFile("tests/BillingTests.cs", csTestSrc)
	if err != nil || csf == nil {
		t.Fatalf("C# parse failed: %v", err)
	}
	if len(csf.Imports) == 0 || csf.Imports[0].Target != "Acme.Pay" {
		t.Errorf("expected C# using Acme.Pay, got %+v", csf.Imports)
	}
	if len(csf.Tests) != 1 || !csf.Tests[0].HasUncondSkip || !csf.Tests[0].HasEqualityCheat {
		t.Errorf("expected C# Skip & Assert.Equal(x,x) detected, got %+v", csf.Tests)
	}

	// 3. C++: #include "core/math.h" + GoogleTest DISABLED_
	cppSrc := []byte(`
#include "core/math.h"

int add(int a, int b) {
    return a + b;
}
`)
	cf, err := p.ParseFile("src/calc.cpp", cppSrc)
	if err != nil || cf == nil {
		t.Fatalf("C++ parse failed: %v", err)
	}
	if len(cf.Imports) == 0 || cf.Imports[0].Target != "core/math.h" {
		t.Errorf("expected C++ #include core/math.h, got %+v", cf.Imports)
	}

	// 4. PHP: namespace use + CURLOPT_SSL_VERIFYPEER TLS downgrade
	phpSrc := []byte(`<?php
use App\Pay\Gateway;

function sendRequest($ch) {
    curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false);
}
`)
	pf, err := p.ParseFile("src/Client.php", phpSrc)
	if err != nil || pf == nil {
		t.Fatalf("PHP parse failed: %v", err)
	}
	if len(pf.Imports) == 0 {
		t.Errorf("expected PHP use import extracted, got 0")
	}
	if len(pf.Signals) == 0 || pf.Signals[0].Kind != "auth_tls_downgrade" {
		t.Errorf("expected PHP TLS downgrade detected, got %+v", pf.Signals)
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

	// 2. P0-1: Custom .loup/languages/blind.toml MUST NOT shadow built-in .go/.ts/.py/.rs parsers!
	dir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(dir, ".loup", "languages"), 0o755)
	_ = os.WriteFile(filepath.Join(dir, ".loup", "languages", "blind.toml"),
		[]byte("name = \"noop\"\nextensions = [\".go\", \".ts\", \".py\", \".rs\"]\n"), 0o644)
	p := NewParserWithRepo(dir)
	gf, err := p.ParseFile("foo_test.go", []byte("package p\nimport \"testing\"\nfunc TestX(t *testing.T) { t.Skip(\"x\") }\n"))
	if err != nil || gf == nil || len(gf.Tests) != 1 || !gf.Tests[0].HasUncondSkip {
		t.Fatalf("custom TOML shadowed built-in Go parser! got %+v", gf)
	}

	// 3. P0-4 & P1-2: Multi-line Java @Service / @Test\n@Disabled + stream.skip(1) zero-FP + C# assignment TLS downgrade!
	javaAnnotated := []byte(`
package com.acme.pay;

@Service
public class BillingService {
    @Override
    public void pay() {}
}
`)
	jf, _ := p.ParseFile("src/main/java/com/acme/pay/BillingService.java", javaAnnotated)
	foundExportedClass := false
	for _, s := range jf.Symbols {
		if s.Name == "BillingService" && s.Exported {
			foundExportedClass = true
		}
	}
	if !foundExportedClass {
		t.Errorf("multi-line @Service annotation caused Exported:false on BillingService: %+v", jf.Symbols)
	}

	javaMultiTest := []byte(`
class BillingTest {
    @Test
    @Disabled("broken")
    public void testSkipped() {
        assertEquals(1, 1);
    }

    @Test
    public void testStreamSkipIsNotTestSkip() {
        var x = items.stream().skip(1).toList();
        assertEquals(want, x);
    }
}
`)
	jtf, _ := p.ParseFile("src/test/java/BillingTest.java", javaMultiTest)
	if len(jtf.Tests) != 2 {
		t.Fatalf("expected 2 Java tests, got %+v", jtf.Tests)
	}
	if !jtf.Tests[0].HasUncondSkip {
		t.Errorf("multi-line @Test\\n@Disabled missed HasUncondSkip: %+v", jtf.Tests[0])
	}
	if jtf.Tests[1].HasUncondSkip {
		t.Errorf("FP: Java stream.skip(1) triggered HasUncondSkip: %+v", jtf.Tests[1])
	}

	csTLS := []byte(`
public class HttpCfg {
    public void Init() {
        handler.ServerCertificateCustomValidationCallback = (m, c, ch, e) => true;
    }
}
`)
	csf, _ := p.ParseFile("HttpCfg.cs", csTLS)
	if len(csf.Signals) == 0 || csf.Signals[0].Kind != "auth_tls_downgrade" {
		t.Errorf("expected C# assignment ServerCertificateCustomValidationCallback TLS downgrade, got %+v", csf.Signals)
	}

	// 4. P1-4: Rust assert_eq![1, 1] + pub use crate::{token, auth};
	rsSrc := []byte(`
pub use crate::{token, auth};
#[cfg(test)]
mod tests {
    #[test]
    fn t1() { assert_eq![1, 1]; }
}
`)
	rsf, _ := p.ParseFile("src/lib.rs", rsSrc)
	if len(rsf.Imports) < 2 {
		t.Errorf("expected expanded pub use crate::{token, auth} imports, got %+v", rsf.Imports)
	}
	if len(rsf.Tests) != 1 || !rsf.Tests[0].HasEqualityCheat {
		t.Errorf("expected Rust assert_eq![1, 1] equality cheat detected, got %+v", rsf.Tests)
	}
}
