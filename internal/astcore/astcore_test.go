package astcore

import "testing"

func TestGoStdlibTestingRecognizedAsL4AndTableSubcases(t *testing.T) {
	p := NewParser()
	src := []byte(`package calc

import "testing"

func TestAdd(t *testing.T) {
	tests := []struct {
		name string
		a, b int
		want int
	}{
		{name: "zero", a: 0, b: 0, want: 0},
		{name: "pos", a: 2, b: 3, want: 5},
		{name: "neg", a: -1, b: 1, want: 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.a + tc.b; got != tc.want {
				t.Errorf("got %d want %d", got, tc.want)
			}
		})
	}
}
`)
	facts, err := p.ParseFile("calc/add_test.go", src)
	if err != nil {
		t.Fatalf("ParseFile failed: %v", err)
	}
	if len(facts.Tests) != 1 {
		t.Fatalf("got %d tests, want 1", len(facts.Tests))
	}
	tc := facts.Tests[0]
	if tc.MaxStrength != StrengthL4 {
		t.Errorf("MaxStrength = %d, want L4 (%d)", tc.MaxStrength, StrengthL4)
	}
	if tc.SubcaseCount != 3 {
		t.Errorf("SubcaseCount = %d, want 3", tc.SubcaseCount)
	}
}

func TestTreeSitterTSAndPythonNodeErrorContainment(t *testing.T) {
	p := NewParser()

	tsSrc := []byte(`
import { calcFee } from "./fee";
vi.mock("./fee");
it.skip("broken test", () => {
	expect(calcFee(10)).toEqual(1);
});
function brokenSyntax( {
`)
	tsFacts, err := p.ParseFile("src/fee.test.ts", tsSrc)
	if err != nil {
		t.Fatalf("TS ParseFile error: %v", err)
	}
	if len(tsFacts.ErrorSpans) == 0 {
		t.Errorf("expected ErrorSpans for trailing broken syntax")
	}
	// Node-level Error Containment: valid test & mock BEFORE the error MUST still be extracted!
	if len(tsFacts.Tests) != 1 || !tsFacts.Tests[0].HasUncondSkip {
		t.Errorf("expected skipped test extracted despite trailing syntax error, got %+v", tsFacts.Tests)
	}
	if len(tsFacts.Signals) == 0 || tsFacts.Signals[0].Kind != "sut_mocked" {
		t.Errorf("expected sut_mocked signal extracted, got %+v", tsFacts.Signals)
	}

	pySrc := []byte(`
import pytest

@pytest.mark.skip
def test_orders(monkeypatch):
    monkeypatch.setattr(engine, "place", lambda: None)
    assert True
`)
	pyFacts, err := p.ParseFile("tests/test_orders.py", pySrc)
	if err != nil {
		t.Fatalf("Python ParseFile error: %v", err)
	}
	if len(pyFacts.Tests) != 1 || !pyFacts.Tests[0].HasUncondSkip || !pyFacts.Tests[0].HasEqualityCheat {
		t.Errorf("unexpected python test facts: %+v", pyFacts.Tests)
	}
	if len(pyFacts.Signals) == 0 || pyFacts.Signals[0].Kind != "sut_mocked" {
		t.Errorf("expected monkeypatch sut_mocked signal, got %+v", pyFacts.Signals)
	}
}

func TestMinHashType3CloneSimilarity(t *testing.T) {
	fnA := `func Calc(price int, qty int) int {
		if price <= 0 { return 0 }
		total := price * qty
		if total > 1000 { total = total - 50 }
		return total
	}`
	fnB := `func Compute(cost int, count int) int {
		if cost <= 0 { return 0 }
		sum := cost * count
		if sum > 1000 { sum = sum - 50 }
		return sum
	}`
	sigA, okA := ComputeMinHash(fnA)
	sigB, okB := ComputeMinHash(fnB)
	if !okA || !okB {
		t.Fatalf("expected valid MinHash signatures")
	}
	if sim := Jaccard(sigA, sigB); sim < 0.85 {
		t.Errorf("Jaccard similarity = %.2f, want >= 0.85 for Type-2/3 clone", sim)
	}
}

func TestRustAndSQLParsers(t *testing.T) {
	p := NewParser()

	rsSrc := []byte(`
use std::collections::HashMap;

pub struct Ledger {
    pub total: i64,
}

pub fn build_client() {
    let _ = builder().danger_accept_invalid_certs(true);
}

#[cfg(test)]
mod tests {
    #[test]
    #[ignore]
    fn test_ledger() {
        assert_eq!(1 + 1, 2);
    }
}
`)
	rsFacts, err := p.ParseFile("src/ledger.rs", rsSrc)
	if err != nil {
		t.Fatalf("Rust ParseFile failed: %v", err)
	}
	if len(rsFacts.Tests) != 1 || !rsFacts.Tests[0].HasUncondSkip || rsFacts.Tests[0].MaxStrength != StrengthL4 {
		t.Errorf("unexpected Rust test facts: %+v", rsFacts.Tests)
	}
	if len(rsFacts.Signals) == 0 || rsFacts.Signals[0].Kind != "auth_tls_downgrade" {
		t.Errorf("expected Rust TLS downgrade signal, got %+v", rsFacts.Signals)
	}

	sqlSrc := []byte(`
-- migration 001
CREATE TABLE IF NOT EXISTS public.orders (
    id BIGINT PRIMARY KEY,
    amount NUMERIC NOT NULL
);
ALTER TABLE users ADD COLUMN active BOOLEAN DEFAULT true;
`)
	sqlFacts, err := p.ParseFile("migrations/001_init.sql", sqlSrc)
	if err != nil {
		t.Fatalf("SQL ParseFile failed: %v", err)
	}
	if len(sqlFacts.Tables) != 2 || sqlFacts.Tables[0].Name != "public.orders" || sqlFacts.Tables[1].Name != "users" {
		t.Errorf("unexpected SQL tables: %+v", sqlFacts.Tables)
	}
}
