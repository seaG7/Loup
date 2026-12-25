package astcore

import "testing"

func TestSymSpanIndexParityWithLinear(t *testing.T) {
	// Mix nested classes/methods, unsorted fallback symbols, equal-StartLine ties, and cross-overlapping spans.
	syms := []SymbolDecl{
		{Name: "OuterClass", StartLine: 1, EndLine: 200},
		{Name: "MethodB", StartLine: 50, EndLine: 80},
		{Name: "MethodA", StartLine: 10, EndLine: 40},
		{Name: "InnerLambda", StartLine: 20, EndLine: 30},
		{Name: "SameStartNarrow", StartLine: 10, EndLine: 15},
		{Name: "EqualSpanFirst", StartLine: 120, EndLine: 130},
		{Name: "EqualSpanSecond", StartLine: 125, EndLine: 135},
		{Name: "DupExactSpanA", StartLine: 150, EndLine: 160},
		{Name: "DupExactSpanB", StartLine: 150, EndLine: 160},
		{Name: "CrossOverlap", StartLine: 70, EndLine: 110},
		{Name: "MalformedInverted", StartLine: 185, EndLine: 180},
		{Name: "TailFunc", StartLine: 210, EndLine: 220},
	}
	idx := newSymSpanIndex(syms)
	for line := 0; line <= 230; line++ {
		want := findEnclosingSymIdx(syms, line)
		got := idx.find(line)
		if got != want {
			t.Fatalf("line %d: symSpanIndex.find=%d, want linear=%d", line, got, want)
		}
	}
}
