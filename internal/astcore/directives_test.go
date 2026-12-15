package astcore

import "testing"

func TestExtractInvariantsIgnoresMidSentenceDocComments(t *testing.T) {
	src := []byte(`package foo
// Parse ` + "`// loup:invariant: <text>`" + ` comments cleanly.
// Real invariant below:
// loup:invariant: Never mutate shared cache without lock
func Bar() {}
`)
	invs := ExtractInvariantsRaw("foo.go", src)
	if len(invs) != 1 || invs[0].Text != "Never mutate shared cache without lock" {
		t.Fatalf("expected exactly 1 anchored invariant (ignoring doc comment mention), got: %+v", invs)
	}
}
