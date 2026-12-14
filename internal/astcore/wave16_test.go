package astcore

import (
	"strings"
	"testing"
)

func TestWave16MinHash5GramNoShortHelperFalseCollision(t *testing.T) {
	fnA := `func loadConfig(path string) ([]byte, error) {
	if path == "" {
		return nil, errEmpty
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return raw, nil
}`
	fnB := `func parseFlags(args []string) (int, error) {
	if len(args) == 0 {
		return 0, errNoArgs
	}
	n, err := strconv.Atoi(args[0])
	if err != nil {
		return 0, err
	}
	return n, nil
}`
	sigA, okA := ComputeMinHash(fnA)
	sigB, okB := ComputeMinHash(fnB)
	if okA && okB {
		sim := Jaccard(sigA, sigB)
		if sim >= 0.85 {
			t.Fatalf("unrelated short Go helpers should not collide at %.2f similarity", sim)
		}
	}

	// True Type-2 clone (renamed variables only) MUST still achieve high similarity!
	cloneA := strings.ReplaceAll(fnA, "path", "filePath")
	cloneA = strings.ReplaceAll(cloneA, "raw", "data")
	sigC, okC := ComputeMinHash(cloneA)
	if !okA || !okC {
		t.Fatalf("expected valid MinHash signatures for Type-2 clone pair")
	}
	if sim := Jaccard(sigA, sigC); sim < 0.85 {
		t.Fatalf("expected Type-2 clone similarity >= 0.85, got %.2f", sim)
	}
}

func TestWave16GoMatchVariableDoesNotInflateNesting(t *testing.T) {
	src := `package demo
func check(items []string) bool {
	for _, it := range items {
		match := it == "ok"
		if match {
			return true
		}
	}
	return false
}
`
	p := NewParser()
	ff, err := p.ParseFile("demo.go", []byte(src))
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range ff.Symbols {
		if s.Name == "check" {
			// for (depth 1) -> if (depth 2); `match :=` MUST NOT push depth 3!
			if s.MaxNesting > 2 {
				t.Fatalf("Go variable `match` inflated MaxNesting to %d (expected <= 2)", s.MaxNesting)
			}
			return
		}
	}
	t.Fatal("symbol `check` not found")
}

func TestWave16ExtractInvariantsRaw(t *testing.T) {
	goInvs := ExtractInvariantsRaw("pkg/save.go", []byte("// loup:invariant: Must keep atomic rename\nfunc Save() {}\n"))
	pyInvs := ExtractInvariantsRaw("pkg/save.py", []byte("# loup:invariant: Python invariant\ndef save(): pass\n"))
	if len(goInvs) != 1 || len(pyInvs) != 1 {
		t.Fatalf("expected 1 Go + 1 Python raw invariant, got go=%+v py=%+v", goInvs, pyInvs)
	}
	if !strings.Contains(goInvs[0].Text, "atomic rename") || !strings.Contains(pyInvs[0].Text, "Python invariant") {
		t.Fatalf("unexpected invariant texts: go=%+v py=%+v", goInvs, pyInvs)
	}
}
