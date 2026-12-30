package rules

import (
	"fmt"
	"sync"
	"testing"
)

func TestWave37_MatchCompiledSourceConcurrent(t *testing.T) {
	cp, err := CompileStructuralPattern("go", "fmt.Errorf($MSG)")
	if err != nil {
		t.Fatalf("CompileStructuralPattern failed: %v", err)
	}
	defer cp.Close()

	src := []byte("package p\nimport \"fmt\"\nfunc f() error { return fmt.Errorf(\"boom\") }\n")
	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 10 {
				ms := MatchCompiledSource(cp, src)
				if len(ms) != 1 || ms[0].StartLine != 3 {
					errs <- fmt.Errorf("unexpected matches: %+v", ms)
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Fatal(e)
	}
}

func BenchmarkWave37_MatchCompiledSource(b *testing.B) {
	cp, err := CompileStructuralPattern("go", "fmt.Errorf($MSG)")
	if err != nil {
		b.Fatal(err)
	}
	defer cp.Close()
	src := []byte("package p\nimport \"fmt\"\nfunc f(x int) error {\n\tif x < 0 {\n\t\treturn fmt.Errorf(\"neg\")\n\t}\n\treturn nil\n}\n")
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if len(MatchCompiledSource(cp, src)) != 1 {
				b.Fatal("expected 1 match")
			}
		}
	})
}
