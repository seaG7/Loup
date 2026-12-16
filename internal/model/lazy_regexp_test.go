package model

import (
	"sync"
	"testing"
)

func TestLazyRegexpConcurrentAndMethods(t *testing.T) {
	re := NewLazyRegexp(`(?i)foo-(\d+)`)
	if re.re != nil {
		t.Fatalf("expected regexp to remain uncompiled before first use")
	}
	if re.String() != `(?i)foo-(\d+)` {
		t.Fatalf("String() mismatch: %q", re.String())
	}
	if re.re != nil {
		t.Fatalf("String() must not trigger compilation")
	}

	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if !re.MatchString("FOO-42") {
				t.Errorf("MatchString failed")
			}
			m := re.FindStringSubmatch("bar foo-99 baz")
			if len(m) != 2 || m[1] != "99" {
				t.Errorf("FindStringSubmatch failed: %v", m)
			}
			if got := re.ReplaceAllString("a foo-1 b FOO-2", "X"); got != "a X b X" {
				t.Errorf("ReplaceAllString failed: %q", got)
			}
			if idx := re.FindAllStringIndex("foo-1 foo-2", -1); len(idx) != 2 {
				t.Errorf("FindAllStringIndex failed: %v", idx)
			}
		}()
	}
	wg.Wait()
	if re.Regexp() == nil {
		t.Fatalf("expected compiled regexp after use")
	}
}
