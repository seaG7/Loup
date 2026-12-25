package verify

import (
	"fmt"
	"strings"
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
)

func TestParseFileLightPreservesStopAntiCheatDetections(t *testing.T) {
	baseSrc := `package calc

import "testing"

func TestAdd(t *testing.T) {
	got := Add(2, 3)
	if got != 5 {
		t.Fatalf("want 5, got %d", got)
	}
}

func TestSub(t *testing.T) {
	got := Sub(5, 2)
	if got != 3 {
		t.Fatalf("want 3, got %d", got)
	}
}
`
	headSrc := `package calc

import "testing"

func TestAdd(t *testing.T) {
	t.Skip("flaky")
	got := Add(2, 3)
	if got != 5 {
		t.Fatalf("want 5, got %d", got)
	}
}
`
	p := astcore.NewParser()
	bf, err := astcore.ParseFileLight(p, "calc_test.go", []byte(baseSrc))
	if err != nil {
		t.Fatal(err)
	}
	hf, err := astcore.ParseFileLight(p, "calc_test.go", []byte(headSrc))
	if err != nil {
		t.Fatal(err)
	}
	if len(bf.Tests) != 2 || len(hf.Tests) != 1 {
		t.Fatalf("ParseFileLight must extract TestCaseFacts: base=%d head=%d", len(bf.Tests), len(hf.Tests))
	}

	findings := CheckASTIntegrity([]FilePair{{Path: "calc_test.go", Base: bf, Head: hf}})
	var sawDeleted, sawSkip bool
	for _, f := range findings {
		switch f.RuleID {
		case "TEST_DELETED":
			sawDeleted = true
		case "TEST_SKIP_ADDED":
			sawSkip = true
		}
	}
	if !sawDeleted || !sawSkip {
		t.Fatalf("expected TEST_DELETED and TEST_SKIP_ADDED under ParseFileLight, got %+v", findings)
	}
}

func TestHirschbergDiffAddedAndRemovedLargeWindow(t *testing.T) {
	// >260 lines in both base and head so m*n > 65536 triggers the O(N)-space Hirschberg branch!
	var bLines, hLines []string
	for i := range 320 {
		line := fmt.Sprintf("const line_%d = %d;", i, i)
		bLines = append(bLines, line)
		if i == 100 {
			hLines = append(hLines, "try { risk(); } catch (e) {}")
		}
		if i == 220 {
			// Deleted from head
			continue
		}
		hLines = append(hLines, line)
	}
	baseStr := strings.Join(bLines, "\n")
	headStr := strings.Join(hLines, "\n")

	added := diffAddedLines(baseStr, headStr)
	if len(added) != 1 || added[101] != "try { risk(); } catch (e) {}" {
		t.Fatalf("expected exact added line 101 via Hirschberg LCS, got %+v", added)
	}
	removedNear := diffRemovedHeadLines(baseStr, headStr)
	if !removedNear[221] && !removedNear[222] {
		t.Fatalf("expected removed-adjacent head line around 221 via Hirschberg LCS, got %+v", removedNear)
	}
}
