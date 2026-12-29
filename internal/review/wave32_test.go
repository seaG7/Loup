package review

import (
	"testing"

	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/model"
)

func TestWave32_ReviewStructBreakingGuardLineAndSARIFFingerprints(t *testing.T) {
	// 1. Additive Go struct field is non-breaking, but deleting/retyping an exported field IS breaking!
	addField := SurfaceDeltaItem{
		Kind:      "export",
		Action:    "changed",
		BeforeSig: "type Config struct { Host string; Port int }",
		AfterSig:  "type Config struct { Host string; Port int; Timeout int }",
	}
	if isBreakingSurfaceDelta(addField) {
		t.Fatalf("expected additive Go struct field to be non-breaking")
	}
	delField := SurfaceDeltaItem{
		Kind:      "export",
		Action:    "changed",
		BeforeSig: "type Config struct { Host string; Port int }",
		AfterSig:  "type Config struct { Host string }",
	}
	if !isBreakingSurfaceDelta(delField) {
		t.Fatalf("expected deleted exported Go struct field to be BREAKING")
	}
	retypeField := SurfaceDeltaItem{
		Kind:      "export",
		Action:    "changed",
		BeforeSig: "type Config struct { Host string; Port int }",
		AfterSig:  "type Config struct { Host string; Port string }",
	}
	if !isBreakingSurfaceDelta(retypeField) {
		t.Fatalf("expected retyped exported Go struct field to be BREAKING")
	}
	// Reviewer 32 MUST-FIX #5 regressions: multi-name fields, embedded pointers/qualified types, `+more`, generics!
	multiNameEq := SurfaceDeltaItem{
		Kind:      "export",
		Action:    "changed",
		BeforeSig: "type Pt struct { X, Y int }",
		AfterSig:  "type Pt struct { X int; Y int; Z int }",
	}
	if isBreakingSurfaceDelta(multiNameEq) {
		t.Fatalf("expected expanding `X, Y int` -> `X int; Y int; Z int` to be additive non-breaking")
	}
	delEmbedded := SurfaceDeltaItem{
		Kind:      "export",
		Action:    "changed",
		BeforeSig: "type Wrap struct { *Base; io.Reader }",
		AfterSig:  "type Wrap struct { io.Reader }",
	}
	if !isBreakingSurfaceDelta(delEmbedded) {
		t.Fatalf("expected deleting embedded `*Base` to be BREAKING")
	}
	delMore := SurfaceDeltaItem{
		Kind:      "export",
		Action:    "changed",
		BeforeSig: "type Big struct { A int; +more }",
		AfterSig:  "type Big struct { A int }",
	}
	if !isBreakingSurfaceDelta(delMore) {
		t.Fatalf("expected disappearing `+more` truncation marker to be conservative BREAKING")
	}
	genChange := SurfaceDeltaItem{
		Kind:      "export",
		Action:    "changed",
		BeforeSig: "type Box[T any] struct { V T }",
		AfterSig:  "type Box[T comparable] struct { V T }",
	}
	if !isBreakingSurfaceDelta(genChange) {
		t.Fatalf("expected generic type constraint change to be BREAKING")
	}

	// 2. guard_removed reports the actual removed guard line (not hardcoded line 1) and skips brand-new files!
	baseGo := []byte("package p\n\nfunc Check(a, b int) int {\n\tif a < 0 {\n\t\treturn 0\n\t}\n\tif b < 0 {\n\t\treturn 0\n\t}\n\treturn a + b\n}\n")
	headGo := []byte("package p\n\nfunc Check(a, b int) int {\n\treturn a + b\n}\n")
	deltas := computeASTBehavioralDeltas(
		[]gitrepo.FileChange{
			{Path: "p.go", Kind: gitrepo.ChangeModified},
			{Path: "new.go", Kind: gitrepo.ChangeAdded},
		},
		nil, nil,
		map[string][]byte{"p.go": baseGo},
		map[string][]byte{"p.go": headGo, "new.go": []byte("package p\nimport \"os\"\nfunc F() { _ = os.WriteFile(\"a\", nil, 0644) }\n")},
	)
	foundGuard := false
	for _, d := range deltas {
		if d.File == "new.go" {
			t.Fatalf("brand-new file should not emit behavioral delta: %+v", d)
		}
		if d.Kind == "guard_removed" {
			foundGuard = true
			if d.Line <= 1 {
				t.Fatalf("expected guard_removed to report actual guard line > 1, got %d", d.Line)
			}
		}
	}
	if !foundGuard {
		t.Fatalf("expected guard_removed delta on p.go, got %+v", deltas)
	}

	// 3. SARIF 2.1.0 duplicate rule+file+message produces DISTINCT partialFingerprints!
	sarif := BuildSARIF210([]model.Finding{
		{RuleID: "R1", Severity: model.SevBlocker, File: "a.go", Line: 10, Message: "same msg"},
		{RuleID: "R1", Severity: model.SevBlocker, File: "a.go", Line: 40, Message: "same msg"},
	}, "test")
	runs := sarif["runs"].([]map[string]any)
	results := runs[0]["results"].([]map[string]any)
	fp1 := results[0]["partialFingerprints"].(map[string]string)["primaryLocationLineHash"]
	fp2 := results[1]["partialFingerprints"].(map[string]string)["primaryLocationLineHash"]
	if fp1 == "" || fp2 == "" || fp1 == fp2 {
		t.Fatalf("expected distinct SARIF partialFingerprints for same-file duplicate findings, got fp1=%q fp2=%q", fp1, fp2)
	}
}
