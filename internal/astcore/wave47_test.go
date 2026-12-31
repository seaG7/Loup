package astcore

import (
	"slices"
	"testing"
)

func TestWave47_C1_GoStructCompatAndStructLiteralFieldRefs(t *testing.T) {
	// 1. Additive Go struct change vs removed/retyped field
	if !IsAdditiveGoStructChange("type Config struct { Host string; Port int }", "type Config struct { Host string; Port int; Timeout int }") {
		t.Fatal("expected additive Go struct change to return true")
	}
	if IsAdditiveGoStructChange("type Config struct { Host string; Port int }", "type Config struct { Host string }") {
		t.Fatal("expected removed Go struct field to return false")
	}
	broken := DiffRemovedOrChangedGoStructFields("type Config struct { Host string; Port int }", "type Config struct { Host string; Port string }")
	if !slices.Equal(broken, []string{"Port"}) {
		t.Fatalf("expected [Port], got %v", broken)
	}

	// 2. Exact Type.Field SymbolRef emitted from Go struct literals
	p := NewParser()
	src := []byte("package app\nimport \"example.com/cfg\"\nfunc Run() any {\n\treturn cfg.Config{Host: \"localhost\", Port: 8080}\n}\n")
	ff, err := p.ParseFile("app/run.go", src)
	if err != nil {
		t.Fatalf("ParseFile: %v", err)
	}
	var fieldRefs []string
	for _, r := range ff.Refs {
		if r.Kind == "field" {
			fieldRefs = append(fieldRefs, r.Qualifier+":"+r.Name)
		}
	}
	if !slices.Contains(fieldRefs, "cfg:Config.Host") || !slices.Contains(fieldRefs, "cfg:Config.Port") {
		t.Fatalf("expected exact Go struct literal field refs cfg:Config.Host & cfg:Config.Port, got %v", fieldRefs)
	}
}
