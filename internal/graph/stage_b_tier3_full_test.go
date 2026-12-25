//go:build !grammar_subset

package graph

import (
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
)

// TestStageB_Tier3ZigElixirImportsFullBuild verifies Tier-3 Zig/Elixir AST import extraction in full builds.
func TestStageB_Tier3ZigElixirImportsFullBuild(t *testing.T) {
	p := astcore.NewParser()
	zigFF, err := p.ParseFile("src/main.zig", []byte("const std = @import(\"std\");\nconst math = @import(\"math.zig\");\ntest \"adds\" { _ = math; }\n"))
	if err != nil || zigFF == nil {
		t.Fatalf("zig parse failed: %v", err)
	}
	foundMath := false
	for _, imp := range zigFF.Imports {
		if imp.Target == "math.zig" {
			foundMath = true
		}
	}
	if !foundMath {
		t.Fatalf("expected Zig @import(\"math.zig\") extracted, got %+v", zigFF.Imports)
	}
	if len(zigFF.Tests) == 0 {
		t.Fatalf("expected Zig inline test block extracted")
	}

	exFF, err := p.ParseFile("lib/my_app/service.ex", []byte("defmodule MyApp.Service do\n  alias MyApp.OrderItem\n  def run, do: OrderItem.new()\nend\n"))
	if err != nil || exFF == nil {
		t.Fatalf("elixir parse failed: %v", err)
	}
	foundEx := false
	for _, imp := range exFF.Imports {
		if imp.Target == "MyApp.OrderItem" {
			foundEx = true
		}
	}
	if !foundEx {
		t.Fatalf("expected Elixir alias MyApp.OrderItem extracted, got %+v", exFF.Imports)
	}
}
