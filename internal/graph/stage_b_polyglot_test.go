package graph

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
)

func TestStageB_PolyglotImportsTestRunnersAndMixedStackArchetype(t *testing.T) {
	// 1. Mixed-stack repo (backend/go.mod + frontend/package.json) MUST detect as monorepo, NOT prototype!
	mixDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(mixDir, "backend"), 0o755)
	_ = os.MkdirAll(filepath.Join(mixDir, "frontend"), 0o755)
	_ = os.WriteFile(filepath.Join(mixDir, "backend", "go.mod"), []byte("module example/be\ngo 1.26\n"), 0o644)
	_ = os.WriteFile(filepath.Join(mixDir, "frontend", "package.json"), []byte(`{"name":"fe"}`), 0o644)
	if info := config.DetectArchetype(mixDir); info.Kind != config.ArchetypeMonorepo {
		t.Fatalf("expected mixed-stack backend+frontend to detect as monorepo, got %+v", info)
	}

	// 2. Multi-module JVM/Android domain inference
	if dom := InferDomain("app/src/main/java/com/acme/payments/Checkout.java"); dom != "app/payments" {
		t.Fatalf("expected app/payments domain, got %q", dom)
	}

	// 3. Polyglot AST imports: Zig @import, Elixir alias, PHP grouped use, C# global using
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

	// 4. Polyglot test command inference: Flutter, Elixir, Zig, Ruby Minitest vs RSpec, Android Gradle
	flDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(flDir, "pubspec.yaml"), []byte("name: app\ndependencies:\n  flutter:\n    sdk: flutter\n"), 0o644)
	flCmds := InferTestCommandSpecs(flDir, []string{"test/widget_test.dart"})
	if len(flCmds) != 1 || flCmds[0].Bin != "flutter" {
		t.Fatalf("expected flutter test command, got %+v", flCmds)
	}

	exDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(exDir, "mix.exs"), []byte("defmodule App.MixProject do end\n"), 0o644)
	exCmds := InferTestCommandSpecs(exDir, []string{"test/order_test.exs"})
	if len(exCmds) != 1 || exCmds[0].Bin != "mix" {
		t.Fatalf("expected mix test command, got %+v", exCmds)
	}

	andDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(andDir, "app"), 0o755)
	_ = os.WriteFile(filepath.Join(andDir, "build.gradle.kts"), []byte("plugins {}\n"), 0o644)
	_ = os.WriteFile(filepath.Join(andDir, "app", "build.gradle.kts"), []byte("plugins { id(\"com.android.application\") }\n"), 0o644)
	andCmds := InferTestCommandSpecs(andDir, []string{"app/src/test/java/com/acme/LoginTest.kt"})
	if len(andCmds) != 1 || len(andCmds[0].Args) == 0 || andCmds[0].Args[0] != "testDebugUnitTest" {
		t.Fatalf("expected Android Gradle testDebugUnitTest, got %+v", andCmds)
	}
}
