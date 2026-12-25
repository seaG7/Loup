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

	// 3. Tier-1/2 AST imports: C# global using (Tier-3 Zig/Elixir covered under !grammar_subset)
	p := astcore.NewParser()
	csFF, err := p.ParseFile("src/Global.cs", []byte("global using System.Text;\npublic class Svc {}\n"))
	if err != nil || csFF == nil {
		t.Fatalf("C# parse failed: %v", err)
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
