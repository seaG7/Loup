package graph

import (
	"os"
	"path/filepath"
	"testing"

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

	// 3. Test command inference: Gradle runner
	andDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(andDir, "app"), 0o755)
	_ = os.WriteFile(filepath.Join(andDir, "build.gradle.kts"), []byte("plugins {}\n"), 0o644)
	_ = os.WriteFile(filepath.Join(andDir, "app", "build.gradle.kts"), []byte("plugins { id(\"com.android.application\") }\n"), 0o644)
	andCmds := InferTestCommandSpecs(andDir, []string{"app/src/test/java/com/acme/LoginTest.kt"})
	if len(andCmds) != 1 || len(andCmds[0].Args) == 0 || andCmds[0].Args[0] != "testDebugUnitTest" {
		t.Fatalf("expected Android Gradle testDebugUnitTest, got %+v", andCmds)
	}
}
