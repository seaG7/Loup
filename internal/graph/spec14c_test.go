package graph

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSpec14C_InferTestCommandSpecsStructuredAndWrapperFlag(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "gradlew"), []byte("#!/bin/sh\n"), 0o755)

	specs := InferTestCommandSpecs(dir, []string{"internal/api/auth_test.go", "src/test/java/OrderTest.java"})
	if len(specs) != 2 {
		t.Fatalf("expected 2 structured test specs, got %+v", specs)
	}
	if specs[0].Bin != "go" || len(specs[0].Args) != 2 || specs[0].Args[0] != "test" || specs[0].Args[1] != "./internal/api" || specs[0].UsesLocalWrapper {
		t.Fatalf("unexpected Go test spec: %+v", specs[0])
	}
	if !specs[1].UsesLocalWrapper {
		t.Fatalf("expected gradle wrapper UsesLocalWrapper=true, got %+v", specs[1])
	}
}
