package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDetectArchetypeUnityGodotUnrealAndStdlibGo(t *testing.T) {
	// 1. Unity via ProjectSettings/ProjectVersion.txt
	uDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(uDir, "ProjectSettings"), 0o755)
	_ = os.WriteFile(filepath.Join(uDir, "ProjectSettings", "ProjectVersion.txt"), []byte("m_EditorVersion: 6000.0.1f1\n"), 0o644)
	info := DetectArchetype(uDir)
	if info.Kind != ArchetypeUnity || info.HasCLITestRunner || info.NeedsCI {
		t.Fatalf("expected Unity archetype without CLI test runner/CI, got %+v", info)
	}

	// 2. Godot via project.godot
	gDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(gDir, "project.godot"), []byte("config_version=5\n"), 0o644)
	gInfo := DetectArchetype(gDir)
	if gInfo.Kind != ArchetypeGodot || gInfo.HasCLITestRunner || gInfo.NeedsLockfile {
		t.Fatalf("expected Godot archetype, got %+v", gInfo)
	}

	// 3. Unreal via *.uproject
	unDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(unDir, "MyGame.uproject"), []byte("{}\n"), 0o644)
	unInfo := DetectArchetype(unDir)
	if unInfo.Kind != ArchetypeUnreal || unInfo.HasCLITestRunner || unInfo.NeedsLockfile {
		t.Fatalf("expected Unreal archetype, got %+v", unInfo)
	}

	// 4. Go stdlib-only repo does not require go.sum
	goDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(goDir, "go.mod"), []byte("module example.com/cli\n\ngo 1.26\n"), 0o644)
	goInfo := DetectArchetype(goDir)
	if goInfo.NeedsLockfile {
		t.Fatalf("stdlib-only go.mod should not require lockfile, got %+v", goInfo)
	}
}
