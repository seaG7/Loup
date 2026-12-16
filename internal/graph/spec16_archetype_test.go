package graph

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
)

func TestSpec16UnityGodotHygieneDomainsAndTestInference(t *testing.T) {
	p := astcore.NewParser()
	for _, nonCode := range []string{
		"Assets/Materials/Wood.mat",
		"Assets/Shaders/Water.shader",
		"Assets/Scenes/Main.unity",
		"Assets/Prefabs/Player.prefab",
		"Assets/Scripts/Player.cs.meta",
		"scenes/level1.tscn",
		"resources/theme.tres",
		"project.godot",
		"mix.lock",
		"gradlew",
	} {
		if lang, ok := p.Supports(nonCode); ok {
			t.Errorf("expected %q NOT to be parsed as code, got lang=%q", nonCode, lang)
		}
		if !IsMechanicalPath(nonCode) && nonCode != "Assets/Shaders/Water.shader" && nonCode != "gradlew" {
			t.Errorf("expected %q to be classified as mechanical path", nonCode)
		}
	}

	// Unity domain mapping should NOT collapse everything into "Assets"
	if dom := InferDomain("Assets/Scripts/Combat/PlayerController.cs"); dom != "Assets/Combat" {
		t.Errorf("expected Assets/Combat domain, got %q", dom)
	}
	if dom := InferDomain("Source/MyGame/AI/EnemyBrain.cpp"); dom != "MyGame/AI" {
		t.Errorf("expected MyGame/AI domain, got %q", dom)
	}

	// Unity repos MUST NOT infer broken `dotnet test` commands!
	unityDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(unityDir, "ProjectSettings"), 0o755)
	_ = os.WriteFile(filepath.Join(unityDir, "ProjectSettings", "ProjectVersion.txt"), []byte("m_EditorVersion: 6000.0.1f1\n"), 0o644)
	cmds := InferTestCommandSpecs(unityDir, []string{"Assets/Tests/EditMode/PlayerTests.cs"})
	if len(cmds) != 0 {
		t.Fatalf("expected 0 CLI test commands for Unity repo (never broken dotnet test), got %+v", cmds)
	}
}
