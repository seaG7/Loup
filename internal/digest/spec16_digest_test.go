package digest

import (
	"strings"
	"testing"

	"github.com/seaG7/Loup/internal/model"
)

func TestParseRawLogMSBuildUnityAndExtractFiles(t *testing.T) {
	raw := `Assets/Scripts/Player.cs(42,13): error CS0103: The name 'Foo' does not exist in the current context [C:\repo\Assembly-CSharp.csproj]
Assets/Scripts/Enemy.cs(18,7): error CS0103: The name 'Foo' does not exist in the current context [C:\repo\Assembly-CSharp.csproj]
`
	b := ParseRawLog([]byte(raw))
	if len(b.Failures) != 1 || b.Failures[0].Occurrences != 2 {
		t.Fatalf("expected identical CS0103 errors across files to collapse to 1 cluster (occurrences=2), got %+v", b.Failures)
	}
	if b.Failures[0].FailureClass != model.FailCompileType {
		t.Fatalf("expected FailCompileType, got %s", b.Failures[0].FailureClass)
	}

	// Verify ExtractFailureFiles supports Python tracebacks, MSBuild/Unity, and tsc!
	multi := strings.Join([]string{
		`File "bot/engine.py", line 88, in run`,
		`Assets/Scripts/Player.cs(42,13): error CS0103: boom`,
		`src/ui/Button.tsx(12,4): error TS2322: mismatch`,
	}, "\n")
	files := ExtractFailureFiles(multi, 8)
	want := map[string]bool{
		"bot/engine.py":            true,
		"Assets/Scripts/Player.cs": true,
		"src/ui/Button.tsx":        true,
	}
	for _, f := range files {
		delete(want, f)
	}
	if len(want) > 0 {
		t.Fatalf("ExtractFailureFiles missed files %v (got %v)", want, files)
	}
}
