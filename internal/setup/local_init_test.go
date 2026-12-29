package setup

import (
	"testing"

	"github.com/seaG7/Loup/internal/config"
)

func TestInitLocalWithOptionsProducesValidLocalTOML(t *testing.T) {
	cacheDir := t.TempDir()
	files, err := InitLocalWithOptions(cacheDir, "minimal", false, false)
	if err != nil {
		t.Fatalf("InitLocalWithOptions failed: %v", err)
	}
	if len(files) == 0 {
		t.Fatalf("expected local.toml path returned")
	}
	if err := config.ValidateLocalOverrides(cacheDir); err != nil {
		t.Fatalf("InitLocalWithOptions generated invalid local.toml: %v", err)
	}
}
