package graph

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
)

func TestSpec14B_AppendDeltaRepairsTornTailAndHandlesCorruptHead(t *testing.T) {
	cacheDir := t.TempDir()
	fc := &FactsCache{
		ByContentKey: map[string]*astcore.FileFacts{
			"k0": {Path: "a.go", Lang: astcore.LangGo},
		},
	}
	if err := fc.Save(cacheDir); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if err := fc.AppendDelta(cacheDir, map[string]*astcore.FileFacts{
		"k1": {Path: "b.go", Lang: astcore.LangGo},
	}); err != nil {
		t.Fatalf("AppendDelta 1: %v", err)
	}

	// Simulate a power-loss torn tail appended to facts-delta.cbor!
	deltaPath := filepath.Join(cacheDir, FactsDeltaFileName)
	f, err := os.OpenFile(deltaPath, os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.Write([]byte{0x00, 0x00, 0x01, 0x00, 0xDE, 0xAD, 0xBE, 0xEF, 0x99})
	_ = f.Close()

	// Next AppendDelta MUST truncate the torn tail and preserve both k1 and k2!
	if err := fc.AppendDelta(cacheDir, map[string]*astcore.FileFacts{
		"k2": {Path: "c.go", Lang: astcore.LangGo},
	}); err != nil {
		t.Fatalf("AppendDelta after torn tail: %v", err)
	}
	reloaded := LoadFactsCache(cacheDir)
	if reloaded.ByContentKey["k1"] == nil || reloaded.ByContentKey["k2"] == nil {
		t.Fatalf("expected k1 and k2 after torn-tail repair, got keys=%v", len(reloaded.ByContentKey))
	}

	// Completely corrupt header (offset == 0) must return ErrDeltaNeedsCompaction!
	if err := os.WriteFile(deltaPath, []byte{0x00, 0x00, 0x00, 0x20, 0xFF, 0xFF, 0xFF, 0xFF, 0x01}, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := fc.AppendDelta(cacheDir, map[string]*astcore.FileFacts{
		"k3": {Path: "d.go", Lang: astcore.LangGo},
	}); !errors.Is(err, ErrDeltaNeedsCompaction) {
		t.Fatalf("expected ErrDeltaNeedsCompaction on corrupt offset-0 delta, got %v", err)
	}
}
