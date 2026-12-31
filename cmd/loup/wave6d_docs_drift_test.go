package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestWave6D_ReadmeNoMarketingDriftAndMatches12CanonicalCommands enforces honest documentation
// aligned with the 12 canonical CLI commands, 5-grammar Core-3 slim binary, 4 Tier-1 harnesses, and CLI-first zero-MCP design.
func TestWave6D_ReadmeNoMarketingDriftAndMatches12CanonicalCommands(t *testing.T) {
	canonical := []string{
		"loup init", "loup doctor", "loup check", "loup ci",
		"loup ctx", "loup test", "loup wrap", "loup map",
		"loup review", "loup stats", "loup kb", "loup hook",
	}
	bannedStale := []string{
		"202+ Languages",
		"202+ языка",
		"6-tool",
		"8 native harnesses",
		"8 нативных системах",
		"loup tune",
		"loup wt",
		"internal/tune",
	}

	for _, rel := range []string{"README.md", "README.ru.md"} {
		raw, err := os.ReadFile(filepath.Join("..", "..", rel))
		if err != nil {
			t.Fatalf("read %s: %v", rel, err)
		}
		text := string(raw)
		for _, cmd := range canonical {
			if !strings.Contains(text, cmd) {
				t.Errorf("%s missing canonical command %q", rel, cmd)
			}
		}
		for _, stale := range bannedStale {
			if strings.Contains(text, stale) {
				t.Errorf("%s contains stale marketing/removed-feature claim %q", rel, stale)
			}
		}
		if rel == "README.md" && !strings.Contains(text, "## Limitations & Where Loup Is Not Needed") {
			t.Errorf("README.md missing honest Limitations section")
		}
		if rel == "README.ru.md" && !strings.Contains(text, "## Ограничения и где инструмент не нужен") {
			t.Errorf("README.ru.md missing honest Limitations section")
		}
	}
}
