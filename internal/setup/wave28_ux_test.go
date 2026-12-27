package setup

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seaG7/Loup/internal/config"
)

func TestWave28DoctorThresholdsAndClineWindsurfSupport(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Default()

	// 1. Unified context_budget thresholds: PASS <= 150, GAP 151..800, RISK > 800
	_ = os.WriteFile(filepath.Join(dir, "AGENTS.md"), []byte(strings.Repeat("word ", 50)), 0o644) // ~62 tok -> PASS
	_ = os.WriteFile(filepath.Join(dir, "CLAUDE.md"), []byte(strings.Repeat("word ", 200)), 0o644) // ~250 tok -> GAP
	items := RunDoctorWithTrackedCount(dir, cfg, nil, 10)
	gotStatus := make(map[string]string)
	for _, it := range items {
		if it.Check == "context_budget" {
			if strings.HasPrefix(it.Message, "AGENTS.md") {
				gotStatus["AGENTS.md"] = it.Status
			} else if strings.HasPrefix(it.Message, "CLAUDE.md") {
				gotStatus["CLAUDE.md"] = it.Status
			}
		}
	}
	if gotStatus["AGENTS.md"] != "PASS" || gotStatus["CLAUDE.md"] != "GAP" {
		t.Fatalf("expected AGENTS=PASS, CLAUDE=GAP, got %+v", gotStatus)
	}

	_ = os.WriteFile(filepath.Join(dir, "CLAUDE.md"), []byte(strings.Repeat("word ", 800)), 0o644) // ~1000 tok -> RISK
	items2 := RunDoctorWithTrackedCount(dir, cfg, nil, 10)
	for _, it := range items2 {
		if it.Check == "context_budget" && strings.HasPrefix(it.Message, "CLAUDE.md") && it.Status != "RISK" {
			t.Fatalf("expected >800 tok CLAUDE.md to be RISK, got %s", it.Status)
		}
	}

	// 2. Cline (.clinerules/*.md) and Windsurf (.windsurfrules, .windsurf/rules/*.md) audited & skill-installed
	if err := os.MkdirAll(filepath.Join(dir, ".clinerules"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, ".windsurf", "rules"), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(dir, ".clinerules", "style.md"), []byte("# Cline rule\nKeep handlers thin.\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, ".windsurfrules"), []byte("# Windsurf\nUse typed errors.\n"), 0o644)

	written, err := InstallSkillAuto(dir, false)
	if err != nil {
		t.Fatalf("InstallSkillAuto: %v", err)
	}
	joined := strings.Join(written, ",")
	if !strings.Contains(joined, ".clinerules/loup.md") || !strings.Contains(joined, ".windsurf/rules/loup.md") {
		t.Fatalf("expected Cline & Windsurf skill files installed, got %v", written)
	}
	removed := UninstallSkillAndMCP(dir)
	remJoined := strings.Join(removed, ",")
	if !strings.Contains(remJoined, ".clinerules/loup.md") || !strings.Contains(remJoined, ".windsurf/rules/loup.md") {
		t.Fatalf("expected Cline & Windsurf skill files uninstalled, got %v", removed)
	}

	// 3. Blocker regression: UninstallSkillAndMCP MUST NEVER delete a user's regular `.clinerules` file!
	fileClineDir := t.TempDir()
	clineFile := filepath.Join(fileClineDir, ".clinerules")
	if err := os.WriteFile(clineFile, []byte("Do not delete me.\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_ = UninstallSkillAndMCP(fileClineDir)
	if _, err := os.Stat(clineFile); err != nil {
		t.Fatalf("DATA LOSS: UninstallSkillAndMCP deleted regular .clinerules file: %v", err)
	}
}
