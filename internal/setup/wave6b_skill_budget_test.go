package setup

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seaG7/Loup/internal/config"
)

func TestWave6B_CompactSkillUnder120TokensAnd150StartupBudget(t *testing.T) {
	if got := config.Default().Docs.StartupTokenBudget; got != 150 {
		t.Fatalf("config.Default().Docs.StartupTokenBudget = %d, want 150", got)
	}
	if !strings.Contains(defaultLoupTOML(0, "minimal"), "startup_token_budget = 150") {
		t.Errorf("defaultLoupTOML must emit startup_token_budget = 150")
	}

	for _, hasMCP := range []bool{false, true} {
		for _, hasCLI := range []bool{false, true} {
			sk := claudeSkillMD(hasMCP, hasCLI)
			toks := len(sk) / 4
			if toks > 120 {
				t.Errorf("claudeSkillMD(mcp=%v, cli=%v) is ~%d tok (> 120 tok budget):\n%s", hasMCP, hasCLI, toks, sk)
			}
			if !strings.Contains(sk, "Use native file read/grep") {
				t.Errorf("claudeSkillMD missing explicit anti-trigger")
			}
			if strings.Contains(sk, "loup remember") {
				t.Errorf("claudeSkillMD still uses deprecated `loup remember` instead of `loup kb add`")
			}

			mdc := cursorRuleMDC(hasMCP, hasCLI)
			mdcToks := len(mdc) / 4
			if mdcToks > 120 {
				t.Errorf("cursorRuleMDC(mcp=%v, cli=%v) is ~%d tok (> 120 tok budget):\n%s", hasMCP, hasCLI, mdcToks, mdc)
			}
		}
	}

	// Verify committed repo `.agents/skills/loup/SKILL.md` stays <= 120 tok
	repoSkill := filepath.Join("..", "..", ".agents", "skills", "loup", "SKILL.md")
	if raw, err := os.ReadFile(repoSkill); err == nil {
		if toks := len(raw) / 4; toks > 120 {
			t.Errorf("repo .agents/skills/loup/SKILL.md is ~%d tok (> 120 tok budget)", toks)
		}
	}
}
