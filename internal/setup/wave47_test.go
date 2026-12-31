package setup

import "testing"

func TestWave47_S4_AllFourSkillTemplatesUnder140Tokens(t *testing.T) {
	templates := map[string]string{
		"claude":   claudeSkillMD(true),
		"cursor":   cursorRuleMDC(true),
		"windsurf": windsurfRuleMD(true),
		"cline":    clineRuleMD(true),
	}
	for name, body := range templates {
		tokEst := (len(body) + 3) / 4
		if tokEst > 140 {
			t.Errorf("skill template %s exceeds 140-token budget: ~%d tok (%d bytes)\n%s", name, tokEst, len(body), body)
		}
	}
}
