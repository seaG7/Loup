package docs

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWave14MirroredKBDedupAndProgressiveSkillAudit(t *testing.T) {
	dir := t.TempDir()
	// 1. Mirrored .claude/rules and .agents/rules files with identical content must load ONCE.
	ruleBody := "---\ntitle: Coding Standards\napplies_to:\n  paths: [\"packages/**\"]\n---\nAlways validate input.\n"
	for _, rel := range []string{".agents/rules/25-coding.md", ".claude/rules/25-coding.md"} {
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(ruleBody), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	notes, _ := loadDocsOnDemand(dir, []string{".agents/rules/25-coding.md", ".claude/rules/25-coding.md"}, []string{"docs/kb"})
	if len(notes) != 1 {
		t.Fatalf("expected mirrored rule files to deduplicate to 1 KBNote, got %d", len(notes))
	}

	// 2. Third-party SKILL.md counts ONLY frontmatter tokens toward startup TotalTokens and does not flag <2500 tok body.
	bigSkill := "---\nname: superpowers-brainstorm\ndescription: Helps design features before coding.\n---\n" +
		string(make([]byte, 3200))
	skillPath := filepath.Join(dir, ".agents", "skills", "brainstorm", "SKILL.md")
	if err := os.MkdirAll(filepath.Dir(skillPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(skillPath, []byte(bigSkill), 0o644); err != nil {
		t.Fatal(err)
	}
	rep := AuditContextFiles(dir, nil, nil)
	if rep.TotalTokens > 250 {
		t.Fatalf("expected progressive-disclosure SKILL.md + mirrored rules startup tokens <= 250, got %d", rep.TotalTokens)
	}
	for _, iss := range rep.Issues {
		if iss.Kind == "skill_bloat" {
			t.Fatalf("unexpected skill_bloat for 800-tok third-party skill: %+v", iss)
		}
	}
}
