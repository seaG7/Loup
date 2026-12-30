package rules

import (
	"testing"

	"github.com/seaG7/Loup/internal/model"
)

func FuzzCompileGlobAndParseTOML(f *testing.F) {
	f.Add("internal/**/*.go", "internal/rules/glob.go", `[[rules]]
id = "no-raw-sql"
kind = "ast_pattern"
scope = ["internal/**"]
pattern = "db.Exec($Q)"
severity = "blocker"
`)
	f.Add("!vendor/**", "vendor/pkg/a.go", `[[rules]]
id = "dag"
kind = "boundary_deny"
scope = ["a/**"]
deny_targets = ["b/**"]
`)
	f.Add("**/*.{ts,tsx}", "src/App.tsx", "")

	f.Fuzz(func(t *testing.T, pattern, samplePath, tomlSrc string) {
		if len(pattern) > 512 || len(samplePath) > 512 || len(tomlSrc) > 16*1024 {
			return
		}
		gs := CompileGlobSet([]string{pattern})
		_ = gs.Match(samplePath)
		_ = gs.HasNegationMatch(samplePath)
		_, _ = ParseBytes("fuzz.toml", []byte(tomlSrc))
	})
}

func FuzzMatchStructuralCST(f *testing.F) {
	f.Add(uint8(0), "db.Exec($Q)", []byte("package app\nfunc F() { db.Exec(\"SELECT 1\") }\n"))
	f.Add(uint8(1), "eval($CODE)", []byte("export function run(x: string) { return eval(x); }\n"))
	f.Add(uint8(2), "subprocess.Popen($CMD, shell=True)", []byte("import subprocess\nsubprocess.Popen('ls', shell=True)\n"))

	langs := []struct {
		name string
		path string
	}{
		{"go", "app/fuzz.go"},
		{"ts", "src/fuzz.ts"},
		{"py", "app/fuzz.py"},
	}
	f.Fuzz(func(t *testing.T, langIdx uint8, pattern string, src []byte) {
		if len(pattern) == 0 || len(pattern) > 512 || len(src) > 16*1024 {
			return
		}
		l := langs[int(langIdx)%len(langs)]
		r := model.RuleSpec{
			ID:      "fuzz-cst",
			Kind:    model.RuleASTPattern,
			Lang:    l.name,
			Pattern: pattern,
		}
		_, _ = MatchStructuralSource(r, l.path, src)
	})
}
