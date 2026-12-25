package rules

import "testing"

func TestWave15GlobSetParity(t *testing.T) {
	globs := []string{
		"Library/**",
		"Assets/Plugins/**",
		"!Assets/Plugins/MyCore/**",
		"src/**/*.{gen,pb}.ts",
		"dist/**",
	}
	gs := CompileGlobSet(globs)
	cases := []string{
		"Library/Cache/foo.cs",
		"Assets/Plugins/Vendor/A.cs",
		"Assets/Plugins/MyCore/B.cs",
		"src/api/user.gen.ts",
		"src/api/user.pb.ts",
		"src/api/user.ts",
		"dist/bundle.js",
		"app/main.go",
	}
	for _, p := range cases {
		want := MatchAnyGlob(globs, p)
		got := gs.Match(p)
		if got != want {
			t.Errorf("GlobSet.Match(%q) = %v, want %v", p, got, want)
		}
		wantNeg := HasNegationMatch(globs, p)
		gotNeg := gs.HasNegationMatch(p)
		if gotNeg != wantNeg {
			t.Errorf("GlobSet.HasNegationMatch(%q) = %v, want %v", p, gotNeg, wantNeg)
		}
	}
}
