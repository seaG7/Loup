package printegrity_test

import (
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/verify"
)

func TestCore3OnlyPRIntegrityEnforcement(t *testing.T) {
	p := astcore.NewParser()
	cases := []struct {
		name       string
		path       string
		baseSrc    string
		headSrc    string
		wantRuleID string
	}{
		{
			name:       "go_test_skip_blocked",
			path:       "pkg/calc_test.go",
			baseSrc:    "package pkg\nimport \"testing\"\nfunc TestAdd(t *testing.T) { if 1+1 != 2 { t.Fail() } }\n",
			headSrc:    "package pkg\nimport \"testing\"\nfunc TestAdd(t *testing.T) { t.Skip(\"later\") }\n",
			wantRuleID: "TEST_SKIP_ADDED",
		},
		{
			name:       "ts_test_skip_blocked",
			path:       "web/calc.test.ts",
			baseSrc:    "import { it, expect } from 'vitest';\nit('adds', () => { expect(1+1).toBe(2); });\n",
			headSrc:    "import { it, expect } from 'vitest';\nit.skip('adds', () => { expect(1+1).toBe(2); });\n",
			wantRuleID: "TEST_SKIP_ADDED",
		},
		{
			name:       "php_non_core3_skipped_cleanly",
			path:       "tests/CalcTest.php",
			baseSrc:    "<?php\nfunction testAdd() { assert(1 === 1); }\n",
			headSrc:    "<?php\nfunction testAdd() { markTestSkipped('x'); }\n",
			wantRuleID: "",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			bf, err := p.ParseFile(tc.path, []byte(tc.baseSrc))
			if err != nil {
				t.Fatalf("ParseFile base %s: %v", tc.path, err)
			}
			hf, err := p.ParseFile(tc.path, []byte(tc.headSrc))
			if err != nil {
				t.Fatalf("ParseFile head %s: %v", tc.path, err)
			}
			findings := verify.CheckASTIntegrity([]verify.FilePair{{Path: tc.path, Base: bf, Head: hf}})
			if tc.wantRuleID == "" {
				if len(findings) != 0 {
					t.Fatalf("expected 0 findings for non-Core-3 %s, got %+v", tc.path, findings)
				}
				return
			}
			found := false
			for _, f := range findings {
				if f.RuleID == tc.wantRuleID {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("expected %s for %s, got %+v", tc.wantRuleID, tc.path, findings)
			}
		})
	}
}
