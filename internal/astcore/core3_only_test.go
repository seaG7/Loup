package astcore

import "testing"

func TestCore3OnlyNoUniversalFallback(t *testing.T) {
	p := NewParser()
	cases := []struct {
		name     string
		relPath  string
		src      string
		wantNil  bool
		wantLang string
	}{
		{
			name:    "php_unsupported_without_custom_lang",
			relPath: "app/Billing.php",
			src:     "<?php\nfunction charge() { return 1; }\n",
			wantNil: true,
		},
		{
			name:    "zig_unsupported_without_custom_lang",
			relPath: "src/main.zig",
			src:     "const std = @import(\"std\");\npub fn main() void {}\n",
			wantNil: true,
		},
		{
			name:     "go_core3_supported",
			relPath:  "pkg/calc.go",
			src:      "package pkg\nfunc Add(a, b int) int { return a + b }\n",
			wantLang: "go",
		},
		{
			name:     "py_core3_supported",
			relPath:  "pkg/calc.py",
			src:      "def add(a, b):\n    return a + b\n",
			wantLang: "python",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ff, err := p.ParseFile(tc.relPath, []byte(tc.src))
			if err != nil {
				t.Fatalf("ParseFile(%s) unexpected error: %v", tc.relPath, err)
			}
			if tc.wantNil {
				if ff != nil {
					t.Fatalf("expected nil FileFacts for non-Core-3 %s, got %+v", tc.relPath, ff)
				}
				return
			}
			if ff == nil || string(ff.Lang) != tc.wantLang {
				t.Fatalf("ParseFile(%s) = %+v, want lang=%q", tc.relPath, ff, tc.wantLang)
			}
		})
	}
}
