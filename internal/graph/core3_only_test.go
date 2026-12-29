package graph

import (
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
)

func TestCore3OnlyGraphBuildIgnoresNonCore3Extensions(t *testing.T) {
	p := astcore.NewParser()
	cases := []struct {
		name      string
		relPath   string
		src       string
		wantNode  bool
		wantLang  string
	}{
		{
			name:     "zig_skipped",
			relPath:  "src/main.zig",
			src:      "const util = @import(\"util.zig\");\npub fn main() void {}\n",
			wantNode: false,
		},
		{
			name:     "elixir_skipped",
			relPath:  "lib/app.ex",
			src:      "defmodule App do\n  def run, do: :ok\nend\n",
			wantNode: false,
		},
		{
			name:     "ts_core3_indexed",
			relPath:  "src/app.ts",
			src:      "export function run(): number { return 1; }\n",
			wantNode: true,
			wantLang: "ts",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ff, err := p.ParseFile(tc.relPath, []byte(tc.src))
			if err != nil {
				t.Fatalf("ParseFile(%s) error: %v", tc.relPath, err)
			}
			var files []*astcore.FileFacts
			if ff != nil {
				files = append(files, ff)
			}
			g := Build(t.TempDir(), files)
			_, ok := g.FileNodeID(tc.relPath)
			if ok != tc.wantNode {
				t.Fatalf("FileNodeID(%s) ok=%v, want %v", tc.relPath, ok, tc.wantNode)
			}
			if tc.wantNode && (ff == nil || string(ff.Lang) != tc.wantLang) {
				t.Fatalf("expected lang=%q, got %+v", tc.wantLang, ff)
			}
		})
	}
}
