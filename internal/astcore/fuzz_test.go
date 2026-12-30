package astcore

import "testing"

func FuzzParseCore3(f *testing.F) {
	f.Add(uint8(0), []byte("package pkg\nimport \"fmt\"\nfunc Main[T any](x T) { fmt.Println(x) }\n"))
	f.Add(uint8(1), []byte("import React from 'react';\nexport interface User { id: string; name?: string; }\nexport const App = () => <div />;\n"))
	f.Add(uint8(2), []byte("from dataclasses import dataclass\n@dataclass\nclass Order:\n    id: int\n    def charge(self):\n        return self.id\n"))
	f.Add(uint8(3), []byte("<script setup lang=\"ts\">\nexport const x = 1;\n</script>\n<template>{{ x }}</template>\n"))
	f.Add(uint8(4), []byte("<script lang=\"ts\">\nexport let count = 0;\n</script>\n<p>{count}</p>\n"))

	p := NewParser()
	paths := []string{
		"pkg/fuzz.go",
		"src/fuzz.tsx",
		"app/fuzz.py",
		"src/fuzz.vue",
		"src/fuzz.svelte",
		"pkg/fuzz_test.go",
		"src/fuzz.test.tsx",
		"tests/test_fuzz.py",
	}
	f.Fuzz(func(t *testing.T, langIdx uint8, src []byte) {
		if len(src) > 32*1024 {
			return
		}
		rel := paths[int(langIdx)%len(paths)]
		_, _ = p.ParseFile(rel, src)
	})
}
