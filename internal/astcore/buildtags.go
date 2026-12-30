package astcore

import (
	"go/build/constraint"
	"path/filepath"
	"strings"
)

// extractGoBuildTag extracts a normalized Go build constraint summary from `//go:build`,
// legacy `// +build`, and standard Go OS/arch filename suffixes (`_windows.go`, `_linux.go`, etc.)
// using Go stdlib `go/build/constraint`.
func extractGoBuildTag(relPath string, src []byte) string {
	var parts []string
	// 1. Header comments before package clause (bounded to first 120 lines)
	lines := strings.SplitN(strings.ReplaceAll(string(src), "\r\n", "\n"), "\n", 121)
	var goBuildExpr string
	var plusBuildExprs []string
	for _, raw := range lines {
		t := strings.TrimSpace(raw)
		if strings.HasPrefix(t, "package ") {
			break
		}
		if constraint.IsGoBuild(t) {
			if expr, err := constraint.Parse(t); err == nil {
				goBuildExpr = expr.String()
			}
		} else if constraint.IsPlusBuild(t) {
			if expr, err := constraint.Parse(t); err == nil {
				plusBuildExprs = append(plusBuildExprs, expr.String())
			}
		}
	}
	if goBuildExpr != "" {
		parts = append(parts, goBuildExpr)
	} else if len(plusBuildExprs) > 0 {
		parts = append(parts, strings.Join(plusBuildExprs, " && "))
	}

	// 2. Filename GOOS/GOARCH suffixes (e.g. `foo_windows.go`, `foo_linux_amd64.go`, `foo_unix.go`)
	base := strings.TrimSuffix(filepath.Base(relPath), ".go")
	base = strings.TrimSuffix(base, "_test")
	segs := strings.Split(base, "_")
	if len(segs) >= 2 {
		last := strings.ToLower(segs[len(segs)-1])
		if isKnownGoArch(last) {
			if len(segs) >= 3 && isKnownGoOS(strings.ToLower(segs[len(segs)-2])) {
				parts = append(parts, strings.ToLower(segs[len(segs)-2])+"_"+last)
			} else {
				parts = append(parts, last)
			}
		} else if isKnownGoOS(last) {
			parts = append(parts, last)
		}
	}
	return strings.Join(parts, " && ")
}

func isKnownGoOS(s string) bool {
	switch s {
	case "windows", "linux", "darwin", "unix", "freebsd", "openbsd", "netbsd", "dragonfly",
		"solaris", "illumos", "aix", "plan9", "android", "ios", "js", "wasip1", "wasm":
		return true
	}
	return false
}

func isKnownGoArch(s string) bool {
	switch s {
	case "amd64", "arm64", "386", "arm", "ppc64", "ppc64le", "mips", "mipsle", "mips64",
		"mips64le", "riscv64", "s390x", "loong64", "wasm":
		return true
	}
	return false
}
