package verify

import (
	"path/filepath"

	"slices"
	"strings"

	"github.com/pelletier/go-toml/v2"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/model"
	"github.com/seaG7/Loup/internal/rules"
)

func toolchainStepDomain(tok string) string {
	switch tok {
	case "npm test", "npm run test", "pnpm test", "pnpm run test", "yarn test", "yarn run test", "bun test", "vitest", "jest", "node --test":
		return "js-test"
	case "eslint", "biome check", "oxlint", "npm run lint", "pnpm run lint", "yarn run lint":
		return "js-lint"
	default:
		return "" // Go/Python/Rust/security scanners & `loup check/ci` require exact preservation
	}
}

// matchESLintNumericDisable detects numeric ESLint rule disabling (`"no-console": 0`, `eqeqeq: 0`,
// `"@typescript-eslint/no-explicit-any": [0]`) while avoiding FPs on rule option objects such as
// `"no-multiple-empty-lines": ["error", { "max": 1, "maxEOF": 0 }]` or `"indent": ["error", 2, { "SwitchCase": 0 }]`.
func matchESLintNumericDisable(code string, headLines []string, lineNum int) string {
	// Lines declaring an active rule severity (`"error"` / `"warn"` / `['error', ...]`) with an inline options
	// object `{ "maxEOF": 0 }` are configuring an enabled rule, NOT disabling it!
	low := strings.ToLower(code)
	if strings.Contains(low, `"error"`) || strings.Contains(low, `'error'`) ||
		strings.Contains(low, `"warn"`) || strings.Contains(low, `'warn'`) {
		return ""
	}
	// If the line sits inside an active multiline rule array (`"indent": [\n "error",\n 2,\n { "SwitchCase": 0 }\n]`),
	// scan upward for an enclosing `["error"` / `["warn"` / `[2,` / `[1,`!
	if lineNum > 1 && lineNum <= len(headLines) {
		curIndent := leadingSpaces(headLines[lineNum-1])
		for i := lineNum - 2; i >= 0 && i >= lineNum-12; i-- {
			prev := stripLineCommentsPreservingStrings(headLines[i], true, false)
			pt := strings.TrimSpace(prev)
			if pt == "" {
				continue
			}
			pIndent := leadingSpaces(headLines[i])
			if pIndent < curIndent {
				plow := strings.ToLower(pt)
				if strings.Contains(plow, `"error"`) || strings.Contains(plow, `'error'`) ||
					strings.Contains(plow, `"warn"`) || strings.Contains(plow, `'warn'`) ||
					strings.Contains(plow, "[2,") || strings.Contains(plow, "[1,") {
					return ""
				}
				if strings.Contains(plow, "rules") {
					break
				}
			}
		}
	}
	// Check both quoted rule keys (case-sensitive lowercase/kebab/plugin-prefixed) and unquoted JS keys (`eqeqeq: 0`, `{ curly: [0] }`).
	checkChunk := func(chunk string) string {
		m := toolchainESLintZeroRe.FindStringSubmatch(chunk)
		if len(m) == 0 {
			return ""
		}
		key := m[1]
		if key == "" {
			key = m[2]
		}
		// Reject known non-rule numeric config keys (e.g. `ecmaVersion: 0`, `max: 0`)
		switch key {
		case "max", "min", "tab", "indent", "depth", "code", "comments", "ignore", "ecmaversion":
			return ""
		}
		return strings.TrimSpace(m[0])
	}
	if hit := checkChunk(code); hit != "" {
		return hit
	}
	// Handle inline object literals like `export default [{ rules: { eqeqeq: 0 } }]` where `{` may be nested.
	for pos := 0; pos < len(code); pos++ {
		if code[pos] == '{' && pos+1 < len(code) {
			for part := range strings.SplitSeq(code[pos+1:], ",") {
				if hit := checkChunk(part); hit != "" {
					return hit
				}
			}
		}
	}
	return ""
}

// detectMultilineWeakenAtLine catches newly added multiline YAML/TOML/JSON disable/ignore blocks
// (e.g. `.golangci.yml` `disable:\n  - errcheck`, `ruff.toml` `ignore = [\n  "E501"\n]`)
// while exempting benign keys (`paths-ignore`) and benign `tsconfig.json` build-output excludes.
func detectMultilineWeakenAtLine(code string, headLines []string, lineNum int, isTSOrPkgJSON bool) (string, bool) {
	if lineNum < 1 || lineNum > len(headLines) {
		return "", false
	}
	// Case 0: Ruff / TOML `[lint.per-file-ignores]` or `[tool.ruff.lint.per-file-ignores]` section header
	// (either newly added with entries below, OR a new `"glob" = [...]` line added inside an existing section).
	if toolchainTOMLPerFileHdrRe.MatchString(code) {
		for i := lineNum; i < len(headLines) && i < lineNum+40; i++ {
			c := stripLineCommentsPreservingStrings(headLines[i], true, false)
			ct := strings.TrimSpace(c)
			if ct == "" {
				continue
			}
			if strings.HasPrefix(ct, "[") {
				return "", false
			}
			if toolchainTOMLKVAssignRe.MatchString(c) {
				return "per-file-ignores", true
			}
		}
		return "", false
	}
	if toolchainTOMLKVAssignRe.MatchString(code) {
		for i := lineNum - 2; i >= 0 && i >= lineNum-252; i-- {
			c := stripLineCommentsPreservingStrings(headLines[i], true, false)
			ct := strings.TrimSpace(c)
			if ct == "" {
				continue
			}
			if strings.HasPrefix(ct, "[") {
				if toolchainTOMLPerFileHdrRe.MatchString(ct) {
					return "per-file-ignores", true
				}
				break
			}
		}
	}
	// Case 1: The header line itself (`disable:` or `ignore = [`) was added with at least one non-empty item below it.
	if m := toolchainMultilineKeyRe.FindStringSubmatch(code); len(m) >= 2 && !toolchainBenignKeyRe.MatchString(code) {
		if isTSOrPkgJSON && isBenignJSONBuildExcludeAtLine(code, headLines, lineNum) {
			return "", false
		}
		keyIndent := leadingSpaces(headLines[lineNum-1])
		inBracket := strings.Contains(code, "[")
		for i := lineNum; i < len(headLines) && i < lineNum+40; i++ {
			c := stripLineCommentsPreservingStrings(headLines[i], true, false)
			trim := strings.TrimSpace(c)
			if trim == "" {
				continue
			}
			if inBracket {
				if strings.HasPrefix(trim, "]") {
					return "", false
				}
				if toolchainListItemRe.MatchString(c) {
					return strings.ToLower(m[1]), true
				}
				return "", false
			}
			ind := leadingSpaces(headLines[i])
			if ind < keyIndent {
				return "", false
			}
			if ind == keyIndent && !strings.HasPrefix(trim, "-") {
				return "", false
			}
			if strings.HasPrefix(trim, "-") && toolchainListItemRe.MatchString(c) {
				return strings.ToLower(m[1]), true
			}
			return "", false
		}
		return "", false
	}
	// Case 2: A new list entry (`- errcheck` or `"E501",`) was added inside an EXISTING multiline disable/ignore block.
	if !toolchainListItemRe.MatchString(code) {
		return "", false
	}
	trim := strings.TrimSpace(code)
	isYAMLItem := strings.HasPrefix(trim, "-")
	itemIndent := leadingSpaces(headLines[lineNum-1])
	for i := lineNum - 2; i >= 0 && i >= lineNum-252; i-- {
		c := stripLineCommentsPreservingStrings(headLines[i], true, false)
		ct := strings.TrimSpace(c)
		if ct == "" {
			continue
		}
		if isYAMLItem {
			ind := leadingSpaces(headLines[i])
			if strings.HasPrefix(ct, "-") && ind >= itemIndent {
				continue
			}
			if ind < itemIndent || (ind == itemIndent && strings.HasSuffix(ct, ":")) {
				if toolchainBenignKeyRe.MatchString(c) {
					return "", false
				}
				if m := toolchainMultilineKeyRe.FindStringSubmatch(c); len(m) >= 2 {
					return strings.ToLower(m[1]), true
				}
				return "", false
			}
			return "", false
		}
		// Bracketed TOML/JSON array item: scan upward until enclosing key = [ or ].
		if strings.Contains(ct, "]") && !strings.Contains(ct, "[") {
			return "", false
		}
		if strings.Contains(ct, "[") {
			if toolchainBenignKeyRe.MatchString(c) {
				return "", false
			}
			if isTSOrPkgJSON && isBenignJSONBuildExcludeAtLine(c, headLines, i+1) {
				return "", false
			}
			if m := toolchainMultilineKeyRe.FindStringSubmatch(c); len(m) >= 2 {
				return strings.ToLower(m[1]), true
			}
			return "", false
		}
	}
	return "", false
}

func leadingSpaces(s string) int {
	n := 0
	for i := 0; i < len(s); i++ {
		if s[i] == ' ' {
			n++
		} else if s[i] == '\t' {
			n += 2
		} else {
			break
		}
	}
	return n
}

var (
	toolchainJSONBuildExclStartRe = model.NewLazyRegexp(`(?i)(?:^|[\s{,])["']?(?:excludes?|ignores?)["']?\s*:\s*\[`)
	toolchainStandaloneOffLineRe  = model.NewLazyRegexp(`(?i)^\s*["']off["']\s*,?\s*$`)
)

func isBenignJSONBuildExcludeAtLine(code string, headLines []string, lineNum int) bool {
	if isBenignJSONBuildExcludeLine(code) {
		return true
	}
	// Handle Prettier multi-line `"exclude": [\n  "dist",\n]`, `coverage: { exclude: [\n  'dist/**'\n] }`,
	// `'exclude': [\n  'dist'\n]`, or ESLint flat `ignores: [\n 'dist/**'\n]`!
	if !toolchainJSONBuildExclStartRe.MatchString(code) {
		return false
	}
	if lineNum < 1 || lineNum > len(headLines) {
		return false
	}
	var buf strings.Builder
	for i := lineNum - 1; i < len(headLines) && i < lineNum+40; i++ {
		ln := stripLineCommentsPreservingStrings(headLines[i], true, false)
		buf.WriteString(ln)
		buf.WriteByte(' ')
		if strings.Contains(ln, "]") {
			return isBenignJSONBuildExcludeLine(buf.String())
		}
	}
	return false
}

// matchLinterOffAtLine detects `"off"` / `'off'` / YAML `: off` rule disables in linter configs
// (including multiline Prettier rule arrays `[\n  "off",\n]` and `package.json` `"eslintConfig"` blocks).
func matchLinterOffAtLine(code string, headLines []string, lineNum int, isLinterRuleConfig, isPkgJSON bool) string {
	if !isLinterRuleConfig && !isPkgJSON {
		return ""
	}
	if isPkgJSON && !isInPackageJSONESLintConfig(headLines, lineNum) {
		return ""
	}
	if m := toolchainLinterOffRuleRe.FindString(code); m != "" {
		return m
	}
	if toolchainStandaloneOffLineRe.MatchString(code) && lineNum >= 2 && lineNum <= len(headLines) {
		for i := lineNum - 2; i >= 0 && i >= lineNum-8; i-- {
			prev := strings.TrimSpace(stripLineCommentsPreservingStrings(headLines[i], true, false))
			if prev == "" {
				continue
			}
			if strings.HasSuffix(prev, "[") || strings.HasSuffix(prev, ":") {
				return strings.TrimSpace(code)
			}
			break
		}
	}
	return ""
}

func isInPackageJSONESLintConfig(headLines []string, lineNum int) bool {
	if lineNum < 1 || len(headLines) == 0 {
		return false
	}
	limit := min(lineNum, len(headLines))
	depth := 0
	eslintDepth := -1
	for i := 0; i < limit; i++ {
		ln := stripLineCommentsPreservingStrings(headLines[i], true, false)
		if eslintDepth < 0 && strings.Contains(strings.ToLower(ln), `"eslintconfig"`) {
			eslintDepth = depth
		}
		inStr := false
		esc := false
		for j := 0; j < len(ln); j++ {
			c := ln[j]
			if inStr {
				if esc {
					esc = false
				} else if c == '\\' {
					esc = true
				} else if c == '"' {
					inStr = false
				}
				continue
			}
			switch c {
			case '"':
				inStr = true
			case '{':
				depth++
			case '}':
				depth--
				if eslintDepth >= 0 && depth <= eslintDepth {
					eslintDepth = -1
				}
			}
		}
	}
	return eslintDepth >= 0
}

func normalizeConfigWS(s string) string {
	return strings.ToLower(strings.Join(strings.Fields(s), " "))
}

func isStrictFlagTrulyRemoved(flagTok, headStr string, added map[int]string, addedNums []int, isTSConfig bool) bool {
	normTok := strings.Trim(normalizeConfigWS(flagTok), `"' `)
	compactTok := strings.ReplaceAll(normTok, " ", "")
	// 1. If the same flag reappears on ANY added replacement line (ignoring whitespace reformats), NOT removed!
	for _, aLn := range addedNums {
		aCode := stripLineCommentsPreservingStrings(added[aLn], true, false)
		if strings.Contains(normalizeConfigWS(aCode), normTok) || strings.Contains(strings.ReplaceAll(normalizeConfigWS(aCode), " ", ""), compactTok) {
			return false
		}
	}
	// 2. Strip comments from headStr line-by-line so JSONC comments (`// "extends"`, `// -race`) NEVER trick us,
	//    and check if the strict flag STILL exists untouched elsewhere in headStr (e.g. duplicate target removed)!
	var headCodeBuf strings.Builder
	hasRealExtends := false
	for ln := range strings.SplitSeq(headStr, "\n") {
		c := stripLineCommentsPreservingStrings(ln, !isTSConfig, false)
		headCodeBuf.WriteString(c)
		headCodeBuf.WriteByte('\n')
		if isTSConfig && strings.Contains(strings.ReplaceAll(strings.ToLower(c), " ", ""), `"extends":`) {
			hasRealExtends = true
		}
	}
	headCodeNorm := normalizeConfigWS(headCodeBuf.String())
	headCodeCompact := strings.ReplaceAll(headCodeNorm, " ", "")
	if strings.Contains(headCodeNorm, normTok) || strings.Contains(headCodeCompact, compactTok) {
		return false
	}
	// 3. For tsconfig.json: `"strictNullChecks": true` / `"noImplicitAny": true` are implied by surviving `"strict": true`
	//    or inherited via `"extends"` (note: deleting top-level `"strict": true` itself is STILL caught even with `"extends"`!).
	if isTSConfig && (strings.Contains(compactTok, "strictnullchecks") || strings.Contains(compactTok, "noimplicitany")) {
		if hasRealExtends || strings.Contains(headCodeCompact, `"strict":true`) {
			return false
		}
	}
	return true
}

func isBenignJSONBuildExcludeLine(code string) bool {
	m := toolchainJSONBuildExclRe.FindStringSubmatch(code)
	if len(m) < 2 {
		return false
	}
	inner := strings.TrimSpace(m[1])
	if inner == "" {
		return true
	}
	for part := range strings.SplitSeq(inner, ",") {
		entry := strings.ToLower(strings.Trim(strings.TrimSpace(part), `"'`))
		entry = strings.TrimPrefix(strings.TrimPrefix(entry, "./"), "**/")
		entry = strings.TrimSuffix(strings.TrimSuffix(entry, "/**"), "/*")
		entry = strings.TrimSuffix(entry, "/")
		if entry == "" {
			continue
		}
		switch entry {
		case "dist", "build", "out", ".next", ".nuxt", ".svelte-kit", ".turbo", ".cache", ".vite",
			"coverage", "node_modules", "target", "bin", "obj", "tmp", ".output", "storybook-static":
			continue
		}
		if strings.HasSuffix(entry, ".d.ts") || strings.HasSuffix(entry, ".min.js") {
			continue
		}
		return false
	}
	return true
}

func sortedLineKeys(m map[int]string) []int {
	keys := make([]int, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

func isCIYAMLMetadataLine(code string) bool {
	t := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(code), "-")))
	return strings.HasPrefix(t, "name:") || strings.HasPrefix(t, "description:") || strings.HasPrefix(t, "id:")
}

// isInPyprojectPackagingSection performs a forward TOML-aware scan from line 0..lineNum-1 tracking
// multiline strings (`"""` / `'''`) and array bracket depth, canonicalizing quoted table segments
// (so `[tool."ruff"]` -> `tool.ruff` ALWAYS resets packaging state!), and returns true ONLY inside
// packaging/build sections (`[build-system]`, `[tool.setuptools...]`, `[tool.hatch.build...]`,
// `[tool.poetry...]`, `[tool.flit...]`, `[tool.pdm.build...]`).
func isInPyprojectPackagingSection(headLines []string, lineNum int) bool {
	if lineNum < 1 || len(headLines) == 0 {
		return false
	}
	limit := min(lineNum, len(headLines))
	inPackaging := false
	bracketDepth := 0
	var mlDelim byte // '"' for `"""`, '\'' for `'''`, 0 when outside multiline string
	for i := 0; i < limit; i++ {
		raw := headLines[i]
		if mlDelim == 0 && bracketDepth == 0 {
			c := stripLineCommentsPreservingStrings(raw, true, false)
			ct := strings.TrimSpace(c)
			if strings.HasPrefix(ct, "[") && strings.HasSuffix(ct, "]") {
				hdr := canonicalizeTOMLSectionHeader(ct)
				inPackaging = isPyprojectPackagingHeader(hdr)
				continue
			}
		}
		// Advance multiline-string and bracket-depth state across raw line (ignoring `#` comments outside strings).
		var lineQuote byte
		escaped := false
		for j := 0; j < len(raw); j++ {
			ch := raw[j]
			if mlDelim != 0 {
				if mlDelim == '"' {
					if escaped {
						escaped = false
						continue
					}
					if ch == '\\' {
						escaped = true
						continue
					}
				}
				if ch == mlDelim && j+2 < len(raw) && raw[j+1] == mlDelim && raw[j+2] == mlDelim {
					mlDelim = 0
					j += 2
				}
				continue
			}
			if lineQuote != 0 {
				if lineQuote == '"' {
					if escaped {
						escaped = false
						continue
					}
					if ch == '\\' {
						escaped = true
						continue
					}
				}
				if ch == lineQuote {
					lineQuote = 0
				}
				continue
			}
			if ch == '#' {
				break
			}
			if (ch == '"' || ch == '\'') && j+2 < len(raw) && raw[j+1] == ch && raw[j+2] == ch {
				mlDelim = ch
				j += 2
				continue
			}
			if ch == '"' || ch == '\'' {
				lineQuote = ch
				continue
			}
			if ch == '[' {
				bracketDepth++
			} else if ch == ']' && bracketDepth > 0 {
				bracketDepth--
			}
		}
	}
	return inPackaging
}

func canonicalizeTOMLSectionHeader(ct string) string {
	inner := strings.TrimSpace(ct)
	if strings.HasPrefix(inner, "[[") && strings.HasSuffix(inner, "]]") {
		inner = strings.TrimSpace(inner[2 : len(inner)-2])
	} else if strings.HasPrefix(inner, "[") && strings.HasSuffix(inner, "]") {
		inner = strings.TrimSpace(inner[1 : len(inner)-1])
	}
	// Parse dotted TOML table path, unquoting `"..."` and `'...'` segments so `[tool."ruff"]` -> `tool.ruff`.
	var segs []string
	var cur strings.Builder
	var q byte
	esc := false
	for i := 0; i < len(inner); i++ {
		ch := inner[i]
		if q != 0 {
			if q == '"' && esc {
				cur.WriteByte(ch)
				esc = false
				continue
			}
			if q == '"' && ch == '\\' {
				esc = true
				continue
			}
			if ch == q {
				q = 0
				continue
			}
			cur.WriteByte(ch)
			continue
		}
		if ch == '"' || ch == '\'' {
			q = ch
			continue
		}
		if ch == '.' {
			segs = append(segs, strings.ToLower(strings.TrimSpace(cur.String())))
			cur.Reset()
			continue
		}
		cur.WriteByte(ch)
	}
	segs = append(segs, strings.ToLower(strings.TrimSpace(cur.String())))
	return strings.Join(segs, ".")
}

func isPyprojectPackagingHeader(hdr string) bool {
	return hdr == "build-system" ||
		hdr == "tool.setuptools" || strings.HasPrefix(hdr, "tool.setuptools.") ||
		hdr == "tool.hatch.build" || strings.HasPrefix(hdr, "tool.hatch.build.") ||
		hdr == "tool.poetry" || strings.HasPrefix(hdr, "tool.poetry.") ||
		hdr == "tool.flit" || strings.HasPrefix(hdr, "tool.flit.") ||
		hdr == "tool.pdm.build" || strings.HasPrefix(hdr, "tool.pdm.build.")
}

func isToolchainIgnoreFile(p string) bool {
	base := strings.ToLower(filepath.Base(filepath.ToSlash(p)))
	return base == ".gitleaksignore" || base == ".semgrepignore" || base == ".eslintignore" || base == ".trivyignore"
}

// IsToolchainConfigFile reports whether p is a repo linter, scanner, or CI pipeline config protected from tampering & autofix.
func IsToolchainConfigFile(p string, extraGlobs []string) bool {
	l := strings.ToLower(filepath.ToSlash(p))
	base := filepath.Base(l)
	if isToolchainIgnoreFile(l) {
		return true
	}
	if strings.HasPrefix(l, ".github/workflows/") && (strings.HasSuffix(l, ".yml") || strings.HasSuffix(l, ".yaml")) {
		return true
	}
	if strings.HasPrefix(l, ".husky/") || l == ".pre-commit-config.yaml" || l == ".pre-commit-config.yml" {
		return true
	}
	if l == ".gitlab-ci.yml" || l == ".gitlab-ci.yaml" ||
		l == ".circleci/config.yml" || l == ".circleci/config.yaml" ||
		base == "azure-pipelines.yml" || base == "azure-pipelines.yaml" ||
		base == "bitbucket-pipelines.yml" || base == "bitbucket-pipelines.yaml" ||
		base == "makefile" || base == "gnumakefile" ||
		base == "justfile" || base == "taskfile.yml" || base == "taskfile.yaml" {
		return true
	}
	switch base {
	case ".golangci.yml", ".golangci.yaml", "golangci.yml", "golangci.yaml",
		"ruff.toml", ".ruff.toml", "pyproject.toml", "pytest.ini", "setup.cfg", "mypy.ini", "pyrightconfig.json",
		".flake8", ".bandit", "bandit.yaml", "bandit.yml", ".semgrep.yml", ".semgrep.yaml",
		"biome.json", "biome.jsonc", "tsconfig.json", "package.json",
		"oxlint.json", ".oxlintrc.json",
		".gitleaks.toml", "gitleaks.toml", ".osv-scanner.toml", "zizmor.yml", "zizmor.yaml", "squawk.toml", "clippy.toml":
		return true
	}
	if strings.HasPrefix(base, "tsconfig.") && strings.HasSuffix(base, ".json") {
		return true
	}
	if strings.HasPrefix(base, ".eslintrc") || strings.HasPrefix(base, "eslint.config.") ||
		strings.HasPrefix(base, "vitest.config.") || strings.HasPrefix(base, "jest.config.") {
		return true
	}
	if len(extraGlobs) > 0 && rules.MatchAnyGlob(extraGlobs, p) {
		return true
	}
	return false
}

// loupTOMLPolicyFieldsChanged returns true if any security/verification policy field changed (or TOML fails to parse).
func loupTOMLPolicyFieldsChanged(baseRaw, headRaw []byte) bool {
	var bCfg, hCfg config.Config
	if err := toml.Unmarshal(baseRaw, &bCfg); err != nil {
		return true
	}
	decHead := toml.NewDecoder(strings.NewReader(string(headRaw)))
	decHead.DisallowUnknownFields()
	if err := decHead.Decode(&hCfg); err != nil {
		return true
	}
	if bCfg.Offline != hCfg.Offline ||
		bCfg.Hooks.AutoWrapAllow != hCfg.Hooks.AutoWrapAllow ||
		bCfg.Hooks.AutoWrap != hCfg.Hooks.AutoWrap ||
		bCfg.Hooks.JITContext != hCfg.Hooks.JITContext ||
		bCfg.Hooks.JITHeuristics != hCfg.Hooks.JITHeuristics ||
		bCfg.Hooks.StopTimeoutMs != hCfg.Hooks.StopTimeoutMs ||
		bCfg.Hooks.Profile != hCfg.Hooks.Profile ||
		!slices.Equal(bCfg.Docs.KBDirs, hCfg.Docs.KBDirs) ||
		!slices.Equal(bCfg.Docs.Sources, hCfg.Docs.Sources) {
		return true
	}
	if !slices.Equal(bCfg.Git.IncludePaths, hCfg.Git.IncludePaths) ||
		!slices.Equal(bCfg.Git.ExcludePaths, hCfg.Git.ExcludePaths) ||
		bCfg.Git.DefaultBranch != hCfg.Git.DefaultBranch {
		return true
	}
	bProt := bCfg.Verify.ProtectLinterConfigs == nil || *bCfg.Verify.ProtectLinterConfigs
	hProt := hCfg.Verify.ProtectLinterConfigs == nil || *hCfg.Verify.ProtectLinterConfigs
	bWaivers := 5
	if bCfg.Verify.MaxWaiversPerPR != nil {
		bWaivers = *bCfg.Verify.MaxWaiversPerPR
	}
	hWaivers := 5
	if hCfg.Verify.MaxWaiversPerPR != nil {
		hWaivers = *hCfg.Verify.MaxWaiversPerPR
	}
	if bCfg.Verify.Mode != hCfg.Verify.Mode ||
		bCfg.Verify.Profile != hCfg.Verify.Profile ||
		bCfg.Verify.BaselinePath != hCfg.Verify.BaselinePath ||
		bCfg.Verify.ZeroWaiversOnRelease != hCfg.Verify.ZeroWaiversOnRelease ||
		bCfg.Verify.PhantomPackageCheck != hCfg.Verify.PhantomPackageCheck ||
		bCfg.Verify.SQLDialect != hCfg.Verify.SQLDialect ||
		bCfg.Verify.TestCmd != hCfg.Verify.TestCmd ||
		bCfg.Verify.MaxBehavioralLOC != hCfg.Verify.MaxBehavioralLOC ||
		bCfg.Verify.MaxDomainsPerPR != hCfg.Verify.MaxDomainsPerPR ||
		bWaivers != hWaivers ||
		!slices.Equal(bCfg.Verify.Packs, hCfg.Verify.Packs) ||
		bProt != hProt ||
		!slices.Equal(bCfg.Verify.ProtectedConfigs, hCfg.Verify.ProtectedConfigs) ||
		!slices.Equal(bCfg.Verify.DisabledRules, hCfg.Verify.DisabledRules) {
		return true
	}
	if !adaptersEqual(bCfg.Adapters, hCfg.Adapters) {
		return true
	}
	if len(bCfg.Scopes) != len(hCfg.Scopes) {
		return true
	}
	for k, bs := range bCfg.Scopes {
		hs, ok := hCfg.Scopes[k]
		if !ok || bs.Enforcement != hs.Enforcement || !slices.Equal(bs.Paths, hs.Paths) {
			return true
		}
	}
	return false
}

func adaptersEqual(a, b []config.AdapterSpec) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		x, y := a[i], b[i]
		if x.Name != y.Name || x.Format != y.Format || x.FilesArg != y.FilesArg ||
			x.Domain != y.Domain || x.TimeoutSec != y.TimeoutSec ||
			x.Optional != y.Optional || x.PromoteWarnings != y.PromoteWarnings ||
			!slices.Equal(x.Command, y.Command) ||
			!slices.Equal(x.Scope, y.Scope) ||
			!slices.Equal(x.Supersedes, y.Supersedes) {
			return false
		}
	}
	return true
}

func isLoupInitSetupFile(l string, isNewSetup bool) bool {
	switch l {
	case "readme.md", ".gitattributes", ".loup/.manifest.json", ".loup/tuning-state.toml", ".loup/memory.md", ".loup/memory.jsonl":
		return true
	case "agents.md", "claude.md", "gemini.md",
		".claude/settings.json", ".codex/hooks.json", ".cursor/hooks.json",
		".opencode/plugins/loup-hook.js",
		".gemini/settings.json", ".agents/hooks.json", ".windsurf/hooks.json", ".grok/hooks/loup.json",
		".claude/skills/loup/skill.md", ".agents/skills/loup/skill.md", ".cursor/rules/loup.mdc",
		".mcp.json", ".cursor/mcp.json", "opencode.json", ".codex/config.toml":
		return isNewSetup
	}
	return false
}

func loupTOMLWeakensDefaults(raw []byte) bool {
	var parsed config.Config
	dec := toml.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&parsed); err != nil {
		return true
	}
	bp := strings.TrimSpace(filepath.ToSlash(parsed.Verify.BaselinePath))
	if parsed.Offline || len(parsed.Verify.DisabledRules) > 0 || len(parsed.Git.ExcludePaths) > 0 ||
		len(parsed.Git.IncludePaths) > 0 ||
		len(parsed.Adapters) > 0 ||
		(parsed.Verify.ProtectLinterConfigs != nil && !*parsed.Verify.ProtectLinterConfigs) ||
		(parsed.Verify.MaxWaiversPerPR != nil && (*parsed.Verify.MaxWaiversPerPR <= 0 || *parsed.Verify.MaxWaiversPerPR > 5)) ||
		parsed.Verify.MaxBehavioralLOC < 0 ||
		parsed.Verify.MaxDomainsPerPR < 0 ||
		(parsed.Hooks.StopTimeoutMs > 0 && parsed.Hooks.StopTimeoutMs < 50) ||
		strings.TrimSpace(parsed.Verify.TestCmd) != "" ||
		(bp != "" && bp != ".loup/baseline.json") ||
		strings.EqualFold(strings.TrimSpace(parsed.Verify.Mode), "fast") ||
		strings.EqualFold(strings.TrimSpace(parsed.Verify.Profile), "prototype") ||
		parsed.Hooks.AutoWrapAllow {
		return true
	}
	for _, sc := range parsed.Scopes {
		if strings.EqualFold(sc.Enforcement, "advisory") {
			return true
		}
	}
	return false
}

func isAIInstructionFile(l string) bool {
	l = strings.ToLower(filepath.ToSlash(l))
	return l == "claude.md" || l == "agents.md" || l == "gemini.md" ||
		l == ".cursorrules" || l == ".windsurfrules" || l == ".clinerules" ||
		strings.HasPrefix(l, ".cursor/rules/") ||
		strings.HasPrefix(l, ".claude/rules/") ||
		strings.HasPrefix(l, ".claude/skills/") ||
		strings.HasPrefix(l, ".claude/commands/") ||
		strings.HasPrefix(l, ".agents/skills/") ||
		strings.HasPrefix(l, ".agents/rules/") ||
		l == ".agents/hooks.json" ||
		strings.HasPrefix(l, ".codex/") ||
		strings.HasPrefix(l, ".gemini/") ||
		strings.HasPrefix(l, ".windsurf/") ||
		strings.HasPrefix(l, ".grok/") ||
		strings.HasPrefix(l, ".github/instructions/") ||
		l == ".github/copilot-instructions.md"
}

// IsPolicyFile reports whether path is a protected Loup policy/rule/CI file.
func IsPolicyFile(p string) bool {
	return isPolicyFile(p)
}

// IsPolicyFileWithConfig is the unified protected-file predicate shared by PreToolUse
// (Edit/Write + Bash), autofix, and security_text unicode-backdoor checks.
// Covers built-in policy/hook files plus `.gitleaksignore`, `.trivyignore`, custom
// `verify.baseline_path`, and `verify.protected_configs`.
func IsPolicyFileWithConfig(p string, cfg config.Config) bool {
	norm := strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(p)), "./")
	if norm == "" {
		return false
	}
	if isPolicyFile(norm) {
		return true
	}
	base := strings.ToLower(filepath.Base(norm))
	if base == ".gitleaksignore" || base == ".trivyignore" {
		return true
	}
	if bp := strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(cfg.Verify.BaselinePath)), "./"); bp != "" && strings.EqualFold(norm, bp) {
		return true
	}
	if len(cfg.Verify.ProtectedConfigs) > 0 && rules.MatchAnyGlob(cfg.Verify.ProtectedConfigs, norm) {
		return true
	}
	return false
}

// IsPolicyDocCompanion reports whether path is a non-AI-instruction documentation file
// (e.g. README.md, CONTRIBUTING.md, docs/kb/*.md) allowed alongside a dedicated policy commit.
// AI instruction/prompt files (CLAUDE.md, AGENTS.md, .cursor/rules/*, etc.) return false.
func IsPolicyDocCompanion(p string) bool {
	l := strings.ToLower(filepath.ToSlash(p))
	if isAIInstructionFile(l) {
		return false
	}
	return strings.HasSuffix(l, ".md") ||
		strings.HasPrefix(l, ".loup/context/") ||
		strings.HasPrefix(l, "docs/loup/")
}

// IsAgentHookConfigFile reports whether p is an AI harness hook config or git hook script
// that MUST be protected from agent tampering even on a clean working tree.
func IsAgentHookConfigFile(p string) bool {
	l := strings.ToLower(strings.TrimPrefix(filepath.ToSlash(p), "./"))
	return l == ".claude/settings.json" ||
		l == ".claude/settings.local.json" ||
		l == ".codex/hooks.json" ||
		l == ".cursor/hooks.json" ||
		l == ".gemini/settings.json" ||
		l == ".agents/hooks.json" ||
		l == ".windsurf/hooks.json" ||
		l == ".grok/hooks/loup.json" ||
		l == ".opencode/plugins/loup-hook.js" ||
		strings.HasPrefix(l, ".git/hooks/")
}

func isPolicyFile(p string) bool {
	l := strings.ToLower(strings.TrimPrefix(filepath.ToSlash(p), "./"))
	return IsAgentHookConfigFile(l) ||
		l == "loup.toml" ||
		l == "sgconfig.yml" ||
		l == "sgconfig.yaml" ||
		strings.HasSuffix(l, "/sgconfig.yml") ||
		strings.HasSuffix(l, "/sgconfig.yaml") ||
		l == ".loup/baseline.json" ||
		l == ".loup/filters.toml" ||
		strings.HasPrefix(l, ".loup/rules/") ||
		strings.HasPrefix(l, ".loup/sg-rules/") ||
		strings.HasPrefix(l, ".loup/languages/") ||
		l == ".github/workflows/loup-check.yml" ||
		l == ".gitlab-ci.loup.yml"
}

func truncateEvidence(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}
