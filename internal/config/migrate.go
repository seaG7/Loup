package config

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/pelletier/go-toml/v2"
)

// MigrateResult describes deprecated keys/sections cleaned from a TOML config buffer.
type MigrateResult struct {
	Changed bool
	Output  []byte
	Removed []string
}

var deprecatedConfigSections = map[string]bool{
	"search": true,
	"design": true,
	"mutate": true,
	"mcp":    true,
}

var deprecatedConfigKeys = map[string]map[string]bool{
	"docs": {
		"output_mode":      true,
		"sync_agent_rules": true,
		"tier2_docs_mode":  true,
	},
	"verify": {
		"blockers":              true,
		"mutate_on_release":     true,
		"auto_mutate_high_risk": true,
		"builtin_taint":         true,
		"mutate_cmd":            true,
		"design_system_path":    true,
	},
	"view": {
		"output_dir": true,
	},
	"hooks": {
		"jit_design_capsule": true,
		"auto_wrap_git":      true,
	},
}

var deprecatedLocalKeys = map[string]map[string]bool{
	"docs": {
		"output_mode":      true,
		"sync_agent_rules": true,
		"tier2_docs_mode":  true,
	},
	"view": {
		"output_dir": true,
	},
	"hooks": {
		"jit_design_capsule": true,
		"auto_wrap_git":      true,
	},
}

var deprecatedVerifyPacks = map[string]bool{
	"ui-slop":   true,
	"copy-slop": true,
}

// MigrateConfigBytes surgically removes known deprecated sections, keys, and pack entries
// from `loup.toml` while preserving all comments, formatting, and user keys.
// Fails safely without returning Output if the migrated TOML does not pass strict Config validation.
func MigrateConfigBytes(raw []byte) (MigrateResult, error) {
	res := migrateTOMLBytes(raw, deprecatedConfigKeys, true, false)
	if !res.Changed {
		return res, nil
	}
	if err := validateStrictConfigBytes(res.Output); err != nil {
		return MigrateResult{}, fmt.Errorf("migrated loup.toml failed validation: %w", err)
	}
	return res, nil
}

// MigrateLocalOverridesBytes surgically removes known deprecated sections/keys from
// `<cacheDir>/local.toml` (e.g. `[docs] output_mode = "ephemeral"`, `hooks.auto_wrap_git`, `[design]`, `[search]`),
// dropping orphaned empty deprecated-only headers like `[docs]` while preserving comments and valid user keys.
func MigrateLocalOverridesBytes(raw []byte) (MigrateResult, error) {
	res := migrateTOMLBytes(raw, deprecatedLocalKeys, false, true)
	if !res.Changed {
		return res, nil
	}
	if len(bytes.TrimSpace(res.Output)) > 0 {
		var probe localOverridesSchema
		dec := toml.NewDecoder(bytes.NewReader(res.Output))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&probe); err != nil {
			return MigrateResult{}, fmt.Errorf("migrated local.toml failed validation: %w", err)
		}
	}
	return res, nil
}

// LoadForUpgrade loads `loup.toml` cleanly, falling back strictly in-memory (0 disk writes)
// to `MigrateConfigBytes` when the on-disk `loup.toml` only fails due to known deprecated keys/sections.
// Used by read-only `loup doctor` and `loup init --upgrade --dry-run` so legacy repos never crash before migration.
func LoadForUpgrade(repoRoot string) (cfg Config, migratedInMemory bool, err error) {
	cfg, err = Load(repoRoot)
	if err == nil {
		return cfg, false, nil
	}
	path := filepath.Join(repoRoot, DefaultFileName)
	raw, rErr := os.ReadFile(path)
	if rErr != nil {
		if errors.Is(rErr, os.ErrNotExist) {
			return Default(), false, nil
		}
		return cfg, false, err
	}
	res, mErr := MigrateConfigBytes(raw)
	if mErr != nil || !res.Changed {
		return cfg, false, err
	}
	migratedCfg, dErr := decodeStrictConfigBytes(res.Output)
	if dErr != nil {
		return cfg, false, err
	}
	return migratedCfg, true, nil
}

func validateStrictConfigBytes(data []byte) error {
	_, err := decodeStrictConfigBytes(data)
	return err
}

func decodeStrictConfigBytes(data []byte) (Config, error) {
	cfg := Default()
	cfg.Docs.Sources = nil
	cfg.Docs.KBDirs = nil
	dec := toml.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return cfg, enrichStrictTOMLError(err, knownConfigKeys)
	}
	NormalizeAndApplyEnv(&cfg)
	if err := cfg.Validate(); err != nil {
		return cfg, err
	}
	return cfg, nil
}

func migrateTOMLBytes(raw []byte, depKeys map[string]map[string]bool, cleanVerifyPacks bool, dropEmptyDocsSection bool) MigrateResult {
	if len(raw) == 0 {
		return MigrateResult{Output: raw}
	}
	useCRLF := bytes.Contains(raw, []byte("\r\n"))
	norm := strings.ReplaceAll(string(raw), "\r\n", "\n")
	lines := strings.Split(norm, "\n")
	// Preserve trailing newline semantics without duplicating final empty element.
	hadTrailingNL := strings.HasSuffix(norm, "\n")
	if hadTrailingNL && len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}

	var kept []string
	var removed []string
	addRemoved := func(item string) {
		if !slices.Contains(removed, item) {
			removed = append(removed, item)
		}
	}

	curSection := ""
	skipSection := false
	skipValue := false
	st := tomlScanState{}

	for i := 0; i < len(lines); i++ {
		ln := lines[i]
		trimmed := strings.TrimSpace(ln)

		// If continuing a multiline value (string/array/inline-table) from previous line:
		if st.inMultiline() {
			st.advance(ln)
			if skipValue || skipSection {
				if !st.inMultiline() {
					skipValue = false
				}
				continue
			}
			kept = append(kept, ln)
			continue
		}

		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			if skipSection {
				continue
			}
			kept = append(kept, ln)
			continue
		}

		// Detect [section] or [[array_table]] header
		if sec, isHeader := parseTOMLHeader(trimmed); isHeader {
			curSection = sec
			topSec := sec
			if dot := strings.IndexByte(topSec, '.'); dot >= 0 {
				topSec = topSec[:dot]
			}
			if deprecatedConfigSections[topSec] {
				skipSection = true
				addRemoved("[" + sec + "]")
				continue
			}
			skipSection = false
			kept = append(kept, ln)
			continue
		}

		if skipSection {
			st.advance(ln)
			continue
		}

		// Key = value assignment
		key, valPart, hasEq := splitTOMLKeyValue(trimmed)
		if hasEq {
			effSec := curSection
			lowKey := strings.ToLower(strings.Trim(key, `"' `))
			if curSection == "" && strings.Contains(key, ".") {
				canon := canonicalizeTOMLSection(key)
				if dot := strings.LastIndexByte(canon, '.'); dot > 0 {
					effSec = canon[:dot]
					lowKey = canon[dot+1:]
				}
			}
			topEffSec := effSec
			if dot := strings.IndexByte(topEffSec, '.'); dot >= 0 {
				topEffSec = topEffSec[:dot]
			}
			if topEffSec != "" && deprecatedConfigSections[topEffSec] {
				addRemoved(effSec + "." + lowKey)
				st.advance(valPart)
				if st.inMultiline() {
					skipValue = true
				}
				continue
			}
			if secMap, ok := depKeys[effSec]; ok && secMap[lowKey] {
				label := lowKey
				if effSec != "" {
					label = effSec + "." + lowKey
				}
				addRemoved(label)
				st.advance(valPart)
				if st.inMultiline() {
					skipValue = true
				}
				continue
			}

			// Handle deprecated pack entries in [verify] packs = [...] or root-level verify.packs = [...]
			if cleanVerifyPacks && effSec == "verify" && lowKey == "packs" {
				blockEnd := i
				packSt := tomlScanState{}
				packSt.advance(valPart)
				for packSt.inMultiline() && blockEnd+1 < len(lines) {
					blockEnd++
					packSt.advance(lines[blockEnd])
				}
				block := strings.Join(lines[i:blockEnd+1], "\n")
				cleanedLine, droppedPacks, changed := cleanVerifyPacksBlock(block, key)
				if changed {
					for _, dp := range droppedPacks {
						addRemoved("verify.packs:" + dp)
					}
					if cleanedLine != "" {
						kept = append(kept, cleanedLine)
					}
					i = blockEnd
					continue
				}
				// Unchanged: emit lines verbatim
				kept = append(kept, lines[i:blockEnd+1]...)
				i = blockEnd
				continue
			}

			// Migrate historical v1 `analytics.storage = "orphan-branch"` -> `"local"`
			if cleanVerifyPacks && effSec == "analytics" && lowKey == "storage" {
				valNoComment := strings.TrimSpace(stripInlineTOMLComment(valPart))
				if strings.EqualFold(valNoComment, `"orphan-branch"`) || strings.EqualFold(valNoComment, `'orphan-branch'`) {
					addRemoved("analytics.storage:orphan-branch->local")
					indent := ln[:len(ln)-len(strings.TrimLeft(ln, " \t"))]
					kept = append(kept, indent+key+` = "local"`)
					continue
				}
			}
		}

		st.advance(ln)
		kept = append(kept, ln)
	}

	if len(removed) == 0 {
		return MigrateResult{Changed: false, Output: raw}
	}

	// In local.toml, if `[docs]` lost its only key (`output_mode`), remove the now-empty `[docs]` header
	// because `[docs]` is NOT part of `localOverridesSchema` and would fail strict validation!
	if dropEmptyDocsSection {
		kept = pruneEmptySection(kept, "docs")
	}

	// Collapse accidental double blank lines introduced by removals while keeping clean spacing.
	kept = collapseExtraBlankLines(kept)

	sep := "\n"
	if useCRLF {
		sep = "\r\n"
	}
	outStr := strings.Join(kept, sep)
	if len(kept) > 0 && (hadTrailingNL || outStr != "") {
		outStr += sep
	}
	return MigrateResult{
		Changed: true,
		Output:  []byte(outStr),
		Removed: removed,
	}
}

func cleanVerifyPacksBlock(block, keyExpr string) (replacement string, dropped []string, changed bool) {
	var packs []string
	if strings.Contains(keyExpr, ".") {
		var dottedProbe struct {
			Verify struct {
				Packs []string `toml:"packs"`
			} `toml:"verify"`
		}
		if err := toml.Unmarshal([]byte(block), &dottedProbe); err != nil {
			return "", nil, false
		}
		packs = dottedProbe.Verify.Packs
	} else {
		var probe struct {
			Packs []string `toml:"packs"`
		}
		if err := toml.Unmarshal([]byte(block), &probe); err != nil {
			return "", nil, false
		}
		packs = probe.Packs
	}
	var keptPacks []string
	for _, p := range packs {
		low := strings.ToLower(strings.TrimSpace(p))
		if deprecatedVerifyPacks[low] {
			dropped = append(dropped, low)
			changed = true
		} else {
			keptPacks = append(keptPacks, p)
		}
	}
	if !changed {
		return "", nil, false
	}
	if len(keptPacks) == 0 {
		return "", dropped, true
	}
	quoted := make([]string, len(keptPacks))
	for i, p := range keptPacks {
		quoted[i] = fmt.Sprintf("%q", p)
	}
	return strings.TrimSpace(keyExpr) + " = [" + strings.Join(quoted, ", ") + "]", dropped, true
}

func pruneEmptySection(lines []string, targetSection string) []string {
	var out []string
	for i := 0; i < len(lines); i++ {
		tr := strings.TrimSpace(lines[i])
		if sec, ok := parseTOMLHeader(tr); ok && sec == targetSection {
			// Look ahead for any non-blank, non-comment content before next header or EOF
			hasBody := false
			for j := i + 1; j < len(lines); j++ {
				jt := strings.TrimSpace(lines[j])
				if jt == "" || strings.HasPrefix(jt, "#") {
					continue
				}
				if _, nextHdr := parseTOMLHeader(jt); nextHdr {
					break
				}
				hasBody = true
				break
			}
			if !hasBody {
				continue
			}
		}
		out = append(out, lines[i])
	}
	return out
}

func collapseExtraBlankLines(lines []string) []string {
	var out []string
	prevBlank := false
	st := tomlScanState{}
	for _, ln := range lines {
		inMulti := st.inMultiline()
		st.advance(ln)
		if inMulti {
			out = append(out, ln)
			prevBlank = false
			continue
		}
		blank := strings.TrimSpace(ln) == ""
		if blank && prevBlank {
			continue
		}
		if blank && len(out) == 0 {
			continue
		}
		out = append(out, ln)
		prevBlank = blank
	}
	for len(out) > 0 && strings.TrimSpace(out[len(out)-1]) == "" {
		out = out[:len(out)-1]
	}
	return out
}

func parseTOMLHeader(trimmed string) (string, bool) {
	noComment := stripInlineTOMLComment(trimmed)
	if strings.HasPrefix(noComment, "[[") && strings.HasSuffix(noComment, "]]") && len(noComment) > 4 {
		inner := strings.TrimSpace(noComment[2 : len(noComment)-2])
		return canonicalizeTOMLSection(inner), inner != ""
	}
	if strings.HasPrefix(noComment, "[") && strings.HasSuffix(noComment, "]") && len(noComment) > 2 {
		inner := strings.TrimSpace(noComment[1 : len(noComment)-1])
		return canonicalizeTOMLSection(inner), inner != ""
	}
	return "", false
}

func canonicalizeTOMLSection(raw string) string {
	var parts []string
	var cur strings.Builder
	inQuote := byte(0)
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if inQuote != 0 {
			if c == '\\' && inQuote == '"' && i+1 < len(raw) {
				i++
				cur.WriteByte(raw[i])
				continue
			}
			if c == inQuote {
				inQuote = 0
				continue
			}
			cur.WriteByte(c)
			continue
		}
		if c == '"' || c == '\'' {
			inQuote = c
			continue
		}
		if c == '.' {
			parts = append(parts, strings.ToLower(strings.TrimSpace(cur.String())))
			cur.Reset()
			continue
		}
		cur.WriteByte(c)
	}
	parts = append(parts, strings.ToLower(strings.TrimSpace(cur.String())))
	return strings.Join(parts, ".")
}

func splitTOMLKeyValue(trimmed string) (key, val string, ok bool) {
	inQuote := byte(0)
	for i := 0; i < len(trimmed); i++ {
		c := trimmed[i]
		if inQuote != 0 {
			if c == '\\' && inQuote == '"' && i+1 < len(trimmed) {
				i++
				continue
			}
			if c == inQuote {
				inQuote = 0
			}
			continue
		}
		if c == '"' || c == '\'' {
			inQuote = c
			continue
		}
		if c == '#' {
			return "", "", false
		}
		if c == '=' {
			return strings.TrimSpace(trimmed[:i]), strings.TrimSpace(trimmed[i+1:]), true
		}
	}
	return "", "", false
}

func stripInlineTOMLComment(s string) string {
	inQuote := byte(0)
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inQuote != 0 {
			if c == '\\' && inQuote == '"' && i+1 < len(s) {
				i++
				continue
			}
			if c == inQuote {
				inQuote = 0
			}
			continue
		}
		if c == '"' || c == '\'' {
			inQuote = c
			continue
		}
		if c == '#' {
			return strings.TrimSpace(s[:i])
		}
	}
	return strings.TrimSpace(s)
}

type tomlScanState struct {
	multiQuote   byte // '"' or '\'' when inside """ or '''
	bracketDepth int
	braceDepth   int
}

func (s *tomlScanState) inMultiline() bool {
	return s.multiQuote != 0 || s.bracketDepth > 0 || s.braceDepth > 0
}

func (s *tomlScanState) advance(line string) {
	inSingleQuote := byte(0)
	for i := 0; i < len(line); i++ {
		c := line[i]
		if s.multiQuote != 0 {
			if s.multiQuote == '"' && c == '\\' && i+1 < len(line) {
				i++
				continue
			}
			if i+2 < len(line) && line[i] == s.multiQuote && line[i+1] == s.multiQuote && line[i+2] == s.multiQuote {
				s.multiQuote = 0
				i += 2
			}
			continue
		}
		if inSingleQuote != 0 {
			if inSingleQuote == '"' && c == '\\' && i+1 < len(line) {
				i++
				continue
			}
			if c == inSingleQuote {
				inSingleQuote = 0
			}
			continue
		}
		if c == '#' {
			return
		}
		if (c == '"' || c == '\'') && i+2 < len(line) && line[i+1] == c && line[i+2] == c {
			s.multiQuote = c
			i += 2
			continue
		}
		if c == '"' || c == '\'' {
			inSingleQuote = c
			continue
		}
		switch c {
		case '[':
			s.bracketDepth++
		case ']':
			if s.bracketDepth > 0 {
				s.bracketDepth--
			}
		case '{':
			s.braceDepth++
		case '}':
			if s.braceDepth > 0 {
				s.braceDepth--
			}
		}
	}
}
