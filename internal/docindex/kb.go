package docindex

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/seaG7/Loup/internal/model"
)

const (
	maxKBFrontmatterBytes = 64 * 1024
	maxKBFileBytes        = 2 * 1024 * 1024
)

// flexibleYAMLStrings accepts either a YAML list of strings (`[a, b]`) or a single scalar string
// (as used in native `.claude/rules/*.md` `scope:` / `paths:` frontmatter) without failing YAML parsing.
type flexibleYAMLStrings []string

func (f *flexibleYAMLStrings) UnmarshalYAML(value *yaml.Node) error {
	switch value.Kind {
	case yaml.SequenceNode:
		var out []string
		for _, item := range value.Content {
			if item.Kind == yaml.ScalarNode {
				if s := strings.TrimSpace(item.Value); s != "" {
					out = append(out, s)
				}
			}
		}
		*f = out
		return nil
	case yaml.ScalarNode:
		s := strings.TrimSpace(value.Value)
		if s == "" {
			*f = nil
			return nil
		}
		// Split comma-separated glob lists, ignoring natural-language prose descriptions
		// (e.g. `scope: all TypeScript, React, NestJS, and tooling code`).
		var out []string
		for part := range strings.SplitSeq(s, ",") {
			pt := strings.TrimSpace(part)
			if pt == "" || strings.ContainsRune(pt, ' ') {
				continue
			}
			if strings.ContainsAny(pt, "/*?.") {
				out = append(out, pt)
			}
		}
		*f = out
		return nil
	default:
		*f = nil
		return nil
	}
}

type kbFrontmatter struct {
	ID          string              `yaml:"id"`
	Title       string              `yaml:"title"`
	Summary     string              `yaml:"summary"`
	Description string              `yaml:"description"` // Cursor .mdc / Claude rule description
	Status      string              `yaml:"status"`
	KB          bool                `yaml:"kb"`
	AppliesTo   kbAppliesTo         `yaml:"applies_to"`
	Paths       flexibleYAMLStrings `yaml:"paths"` // Claude Code `.claude/rules/*.md` paths frontmatter
	Scope       flexibleYAMLStrings `yaml:"scope"` // Backwards-compatible alias for `applies_to.paths`
	Globs       any                 `yaml:"globs"` // Cursor `.cursor/rules/*.mdc` / OpenCode globs (string or []string)
	Tags        flexibleYAMLStrings `yaml:"tags"`
}

type kbAppliesTo struct {
	Paths   []string `yaml:"paths"`
	Symbols []string `yaml:"symbols"`
	Routes  []string `yaml:"routes"`
	Tables  []string `yaml:"tables"`
	Env     []string `yaml:"env"`
}

// DefaultKBDirs are the zero-config Obsidian-style knowledge directories.
var DefaultKBDirs = []string{"docs/kb", "docs/adr"}

// IsNativeAgentRulePath reports whether relPath is a native Claude Code (`.claude/rules/*.md`),
// Cursor (`.cursor/rules/*.mdc`), OpenCode (`.opencode/rules/*.md`), or open `.agents/rules/*.md` rule file.
func IsNativeAgentRulePath(relPath string) bool {
	p := strings.ToLower(strings.ReplaceAll(filepath.ToSlash(relPath), `\`, "/"))
	return (strings.HasPrefix(p, ".claude/rules/") && strings.HasSuffix(p, ".md")) ||
		(strings.HasPrefix(p, ".cursor/rules/") && strings.HasSuffix(p, ".mdc")) ||
		(strings.HasPrefix(p, ".opencode/rules/") && strings.HasSuffix(p, ".md")) ||
		(strings.HasPrefix(p, ".agents/rules/") && strings.HasSuffix(p, ".md"))
}

// IsKBPath reports whether relPath lives inside one of the configured kbDirs or native agent rule dirs.
func IsKBPath(relPath string, kbDirs []string) bool {
	if IsNativeAgentRulePath(relPath) {
		return true
	}
	if len(kbDirs) == 0 {
		kbDirs = DefaultKBDirs
	}
	p := strings.ToLower(strings.ReplaceAll(filepath.ToSlash(relPath), `\`, "/"))
	if !strings.HasSuffix(p, ".md") {
		return false
	}
	for _, d := range kbDirs {
		dir := strings.ToLower(strings.Trim(strings.ReplaceAll(filepath.ToSlash(d), `\`, "/"), "/"))
		if dir != "" && strings.HasPrefix(p, dir+"/") {
			return true
		}
	}
	return false
}

// IsArchivalKBPath reports whether relPath is an archival decision record (e.g. docs/adr/).
func IsArchivalKBPath(relPath string) bool {
	p := strings.ToLower(strings.ReplaceAll(filepath.ToSlash(relPath), `\`, "/"))
	return strings.HasPrefix(p, "docs/adr/") || strings.Contains(p, "/docs/adr/") ||
		strings.HasPrefix(p, "docs/rfcs/") || strings.Contains(p, "/docs/rfcs/") ||
		strings.HasPrefix(p, "docs/archive/") || strings.Contains(p, "/docs/archive/")
}

// ParseKBNote parses a zero-config OR YAML-frontmatter Obsidian note.
// Outside kbDirs, requires explicit KB frontmatter (`applies_to` or `kb: true`) so generic
// Docusaurus/Hugo/MkDocs/GitHub templates with `title:`/`id:` are NEVER wrongly promoted to active KB notes!
func ParseKBNote(relPath string, src []byte, kbDirs []string) (model.KBNote, bool) {
	relPath = strings.ReplaceAll(filepath.ToSlash(relPath), `\`, "/")
	inKBDir := IsKBPath(relPath, kbDirs)
	if len(src) > maxKBFileBytes {
		return model.KBNote{}, false
	}

	fmRaw, bodyBytes, _ := splitFrontmatter(src)
	var fm kbFrontmatter
	var parseErr string
	hasExplicitApplies := false
	hasExplicitKB := false

	if len(fmRaw) > 0 {
		if len(fmRaw) > maxKBFrontmatterBytes {
			parseErr = "YAML frontmatter exceeds 64 KiB limit"
		} else if err := yaml.Unmarshal(fmRaw, &fm); err != nil {
			if inKBDir {
				parseErr = fmt.Sprintf("malformed YAML frontmatter: %v", err)
			}
		} else {
			nativePaths := append([]string(nil), fm.Paths...)
			nativePaths = append(nativePaths, fm.Scope...)
			switch gVal := fm.Globs.(type) {
			case string:
				for part := range strings.SplitSeq(gVal, ",") {
					if pt := strings.TrimSpace(part); pt != "" {
						nativePaths = append(nativePaths, pt)
					}
				}
			case []any:
				for _, item := range gVal {
					if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
						nativePaths = append(nativePaths, strings.TrimSpace(s))
					}
				}
			}
			if len(nativePaths) > 0 {
				fm.AppliesTo.Paths = append(fm.AppliesTo.Paths, nativePaths...)
			}
			hasExplicitApplies = len(fm.AppliesTo.Paths) > 0 ||
				len(fm.AppliesTo.Symbols) > 0 || len(fm.AppliesTo.Routes) > 0 ||
				len(fm.AppliesTo.Tables) > 0 || len(fm.AppliesTo.Env) > 0
			hasExplicitKB = hasExplicitApplies || fm.KB
		}
	}
	if !inKBDir && !hasExplicitKB {
		return model.KBNote{}, false
	}

	bodyStr := strings.TrimSpace(string(bodyBytes))
	baseStem := strings.TrimSuffix(path.Base(relPath), path.Ext(relPath))
	id := cmp.Or(strings.TrimSpace(fm.ID), slugify(baseStem), baseStem)
	title := cmp.Or(strings.TrimSpace(fm.Title), firstH1Heading(bodyStr), baseStem)
	summary := cmp.Or(strings.TrimSpace(fm.Summary), strings.TrimSpace(fm.Description), firstParagraphSummary(bodyStr, 160))

	status := strings.ToLower(strings.TrimSpace(fm.Status))
	if status == "" {
		if IsArchivalKBPath(relPath) {
			status = "archival"
		} else {
			status = "active"
		}
	}

	// Extract [[wikilinks]] strictly outside fenced code blocks, inline backticks, and image embeds!
	links := extractAllWikilinks(bodyStr)

	// Normalize explicit applies_to paths/symbols (including Windows `\` -> `/` and `./` trim!)
	appliesPaths := normalizePathList(fm.AppliesTo.Paths)
	appliesSyms := normalizeSymList(fm.AppliesTo.Symbols)

	// Zero-config inference (for retrieval in loup ctx ONLY — ExplicitApplies stays false so prose like
	// `application/json` never triggers false Blocker KB_BROKEN_PATH_LINK!)
	if !hasExplicitApplies {
		for _, sec := range ParseMarkdown(relPath, src) {
			appliesPaths = append(appliesPaths, sec.ReferencedPath...)
			appliesSyms = append(appliesSyms, sec.ReferencedSyms...)
		}
		appliesPaths = normalizePathList(appliesPaths)
		appliesSyms = normalizeSymList(appliesSyms)
	}

	sum := sha256.Sum256(src)
	note := model.KBNote{
		ID:              id,
		File:            relPath,
		Title:           title,
		Summary:         summary,
		Status:          status,
		AppliesPaths:    appliesPaths,
		AppliesSyms:     appliesSyms,
		AppliesRoutes:   normalizeStringList(fm.AppliesTo.Routes),
		AppliesTables:   normalizeStringList(fm.AppliesTo.Tables),
		AppliesEnv:      normalizeStringList(fm.AppliesTo.Env),
		Tags:            normalizeLowerList(fm.Tags),
		Links:           links,
		TokenCount:      estimateTokens(bodyStr),
		ContentHash:     hex.EncodeToString(sum[:8]),
		Body:            bodyStr,
		ExplicitApplies: hasExplicitApplies,
		ParseError:      parseErr,
	}
	return note, true
}

// FindDuplicateKBIDs reports case-insensitive duplicate KB note IDs across active KB files,
// exempting intentional cross-agent native rule mirroring (e.g. `.claude/rules/*.md` <-> `.agents/rules/*.md`).
func FindDuplicateKBIDs(notes []model.KBNote) map[string][]string {
	byID := make(map[string][]string, len(notes))
	for _, n := range notes {
		if st := strings.ToLower(strings.TrimSpace(n.Status)); st != "" && st != "active" {
			continue
		}
		id := strings.ToLower(strings.TrimSpace(n.ID))
		if id == "" {
			continue
		}
		if !slices.Contains(byID[id], n.File) {
			byID[id] = append(byID[id], n.File)
		}
	}
	dups := make(map[string][]string)
	for id, files := range byID {
		if len(files) <= 1 {
			continue
		}
		allNativeRules := true
		for _, f := range files {
			if !IsNativeAgentRulePath(f) {
				allNativeRules = false
				break
			}
		}
		if allNativeRules {
			continue
		}
		slices.Sort(files)
		dups[id] = files
	}
	return dups
}

// ComputeBacklinks populates note.Backlinks in memory in O(N) from forward Links (zero stale cache entries!).
func ComputeBacklinks(notes []model.KBNote) {
	byKey := make(map[string]int, len(notes)*3)
	for i := range notes {
		notes[i].Backlinks = nil
		idKey := strings.ToLower(notes[i].ID)
		if idKey != "" {
			if _, exists := byKey[idKey]; !exists {
				byKey[idKey] = i
			}
		}
		fileLower := strings.ToLower(notes[i].File)
		byKey[fileLower] = i
		byKey[strings.TrimSuffix(fileLower, ".md")] = i
		base := strings.TrimSuffix(path.Base(fileLower), ".md")
		if _, exists := byKey[base]; !exists {
			byKey[base] = i
		}
	}

	backSets := make([]map[string]struct{}, len(notes))
	for i := range notes {
		srcID := notes[i].ID
		if srcID == "" {
			continue
		}
		for _, rawLink := range notes[i].Links {
			lk := strings.ToLower(strings.TrimPrefix(strings.TrimSuffix(strings.ReplaceAll(strings.TrimSpace(rawLink), `\`, "/"), ".md"), "./"))
			targetIdx, ok := byKey[lk]
			if !ok {
				targetIdx, ok = byKey[slugify(lk)]
			}
			if !ok || targetIdx == i {
				continue
			}
			if backSets[targetIdx] == nil {
				backSets[targetIdx] = make(map[string]struct{})
			}
			backSets[targetIdx][srcID] = struct{}{}
		}
	}
	for i, s := range backSets {
		if len(s) == 0 {
			continue
		}
		out := make([]string, 0, len(s))
		for id := range s {
			out = append(out, id)
		}
		slices.Sort(out)
		notes[i].Backlinks = out
	}
}

// DeduplicateMirroredNotes collapses byte-identical mirrored rule/KB notes (such as
// `.claude/rules/*.md` <-> `.agents/rules/*.md`) before backlink calculation and ctx ranking,
// always preferring canonical KB paths and `.claude/rules/` over `.agents/rules/` mirrors.
func DeduplicateMirroredNotes(notes []model.KBNote) []model.KBNote {
	if len(notes) <= 1 {
		return notes
	}
	sorted := slices.Clone(notes)
	slices.SortFunc(sorted, func(a, b model.KBNote) int {
		aLower := strings.ToLower(filepath.ToSlash(a.File))
		bLower := strings.ToLower(filepath.ToSlash(b.File))
		aMirror := strings.HasPrefix(aLower, ".agents/rules/")
		bMirror := strings.HasPrefix(bLower, ".agents/rules/")
		if aMirror != bMirror {
			if !aMirror {
				return -1
			}
			return 1
		}
		aRule := strings.HasPrefix(aLower, ".claude/rules/") || strings.HasPrefix(aLower, ".cursor/rules/") || strings.HasPrefix(aLower, ".windsurf/rules/")
		bRule := strings.HasPrefix(bLower, ".claude/rules/") || strings.HasPrefix(bLower, ".cursor/rules/") || strings.HasPrefix(bLower, ".windsurf/rules/")
		if aRule != bRule {
			if !aRule {
				return -1
			}
			return 1
		}
		return cmp.Compare(a.File, b.File)
	})
	seen := make(map[[32]byte]bool, len(sorted))
	out := make([]model.KBNote, 0, len(sorted))
	for _, n := range sorted {
		body := strings.TrimSpace(strings.ReplaceAll(n.Body, "\r\n", "\n"))
		if body == "" {
			out = append(out, n)
			continue
		}
		sig := strings.TrimSpace(n.Title) + "\x00" + strings.TrimSpace(n.Summary) + "\x00" + body
		h := sha256.Sum256([]byte(sig))
		if seen[h] {
			continue
		}
		seen[h] = true
		out = append(out, n)
	}
	return out
}

// RenderKBTemplate generates a concise, ready-to-edit KB note with optional applies_to anchors.
func RenderKBTemplate(slug, title string, targets []string) string {
	var paths, syms, routes []string
	for _, t := range targets {
		t = strings.TrimSpace(t)
		if t == "" {
			continue
		}
		switch {
		case strings.HasPrefix(t, "/") || strings.HasPrefix(strings.ToUpper(t), "GET ") ||
			strings.HasPrefix(strings.ToUpper(t), "POST ") || strings.HasPrefix(strings.ToUpper(t), "PUT ") ||
			strings.HasPrefix(strings.ToUpper(t), "DELETE ") || strings.HasPrefix(strings.ToUpper(t), "PATCH "):
			routes = append(routes, t)
		case strings.Contains(t, "#"):
			syms = append(syms, strings.ReplaceAll(t, `\`, "/"))
		default:
			paths = append(paths, strings.ReplaceAll(filepath.ToSlash(t), `\`, "/"))
		}
	}

	var b strings.Builder
	b.WriteString("---\n")
	fmt.Fprintf(&b, "id: %s\n", slug)
	fmt.Fprintf(&b, "title: %q\n", title)
	b.WriteString("summary: \"One-line architectural invariant or non-obvious rule.\"\n")
	b.WriteString("status: active\n")
	if len(paths) > 0 || len(syms) > 0 || len(routes) > 0 {
		b.WriteString("applies_to:\n")
		if len(paths) > 0 {
			fmt.Fprintf(&b, "  paths: [%s]\n", quoteYAMLList(paths))
		}
		if len(syms) > 0 {
			fmt.Fprintf(&b, "  symbols: [%s]\n", quoteYAMLList(syms))
		}
		if len(routes) > 0 {
			fmt.Fprintf(&b, "  routes: [%s]\n", quoteYAMLList(routes))
		}
	}
	b.WriteString("tags: []\n")
	b.WriteString("---\n\n")
	fmt.Fprintf(&b, "# %s\n\n", title)
	b.WriteString("## Invariant\n\nDescribe the non-obvious constraint, why it exists, and what breaks if violated.\n")
	return b.String()
}

func quoteYAMLList(items []string) string {
	quoted := make([]string, len(items))
	for i, s := range items {
		quoted[i] = fmt.Sprintf("%q", s)
	}
	return strings.Join(quoted, ", ")
}

// splitFrontmatter splits leading `---` YAML frontmatter (terminated by `---` or `...`) from Markdown body,
// stripping UTF-8 BOM and returning exact (yamlBytes, bodyBytes, lineOffset) for 1-based line accuracy!
func splitFrontmatter(src []byte) ([]byte, []byte, int) {
	norm := bytes.TrimPrefix(src, []byte{0xEF, 0xBB, 0xBF})
	norm = bytes.ReplaceAll(norm, []byte("\r\n"), []byte("\n"))

	firstNL := bytes.IndexByte(norm, '\n')
	if firstNL < 0 || strings.TrimRight(string(norm[:firstNL]), " \t") != "---" {
		return nil, norm, 0
	}
	rest := norm[firstNL+1:]
	// Scan line by line for closing `---` or `...`
	pos := 0
	fmLines := 0
	for pos <= len(rest) {
		nl := bytes.IndexByte(rest[pos:], '\n')
		var line []byte
		var nextPos int
		if nl < 0 {
			line = rest[pos:]
			nextPos = len(rest)
		} else {
			line = rest[pos : pos+nl]
			nextPos = pos + nl + 1
		}
		trimmed := strings.TrimRight(string(line), " \t")
		if trimmed == "---" || trimmed == "..." {
			fm := rest[:pos]
			body := rest[nextPos:]
			// Total frontmatter lines consumed before body line 1 = opening `---` (1) + fmLines + closing fence (1)
			return fm, body, 2 + fmLines
		}
		if nl < 0 {
			break
		}
		fmLines++
		pos = nextPos
	}
	return nil, norm, 0
}

func extractAllWikilinks(body string) []string {
	seen := make(map[string]struct{})
	var out []string
	inFence := false
	for line := range strings.SplitSeq(body, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "```") || strings.HasPrefix(trimmed, "~~~") {
			inFence = !inFence
			continue
		}
		if inFence {
			continue
		}
		for _, wl := range extractWikilinksFromLine(line) {
			if _, ok := seen[wl]; !ok {
				seen[wl] = struct{}{}
				out = append(out, wl)
			}
		}
	}
	slices.Sort(out)
	return out
}

// extractWikilinksFromLine extracts `[[target]]`, `[[target|alias]]`, and `[[target#heading]]`
// strictly OUTSIDE CommonMark inline code spans (handling `` ``double`` `` backticks!) and skipping
// Obsidian non-Markdown asset embeds (`![[diagram.png]]`).
func extractWikilinksFromLine(line string) []string {
	var out []string
	codeTickLen := 0
	n := len(line)
	for i := 0; i < n; i++ {
		if line[i] == '`' {
			run := 1
			for i+run < n && line[i+run] == '`' {
				run++
			}
			if codeTickLen == 0 {
				codeTickLen = run
			} else if run == codeTickLen {
				codeTickLen = 0
			}
			i += run - 1
			continue
		}
		if codeTickLen > 0 {
			continue
		}
		if i+1 < n && line[i] == '[' && line[i+1] == '[' {
			isEmbed := i > 0 && line[i-1] == '!'
			end := strings.Index(line[i+2:], "]]")
			if end <= 0 {
				continue
			}
			raw := strings.TrimSpace(line[i+2 : i+2+end])
			i += 2 + end + 1 // advance past `]]`
			if raw == "" || strings.ContainsAny(raw, "`[]\r\n") {
				continue
			}
			if pipe := strings.IndexByte(raw, '|'); pipe >= 0 {
				raw = raw[:pipe]
			}
			if hash := strings.IndexByte(raw, '#'); hash >= 0 {
				raw = raw[:hash]
			}
			raw = strings.TrimSpace(raw)
			if raw == "" {
				continue
			}
			// Skip Obsidian asset/image embeds like `![[diagram.png]]` unless explicitly referencing a `.md` note
			if isEmbed {
				ext := strings.ToLower(path.Ext(raw))
				if ext != "" && ext != ".md" {
					continue
				}
			}
			out = append(out, raw)
		}
	}
	return out
}

func firstH1Heading(body string) string {
	inFence := false
	for line := range strings.SplitSeq(body, "\n") {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "```") || strings.HasPrefix(t, "~~~") {
			inFence = !inFence
			continue
		}
		if !inFence && strings.HasPrefix(t, "# ") {
			return strings.TrimSpace(strings.TrimPrefix(t, "# "))
		}
	}
	return ""
}

func firstParagraphSummary(body string, maxRunes int) string {
	var parts []string
	inFence := false
	for line := range strings.SplitSeq(body, "\n") {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "```") || strings.HasPrefix(t, "~~~") {
			inFence = !inFence
			continue
		}
		if inFence || t == "" || strings.HasPrefix(t, "#") || strings.HasPrefix(t, "<!--") || (strings.HasPrefix(t, ">") && len(parts) > 0) {
			if len(parts) > 0 && t == "" {
				break
			}
			continue
		}
		t = strings.TrimLeft(t, ">- ")
		if t == "" {
			continue
		}
		parts = append(parts, t)
		if len([]rune(strings.Join(parts, " "))) >= maxRunes {
			break
		}
	}
	out := strings.Join(parts, " ")
	runes := []rune(out)
	if len(runes) > maxRunes && maxRunes > 3 {
		return string(runes[:maxRunes-3]) + "..."
	}
	return out
}

func normalizePathList(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimPrefix(strings.ReplaceAll(strings.TrimSpace(s), `\`, "/"), "./")
		if s == "" {
			continue
		}
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	slices.Sort(out)
	return out
}

func normalizeSymList(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if fp, sym, ok := strings.Cut(s, "#"); ok {
			fp = strings.TrimPrefix(strings.ReplaceAll(strings.TrimSpace(fp), `\`, "/"), "./")
			s = fp + "#" + strings.TrimSpace(sym)
		}
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	slices.Sort(out)
	return out
}

func normalizeStringList(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	slices.Sort(out)
	return out
}

func normalizeLowerList(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.ToLower(strings.TrimSpace(s))
		if s == "" {
			continue
		}
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	slices.Sort(out)
	return out
}
