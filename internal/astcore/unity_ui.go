package astcore

import (
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/seaG7/Loup/internal/model"
)

var (
	uxmlSrcAttrRe = model.NewLazyRegexp(`(?i)<(?:ui:)?(?:Style|Template)\b[^>]*\bsrc\s*=\s*["']([^"']+)["']`)
	uxmlTagNameRe = model.NewLazyRegexp(`<([A-Za-z_][A-Za-z0-9_.:-]*)\b`)
	ussImportRe   = model.NewLazyRegexp(`(?i)@import\s+(?:url\s*\(\s*)?["']([^"']+)["']`)
)

// hasUnityProjectMarker checks depth 0..2 for Unity's ProjectSettings/ProjectVersion.txt (handles nested Unity roots).
func hasUnityProjectMarker(repoRoot string) bool {
	if strings.TrimSpace(repoRoot) == "" {
		return false
	}
	var walk func(dir string, depth int) bool
	walk = func(dir string, depth int) bool {
		if fi, err := os.Stat(filepath.Join(dir, "ProjectSettings", "ProjectVersion.txt")); err == nil && !fi.IsDir() {
			return true
		}
		if depth >= 2 {
			return false
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			return false
		}
		for _, e := range entries {
			if e.IsDir() && e.Type()&os.ModeSymlink == 0 && !strings.HasPrefix(e.Name(), ".") {
				if walk(filepath.Join(dir, e.Name()), depth+1) {
					return true
				}
			}
		}
		return false
	}
	return walk(repoRoot, 0)
}

// parseUnityUIFile is a bounded zero-grammar scanner (<= 115 LOC, ArchetypeUnity only)
// extracting `<Style src>`, `<Template src>`, custom UXML element -> C# class refs, and USS `@import`s.
func parseUnityUIFile(relPath, ext string, src []byte) *FileFacts {
	lang := Language("uxml")
	if ext == ".uss" {
		lang = Language("uss")
	}
	facts := &FileFacts{
		SchemaVersion: model.CacheSchemaVersion,
		Path:          filepath.ToSlash(relPath),
		Lang:          lang,
		DeclaredConst: make(map[string]bool),
	}
	if len(src) == 0 || len(src) > 512*1024 {
		return facts
	}
	lines := strings.Split(strings.ReplaceAll(string(src), "\r\n", "\n"), "\n")
	facts.LineCount = len(lines)
	seenRef := make(map[string]bool)
	for i, line := range lines {
		ln := i + 1
		if ext == ".uss" {
			for _, m := range ussImportRe.FindAllStringSubmatch(line, -1) {
				if tgt := normalizeUnityUIImport(m[1]); tgt != "" && len(facts.Imports) < 64 {
					facts.Imports = append(facts.Imports, ImportSpec{Target: tgt, Line: ln})
				}
			}
			continue
		}
		for _, m := range uxmlSrcAttrRe.FindAllStringSubmatch(line, -1) {
			if tgt := normalizeUnityUIImport(m[1]); tgt != "" && len(facts.Imports) < 64 {
				facts.Imports = append(facts.Imports, ImportSpec{Target: tgt, Line: ln})
			}
		}
		for _, m := range uxmlTagNameRe.FindAllStringSubmatch(line, -1) {
			rawTag := m[1]
			if strings.HasPrefix(rawTag, "ui:") || strings.HasPrefix(rawTag, "engine:") || strings.HasPrefix(rawTag, "uie:") {
				continue
			}
			cls := rawTag
			if idx := strings.LastIndexAny(cls, ":."); idx >= 0 {
				cls = cls[idx+1:]
			}
			if cls == "" || cls[0] < 'A' || cls[0] > 'Z' || isBuiltinUnityUXMLElement(cls) || seenRef[cls] || len(facts.Refs) >= 128 {
				continue
			}
			seenRef[cls] = true
			facts.Refs = append(facts.Refs, SymbolRef{Name: cls, Kind: "type", EnclosingSymIdx: -1, Line: ln})
		}
	}
	return facts
}

func normalizeUnityUIImport(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" || strings.HasPrefix(s, "unity-theme://") {
		return ""
	}
	if idx := strings.IndexByte(s, '?'); idx >= 0 {
		s = s[:idx]
	}
	s = strings.TrimPrefix(s, "project://database/")
	return path.Clean(strings.ReplaceAll(s, `\`, "/"))
}

func isBuiltinUnityUXMLElement(name string) bool {
	switch name {
	case "UXML", "Style", "Template", "Instance", "AttributeOverrides", "VisualElement", "Label", "Button",
		"Toggle", "TextField", "IntegerField", "FloatField", "Slider", "SliderInt", "MinMaxSlider", "ProgressBar",
		"DropdownField", "EnumField", "Foldout", "ScrollView", "ListView", "TreeView", "MultiColumnListView",
		"GroupBox", "RadioButton", "RadioButtonGroup", "Box", "Image", "HelpBox", "IMGUIContainer", "Scroller",
		"RepeatButton", "Tab", "TabView", "TwoPaneSplitView":
		return true
	}
	return false
}
