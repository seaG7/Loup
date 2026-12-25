package mapgen

import (
	"cmp"
	"html"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const maxMapHTMLBytes = 1536 * 1024 // Hard 1.50 MiB end-to-end HTML budget (shell + embedded JSON IR)

// RenderHTML embeds the JSON IR into the self-contained, CSP-hardened, zero-XSS, zero-CDN map.html template.
func RenderHTML(ir MapIR) (string, error) {
	title := html.EscapeString(cmp.Or(ir.RepoName, "Repository"))
	css := minifyAssetSafe(embeddedStyleCSS, true)
	appJS := buildCombinedAppJS()

	shellBytes := len(mapHTMLTemplate) -
		len("__LOUP_TITLE__") + len(title) -
		len("__LOUP_STYLE_CSS__") + len(css) -
		len("__LOUP_APP_JS__") + len(appJS) -
		len("__LOUP_MAP_JSON__")
	jsonBudget := max(maxMapHTMLBytes-shellBytes, 0)

	escapeJSLineSeps := func(raw []byte) string {
		s := strings.ReplaceAll(string(raw), "\u2028", `\u2028`)
		return strings.ReplaceAll(s, "\u2029", `\u2029`)
	}

	rawJSON, err := capMapIRSize(ir, jsonBudget)
	if err != nil {
		return "", err
	}
	// Go's json.Marshal already escapes <, >, & to \u003c, \u003e, \u0026;
	// additionally escape JS line-separator runes U+2028/U+2029 for strict script-block safety!
	safeJSON := escapeJSLineSeps(rawJSON)
	if overflow := shellBytes + len(safeJSON) - maxMapHTMLBytes; overflow > 0 && jsonBudget > overflow {
		if tightened, tErr := capMapIRSize(ir, jsonBudget-overflow); tErr == nil {
			safeJSON = escapeJSLineSeps(tightened)
		}
	}

	// Single-pass replacement prevents RepoName containing `__LOUP_MAP_JSON__` from hijacking JSON substitution!
	repl := strings.NewReplacer(
		"__LOUP_TITLE__", title,
		"__LOUP_STYLE_CSS__", css,
		"__LOUP_MAP_JSON__", safeJSON,
		"__LOUP_APP_JS__", appJS,
	)
	return repl.Replace(mapHTMLTemplate), nil
}

// WriteFile renders and atomically writes the standalone offline map HTML to outPath.
func WriteFile(outPath string, ir MapIR) error {
	page, err := RenderHTML(ir)
	if err != nil {
		return err
	}
	dir := filepath.Dir(outPath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, "map-*.html.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	if _, err := f.WriteString(page); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	var lastErr error
	for range 5 {
		if err := os.Rename(tmp, outPath); err == nil {
			return nil
		} else {
			lastErr = err
			time.Sleep(10 * time.Millisecond)
		}
	}
	_ = os.Remove(tmp)
	return lastErr
}
