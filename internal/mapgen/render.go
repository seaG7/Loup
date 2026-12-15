package mapgen

import (
	"cmp"
	"html"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// RenderHTML embeds the JSON IR into the self-contained, CSP-hardened, zero-XSS, zero-CDN map.html template.
func RenderHTML(ir MapIR) (string, error) {
	rawJSON, err := capMapIRSize(ir, maxMapIRBytes)
	if err != nil {
		return "", err
	}
	// Go's json.Marshal already escapes <, >, & to \u003c, \u003e, \u0026;
	// additionally escape JS line-separator runes U+2028/U+2029 for strict script-block safety!
	safeJSON := strings.ReplaceAll(string(rawJSON), "\u2028", `\u2028`)
	safeJSON = strings.ReplaceAll(safeJSON, "\u2029", `\u2029`)

	title := html.EscapeString(cmp.Or(ir.RepoName, "Repository"))
	// Single-pass replacement prevents RepoName containing `__LOUP_MAP_JSON__` from hijacking JSON substitution!
	repl := strings.NewReplacer(
		"__LOUP_TITLE__", title,
		"__LOUP_STYLE_CSS__", minifyAssetSafe(embeddedStyleCSS, true),
		"__LOUP_MAP_JSON__", safeJSON,
		"__LOUP_APP_JS__", buildCombinedAppJS(),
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
