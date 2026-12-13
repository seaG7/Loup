package docindex

import (
	"slices"
	"strings"
	"testing"

	"github.com/seaG7/Loup/internal/model"
)

func TestZeroConfigAndFrontmatterKBNoteParsingAndWikilinks(t *testing.T) {
	// 1. YAML frontmatter note with `#` in symbol anchor + [[wikilinks]] outside code blocks + TOML `[[rules]]` inside backticks/fence!
	srcFM := []byte(`---
id: auth-token-rotation
title: Refresh Token Rotation Invariant
summary: Refresh tokens are single-use; reuse revokes the entire token family.
status: active
applies_to:
  paths: ["internal/auth/**"]
  symbols: ["internal/auth/token.go#RotateRefreshToken"]
  routes: ["POST /v1/auth/refresh"]
  tables: ["refresh_tokens"]
  env: ["JWT_SIGNING_KEY"]
tags: [Security, Auth]
---

# Refresh Token Rotation

Always see [[session-store|Session Store]] and [[adr-001-jwt#Decision]].
Inline TOML ` + "`[[rules]]`" + ` must NOT be parsed as a wikilink!

` + "```toml\n[[scopes]]\nname = \"core\"\n```" + `
`)
	note, ok := ParseKBNote("docs/kb/auth-token-rotation.md", srcFM, DefaultKBDirs)
	if !ok {
		t.Fatalf("expected ParseKBNote to recognize docs/kb note")
	}
	if note.ID != "auth-token-rotation" || note.Status != "active" || note.Title != "Refresh Token Rotation Invariant" {
		t.Fatalf("unexpected note metadata: %+v", note)
	}
	if !slices.Contains(note.AppliesSyms, "internal/auth/token.go#RotateRefreshToken") {
		t.Fatalf("YAML # in symbol anchor was mangled: %v", note.AppliesSyms)
	}
	if !slices.Equal(note.Links, []string{"adr-001-jwt", "session-store"}) {
		t.Fatalf("expected clean wikilinks [adr-001-jwt session-store] (zero TOML [[rules]]/[[scopes]]), got: %v", note.Links)
	}

	// Verify ParseMarkdown keeps accurate 1-based line numbers AFTER frontmatter AND indexes H4 headings!
	secs := ParseMarkdown("docs/kb/auth-token-rotation.md", srcFM)
	if len(secs) == 0 || secs[0].StartLine < 15 {
		t.Fatalf("expected StartLine offset past YAML frontmatter (>=15), got %+v", secs)
	}

	// 2. Zero-config ADR note (NO YAML frontmatter!) -> defaults to archival, infers id/title/summary/paths!
	srcADR := []byte("# ADR 001: JWT Signing\n\nWe sign tokens in `internal/auth/token.go` using `RotateRefreshToken`.\nSee [[auth-token-rotation]].\n")
	adr, ok := ParseKBNote("docs/adr/adr-001-jwt.md", srcADR, DefaultKBDirs)
	if !ok {
		t.Fatalf("expected zero-config ADR note to parse")
	}
	if adr.Status != "archival" || adr.ID != "adr-001-jwt" || adr.Title != "ADR 001: JWT Signing" {
		t.Fatalf("unexpected zero-config ADR metadata: %+v", adr)
	}
	if !slices.Contains(adr.AppliesPaths, "internal/auth/token.go") {
		t.Fatalf("expected zero-config path inference, got: %v", adr.AppliesPaths)
	}

	// 3. In-memory O(N) backlink computation
	notes := []model.KBNote{note, adr}
	ComputeBacklinks(notes)
	if !slices.Equal(notes[0].Backlinks, []string{"adr-001-jwt"}) {
		t.Fatalf("expected auth-token-rotation backlink from adr-001-jwt, got: %v", notes[0].Backlinks)
	}
	if !slices.Equal(notes[1].Backlinks, []string{"auth-token-rotation"}) {
		t.Fatalf("expected adr-001-jwt backlink from auth-token-rotation, got: %v", notes[1].Backlinks)
	}

	// 4. IsExcludedDocPath vs IsRetrievableDoc separation
	if !IsExcludedDocPath("docs/adr/adr-001-jwt.md") || !IsRetrievableDoc("docs/adr/adr-001-jwt.md") {
		t.Fatalf("docs/adr must be excluded from drift checks BUT retrievable in loup ctx!")
	}
	if IsRetrievableDoc("docs/loup/OVERVIEW.md") {
		t.Fatalf("auto-generated docs/loup must NOT be retrievable as human KB")
	}
}

func TestBM25ConceptSearchAndDocsCacheRoundTrip(t *testing.T) {
	notes := []model.KBNote{
		{
			ID:      "auth-token-rotation",
			File:    "docs/kb/auth-token-rotation.md",
			Title:   "Refresh Token Rotation Invariant",
			Summary: "Single-use refresh tokens revoke the token family on reuse.",
			Status:  "active",
			Tags:    []string{"security", "auth"},
			Body:    "Call RotateRefreshToken inside a DB transaction.",
		},
		{
			ID:      "billing-retry",
			File:    "docs/kb/billing-retry.md",
			Title:   "Stripe Webhook Idempotency",
			Summary: "Deduplicate invoice webhooks by event ID.",
			Status:  "active",
			Tags:    []string{"billing"},
			Body:    "Store processed webhook keys in stripe_events.",
		},
	}

	hits := SearchBM25("token rotation", notes, nil, 5)
	if len(hits) == 0 || !hits[0].IsNote || hits[0].Note.ID != "auth-token-rotation" {
		t.Fatalf("expected BM25 top hit auth-token-rotation, got %+v", hits)
	}

	// DocsCache CBOR+Zstd persistence + KBDirsHash invalidation!
	dir := t.TempDir()
	c := LoadDocsCache(dir, []string{"docs/kb", "docs/adr"})
	c.ByContentKey[BlobCacheKey("docs/kb/auth-token-rotation.md", "abc123")] = &CachedDocFile{
		Note: &notes[0],
	}
	if err := c.Save(dir); err != nil {
		t.Fatalf("DocsCache.Save: %v", err)
	}
	loaded := LoadDocsCache(dir, []string{"docs/kb", "docs/adr"})
	if len(loaded.ByContentKey) != 1 {
		t.Fatalf("expected 1 cached doc file, got %d", len(loaded.ByContentKey))
	}
	// Changing kbDirs MUST auto-invalidate cache cleanly!
	invalidated := LoadDocsCache(dir, []string{"knowledge"})
	if len(invalidated.ByContentKey) != 0 {
		t.Fatalf("expected KBDirsHash change to invalidate docs cache, got %d entries", len(invalidated.ByContentKey))
	}

	tpl := RenderKBTemplate("cache-policy", "Cache Policy", []string{"internal/cache/**", "internal/cache/store.go#Evict", "POST /v1/cache/clear"})
	if !strings.Contains(tpl, "id: cache-policy") || !strings.Contains(tpl, "internal/cache/store.go#Evict") || !strings.Contains(tpl, "POST /v1/cache/clear") {
		t.Fatalf("unexpected RenderKBTemplate:\n%s", tpl)
	}
}

func TestWave6RedTeamEdgeCases(t *testing.T) {
	// 1. Generic Docusaurus/GitHub template with `title:`/`id:` outside kbDirs MUST NOT become active KBNote!
	docusaurus := []byte("---\nid: intro\ntitle: Welcome\n---\n# Welcome\nUse `application/json`.\n")
	if _, ok := ParseKBNote("website/docs/intro.md", docusaurus, DefaultKBDirs); ok {
		t.Fatalf("generic frontmatter doc outside kbDirs must NOT be promoted to KBNote")
	}

	// 2. Zero-config note inside docs/kb mentioning `application/json` has ExplicitApplies=false (no false KB_BROKEN_PATH_LINK!)
	zeroCfg := []byte("# API Headers\n\nSend `application/json`, double-backtick ``[[rules]]``, and embed ![[arch.png]].\n")
	n, ok := ParseKBNote("docs/kb/headers.md", zeroCfg, DefaultKBDirs)
	if !ok {
		t.Fatal("expected docs/kb/headers.md to parse as zero-config KBNote")
	}
	if n.ExplicitApplies {
		t.Fatalf("zero-config note must have ExplicitApplies=false")
	}
	if len(n.Links) != 0 {
		t.Fatalf("double-backtick ``[[rules]]`` and ![[arch.png]] embed must NOT be extracted as wikilinks: %v", n.Links)
	}

	// 3. BOM + `...` frontmatter terminator + exact StartLine + Unicode filename slugify
	bomSrc := append([]byte{0xEF, 0xBB, 0xBF}, []byte("---\nstatus: active\n...\n# Заголовок\nТело\n")...)
	secs := ParseMarkdown("docs/kb/архитектура.md", bomSrc)
	if len(secs) != 1 || secs[0].StartLine != 4 {
		t.Fatalf("expected BOM + `...` frontmatter StartLine=4, got %+v", secs)
	}
	uNote, ok := ParseKBNote("docs/kb/архитектура.md", bomSrc, DefaultKBDirs)
	if !ok || uNote.ID == "" {
		t.Fatalf("expected non-empty Unicode slug ID, got %+v", uNote)
	}

	// 4. Malformed YAML in docs/kb surfaces ParseError instead of silently dropping `status: deprecated`!
	badYAML := []byte("---\nstatus: [unclosed\n---\n# Broken\n")
	badNote, ok := ParseKBNote("docs/kb/broken.md", badYAML, DefaultKBDirs)
	if !ok || badNote.ParseError == "" {
		t.Fatalf("expected malformed YAML in docs/kb to populate ParseError, got %+v", badNote)
	}
}
