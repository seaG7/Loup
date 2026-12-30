package docindex

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/klauspost/compress/zstd"

	"github.com/seaG7/Loup/internal/model"
)

// DocsCacheFileName is the local on-disk filename of the CBOR+Zstd parsed Markdown/KB cache.
const DocsCacheFileName = "docs.cbor.zst"

// CachedDocFile stores parsed sections and optional KBNote for a single Markdown file.
type CachedDocFile struct {
	Sections []model.DocSection `cbor:"1,keyasint,omitempty"`
	Note     *model.KBNote      `cbor:"2,keyasint,omitempty"`
}

// DocsCache persists parsed DocSections and KBNotes keyed by Git Blob OID (clean files) or
// SHA-256 content hash (dirty files) — NEVER mtime/size — scoped by SchemaVersion + KBDirsHash.
type DocsCache struct {
	SchemaVersion int                       `cbor:"1,keyasint"`
	KBDirsHash    string                    `cbor:"2,keyasint"`
	ByContentKey  map[string]*CachedDocFile `cbor:"3,keyasint"`
}

// KBDirsHash computes a stable fingerprint of the configured KBDirs so cache invalidates automatically on config change.
func KBDirsHash(kbDirs []string) string {
	if len(kbDirs) == 0 {
		kbDirs = DefaultKBDirs
	}
	norm := make([]string, len(kbDirs))
	for i, d := range kbDirs {
		norm[i] = strings.ToLower(strings.Trim(strings.ReplaceAll(filepath.ToSlash(d), `\`, "/"), "/"))
	}
	slices.Sort(norm)
	sum := sha256.Sum256([]byte(strings.Join(norm, "\x00")))
	return hex.EncodeToString(sum[:8])
}

// ContentCacheKey computes a path+content SHA-256 key for dirty or untracked markdown files.
func ContentCacheKey(relPath string, content []byte) string {
	sum := sha256.Sum256(content)
	return hex.EncodeToString(sum[:16]) + "\x00" + strings.ReplaceAll(filepath.ToSlash(relPath), `\`, "/")
}

// BlobCacheKey computes a zero-disk-I/O cache key directly from a clean tracked file's Git Blob OID.
func BlobCacheKey(relPath, blobOID string) string {
	return "oid:" + blobOID + "\x00" + strings.ReplaceAll(filepath.ToSlash(relPath), `\`, "/")
}

// LoadDocsCache loads <cacheDir>/docs.cbor.zst, silently rebuilding on schema or KBDirsHash mismatch.
func LoadDocsCache(cacheDir string, kbDirs []string) *DocsCache {
	h := KBDirsHash(kbDirs)
	empty := &DocsCache{
		SchemaVersion: model.DocsCacheSchemaVersion,
		KBDirsHash:    h,
		ByContentKey:  make(map[string]*CachedDocFile),
	}
	if cacheDir == "" {
		return empty
	}
	raw, err := os.ReadFile(filepath.Join(cacheDir, DocsCacheFileName))
	if err != nil {
		return empty
	}
	dec, err := zstd.NewReader(nil, zstd.WithDecoderMaxMemory(256<<20))
	if err != nil {
		return empty
	}
	defer dec.Close()

	plain, err := dec.DecodeAll(raw, nil)
	if err != nil {
		return empty
	}
	var c DocsCache
	if err := cbor.Unmarshal(plain, &c); err != nil || c.SchemaVersion != model.DocsCacheSchemaVersion || c.KBDirsHash != h {
		return empty
	}
	if c.ByContentKey == nil {
		c.ByContentKey = make(map[string]*CachedDocFile)
	}
	return &c
}

// Prune removes stale cache entries not present in activeKeys.
func (c *DocsCache) Prune(activeKeys map[string]bool) {
	for k := range c.ByContentKey {
		if !activeKeys[k] {
			delete(c.ByContentKey, k)
		}
	}
}

// Save atomically persists <cacheDir>/docs.cbor.zst under docs.lock using zstd WithLowerEncoderMem(true) +
// Windows-safe rename retry via Layer-0 model.WithFileLock and model.RenameWithRetry.
func (c *DocsCache) Save(cacheDir string) error {
	if cacheDir == "" {
		return nil
	}
	return model.WithFileLock(filepath.Join(cacheDir, "docs.lock"), 10*time.Second, 30, 20*time.Millisecond, func() error {
		if err := os.MkdirAll(cacheDir, 0o755); err != nil {
			return fmt.Errorf("mkdir docs cache dir: %w", err)
		}
		c.SchemaVersion = model.DocsCacheSchemaVersion
		plain, err := cbor.Marshal(c)
		if err != nil {
			return fmt.Errorf("cbor marshal docs cache: %w", err)
		}

		var buf bytes.Buffer
		enc, err := zstd.NewWriter(&buf, zstd.WithLowerEncoderMem(true))
		if err != nil {
			return fmt.Errorf("zstd writer: %w", err)
		}
		if _, err := enc.Write(plain); err != nil {
			_ = enc.Close()
			return err
		}
		if err := enc.Close(); err != nil {
			return err
		}

		target := filepath.Join(cacheDir, DocsCacheFileName)
		f, err := os.CreateTemp(cacheDir, "docs.cbor.zst.*.tmp")
		if err != nil {
			return err
		}
		tmp := f.Name()
		if _, err := f.Write(buf.Bytes()); err != nil {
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
		if err := model.RenameWithRetry(tmp, target); err != nil {
			return fmt.Errorf("atomic rename docs cache: %w", err)
		}
		return nil
	})
}
