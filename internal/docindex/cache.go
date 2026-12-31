package docindex

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/klauspost/compress/zstd"

	"github.com/seaG7/Loup/internal/model"
)

// DocsCacheFileName is the local on-disk filename of the CBOR+Zstd parsed Markdown/KB cache.
const DocsCacheFileName = "docs.cbor.zst"

var (
	docsZstdDecPool = sync.Pool{
		New: func() any {
			d, err := zstd.NewReader(nil, zstd.WithDecoderMaxMemory(256<<20), zstd.WithDecoderConcurrency(1))
			if err != nil {
				return nil
			}
			return d
		},
	}
	docsZstdEncPool = sync.Pool{
		New: func() any {
			e, err := zstd.NewWriter(nil, zstd.WithLowerEncoderMem(true), zstd.WithEncoderLevel(zstd.SpeedFastest), zstd.WithEncoderConcurrency(1))
			if err != nil {
				return nil
			}
			return e
		},
	}
)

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

// LoadDocsCacheWithSeed loads local `<cacheDir>/docs.cbor.zst`, falling back read-only to
// `sharedSeedDir` on linked worktree cold starts without ever writing back to `sharedSeedDir`.
func LoadDocsCacheWithSeed(cacheDir, sharedSeedDir string, kbDirs []string) *DocsCache {
	c := LoadDocsCache(cacheDir, kbDirs)
	if len(c.ByContentKey) == 0 && sharedSeedDir != "" && sharedSeedDir != cacheDir {
		seed := LoadDocsCache(sharedSeedDir, kbDirs)
		if len(seed.ByContentKey) > 0 {
			return seed
		}
	}
	return c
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
	var plain []byte
	if dec, ok := docsZstdDecPool.Get().(*zstd.Decoder); ok && dec != nil {
		plain, err = dec.DecodeAll(raw, nil)
		docsZstdDecPool.Put(dec)
	} else {
		var d *zstd.Decoder
		d, err = zstd.NewReader(nil, zstd.WithDecoderMaxMemory(256<<20))
		if err != nil {
			return empty
		}
		plain, err = d.DecodeAll(raw, nil)
		d.Close()
	}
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

		var comp []byte
		if enc, ok := docsZstdEncPool.Get().(*zstd.Encoder); ok && enc != nil {
			comp = enc.EncodeAll(plain, make([]byte, 0, len(plain)/3))
			docsZstdEncPool.Put(enc)
		} else {
			enc, zErr := zstd.NewWriter(nil, zstd.WithLowerEncoderMem(true), zstd.WithEncoderLevel(zstd.SpeedFastest))
			if zErr != nil {
				return fmt.Errorf("zstd writer: %w", zErr)
			}
			comp = enc.EncodeAll(plain, make([]byte, 0, len(plain)/3))
			_ = enc.Close()
		}

		target := filepath.Join(cacheDir, DocsCacheFileName)
		f, err := os.CreateTemp(cacheDir, "docs.cbor.zst.*.tmp")
		if err != nil {
			return err
		}
		tmp := f.Name()
		if _, err := f.Write(comp); err != nil {
			_ = f.Close()
			_ = os.Remove(tmp)
			return err
		}
		// Rebuildable cache: skip f.Sync() (atomic temp write + close + rename is crash-safe without SSD fsync stalls).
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
