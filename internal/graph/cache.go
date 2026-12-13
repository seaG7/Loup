package graph

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/klauspost/compress/zstd"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/model"
)

// FactsCacheFileName is the local on-disk filename of the CBOR+Zstd parsed facts cache.
const FactsCacheFileName = "facts.cbor.zst"

// FactsCache stores parsed FileFacts keyed by Blob OID or content SHA-256 + relPath,
// scoped by SchemaVersion and LangSpecHash (auto-invalidates when `.loup/languages/*` changes!).
type FactsCache struct {
	SchemaVersion int                           `cbor:"1,keyasint"`
	ByContentKey  map[string]*astcore.FileFacts `cbor:"2,keyasint"`
	LangSpecHash  string                        `cbor:"3,keyasint,omitempty"`
}

// CacheKey computes the exact path+content fingerprint of live file bytes.
func CacheKey(relPath string, content []byte) string {
	sum := sha256.Sum256(content)
	return hex.EncodeToString(sum[:16]) + "\x00" + filepath.ToSlash(relPath)
}

// BlobCacheKey computes a zero-disk-I/O cache key directly from a clean file's Git Blob OID.
func BlobCacheKey(relPath, blobOID string) string {
	return "oid:" + blobOID + "\x00" + filepath.ToSlash(relPath)
}

// LoadFactsCache loads <cacheDir>/facts.cbor.zst, silently rebuilding on schema mismatch.
func LoadFactsCache(cacheDir string) *FactsCache {
	return LoadFactsCacheWithSpec(cacheDir, "")
}

// LoadFactsCacheWithSpec loads <cacheDir>/facts.cbor.zst, silently rebuilding on schema OR custom language spec mismatch.
func LoadFactsCacheWithSpec(cacheDir, specHash string) *FactsCache {
	empty := &FactsCache{
		SchemaVersion: model.CacheSchemaVersion,
		ByContentKey:  make(map[string]*astcore.FileFacts),
		LangSpecHash:  specHash,
	}
	raw, err := os.ReadFile(filepath.Join(cacheDir, "facts.cbor.zst"))
	if err != nil {
		return empty
	}
	dec, err := zstd.NewReader(nil)
	if err != nil {
		return empty
	}
	defer dec.Close()

	plain, err := dec.DecodeAll(raw, nil)
	if err != nil {
		return empty
	}
	var c FactsCache
	if err := cbor.Unmarshal(plain, &c); err != nil || c.SchemaVersion != model.CacheSchemaVersion || c.LangSpecHash != specHash {
		return empty
	}
	if c.ByContentKey == nil {
		c.ByContentKey = make(map[string]*astcore.FileFacts)
	}
	return &c
}

// Prune removes stale cache entries not present in activeKeys (prevents unbounded cache growth).
func (c *FactsCache) Prune(activeKeys map[string]bool) {
	for k := range c.ByContentKey {
		if !activeKeys[k] {
			delete(c.ByContentKey, k)
		}
	}
}

// Save atomically persists the cache using zstd WithLowerEncoderMem(true) + Windows-safe rename retry.
func (c *FactsCache) Save(cacheDir string) error {
	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		return fmt.Errorf("mkdir cache dir: %w", err)
	}
	c.SchemaVersion = model.CacheSchemaVersion
	plain, err := cbor.Marshal(c)
	if err != nil {
		return fmt.Errorf("cbor marshal facts cache: %w", err)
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

	target := filepath.Join(cacheDir, "facts.cbor.zst")
	f, err := os.CreateTemp(cacheDir, "facts.cbor.zst.*.tmp")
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

	delays := []time.Duration{5 * time.Millisecond, 15 * time.Millisecond, 40 * time.Millisecond}
	var lastErr error
	for i := range len(delays) + 1 {
		if err := os.Rename(tmp, target); err == nil {
			return nil
		} else {
			lastErr = err
		}
		if i < len(delays) {
			time.Sleep(delays[i])
		}
	}
	_ = os.Remove(tmp)
	return fmt.Errorf("atomic rename facts cache: %w", lastErr)
}
