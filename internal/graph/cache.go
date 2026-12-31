package graph

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/crc32"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/klauspost/compress/zstd"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/model"
)

const (
	// FactsCacheFileName is the local on-disk filename of the CBOR+Zstd parsed facts cache.
	FactsCacheFileName = "facts.cbor.zst"
	// FactsDeltaFileName is the self-framing delta-journal sidecar for fast incremental updates (<1ms!).
	FactsDeltaFileName = "facts-delta.cbor"
	factsLockFileName  = "facts.lock"
	factsLockStale     = 5 * time.Second
	maxDeltaBytes      = 512 * 1024
	maxDeltaFrames     = 48
)

var (
	graphZstdDecPool = sync.Pool{
		New: func() any {
			d, err := zstd.NewReader(nil, zstd.WithDecoderMaxMemory(256<<20), zstd.WithDecoderConcurrency(1))
			if err != nil {
				return nil
			}
			return d
		},
	}
	graphZstdEncPool = sync.Pool{
		New: func() any {
			e, err := zstd.NewWriter(nil, zstd.WithLowerEncoderMem(true), zstd.WithEncoderLevel(zstd.SpeedFastest), zstd.WithEncoderConcurrency(1))
			if err != nil {
				return nil
			}
			return e
		},
	}
)

func decodeGraphZstd(raw []byte) ([]byte, error) {
	if dec, ok := graphZstdDecPool.Get().(*zstd.Decoder); ok && dec != nil {
		defer graphZstdDecPool.Put(dec)
		return dec.DecodeAll(raw, nil)
	}
	dec, err := zstd.NewReader(nil, zstd.WithDecoderMaxMemory(256<<20))
	if err != nil {
		return nil, err
	}
	defer dec.Close()
	return dec.DecodeAll(raw, nil)
}

func encodeGraphZstd(plain []byte) ([]byte, error) {
	if enc, ok := graphZstdEncPool.Get().(*zstd.Encoder); ok && enc != nil {
		defer graphZstdEncPool.Put(enc)
		return enc.EncodeAll(plain, make([]byte, 0, len(plain)/3)), nil
	}
	enc, err := zstd.NewWriter(nil, zstd.WithLowerEncoderMem(true), zstd.WithEncoderLevel(zstd.SpeedFastest))
	if err != nil {
		return nil, err
	}
	defer enc.Close()
	return enc.EncodeAll(plain, make([]byte, 0, len(plain)/3)), nil
}

// ErrDeltaNeedsCompaction indicates the delta sidecar cannot be used (missing base cache or over threshold)
// and the caller should perform a full atomic FactsCache.Save().
var ErrDeltaNeedsCompaction = errors.New("facts delta sidecar needs full compaction")

// FactsCache stores parsed FileFacts keyed by Blob OID or content SHA-256 + relPath,
// scoped by SchemaVersion and LangSpecHash (auto-invalidates when `.loup/languages/*` changes!).
type FactsCache struct {
	SchemaVersion int                           `cbor:"1,keyasint"`
	ByContentKey  map[string]*astcore.FileFacts `cbor:"2,keyasint"`
	LangSpecHash  string                        `cbor:"3,keyasint,omitempty"`
}

type factsDeltaFrame struct {
	SchemaVersion int                           `cbor:"1,keyasint"`
	LangSpecHash  string                        `cbor:"2,keyasint,omitempty"`
	BaseMtimeNano int64                         `cbor:"3,keyasint"`
	Entries       map[string]*astcore.FileFacts `cbor:"4,keyasint"`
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

func withFactsLock(cacheDir string, fn func() error) error {
	return model.WithFileLock(filepath.Join(cacheDir, factsLockFileName), factsLockStale, 50, 30*time.Millisecond, fn)
}

// LoadFactsCache loads <cacheDir>/facts.cbor.zst, silently rebuilding on schema mismatch.
func LoadFactsCache(cacheDir string) *FactsCache {
	return LoadFactsCacheWithSpec(cacheDir, "")
}

// LoadFactsCacheWithSeed loads local `<cacheDir>/facts.cbor.zst` first; if empty/missing and
// `sharedSeedDir` differs (linked git worktree cold start), seeds read-only from `sharedSeedDir`
// without ever writing back to `sharedSeedDir`.
func LoadFactsCacheWithSeed(cacheDir, sharedSeedDir, specHash string) *FactsCache {
	c := LoadFactsCacheWithSpec(cacheDir, specHash)
	if len(c.ByContentKey) == 0 && sharedSeedDir != "" && sharedSeedDir != cacheDir {
		seed := LoadFactsCacheWithSpec(sharedSeedDir, specHash)
		if len(seed.ByContentKey) > 0 {
			return seed
		}
	}
	return c
}

// LoadFactsCacheWithSpec loads <cacheDir>/facts.cbor.zst AND replays any matching self-framing records
// from `<cacheDir>/facts-delta.cbor`, silently ignoring torn tail frames and rebuilding on schema mismatch.
func LoadFactsCacheWithSpec(cacheDir, specHash string) *FactsCache {
	empty := &FactsCache{
		SchemaVersion: model.CacheSchemaVersion,
		ByContentKey:  make(map[string]*astcore.FileFacts),
		LangSpecHash:  specHash,
	}
	basePath := filepath.Join(cacheDir, FactsCacheFileName)
	baseInfo, sErr := os.Stat(basePath)
	if sErr != nil {
		return empty
	}
	raw, err := os.ReadFile(basePath)
	if err != nil {
		return empty
	}
	plain, err := decodeGraphZstd(raw)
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
	replayDeltaJournal(&c, filepath.Join(cacheDir, FactsDeltaFileName), baseInfo.ModTime().UnixNano(), specHash)
	return &c
}

func replayDeltaJournal(c *FactsCache, deltaPath string, baseMtimeNano int64, specHash string) {
	raw, err := os.ReadFile(deltaPath)
	if err != nil || len(raw) < 8 {
		return
	}
	off := 0
	for off+8 <= len(raw) {
		frameLen := int(binary.BigEndian.Uint32(raw[off : off+4]))
		wantCRC := binary.BigEndian.Uint32(raw[off+4 : off+8])
		off += 8
		if frameLen <= 0 || off+frameLen > len(raw) {
			break // Torn/truncated tail frame — stop cleanly!
		}
		payload := raw[off : off+frameLen]
		off += frameLen
		if crc32.ChecksumIEEE(payload) != wantCRC {
			break // Corrupted/torn tail frame — stop cleanly!
		}
		var frame factsDeltaFrame
		if err := cbor.Unmarshal(payload, &frame); err != nil {
			break
		}
		if frame.SchemaVersion != model.CacheSchemaVersion || frame.LangSpecHash != specHash || frame.BaseMtimeNano != baseMtimeNano {
			continue
		}
		for k, v := range frame.Entries {
			if v != nil {
				c.ByContentKey[k] = v
			}
		}
	}
}

// AppendDelta appends a self-framing CBOR+CRC32 delta record to `<cacheDir>/facts-delta.cbor` (<1ms!)
// instead of re-encoding all unchanged FileFacts into `facts.cbor.zst`.
// Returns ErrDeltaNeedsCompaction when the base cache is missing or the sidecar exceeds compaction thresholds.
func (c *FactsCache) AppendDelta(cacheDir string, newEntries map[string]*astcore.FileFacts) error {
	if len(newEntries) == 0 {
		return nil
	}
	return withFactsLock(cacheDir, func() error {
		baseInfo, err := os.Stat(filepath.Join(cacheDir, FactsCacheFileName))
		if err != nil {
			return ErrDeltaNeedsCompaction
		}
		deltaPath := filepath.Join(cacheDir, FactsDeltaFileName)
		if raw, dErr := os.ReadFile(deltaPath); dErr == nil && len(raw) > 0 {
			validOff, validFrames := scanValidDeltaPrefix(raw)
			if validOff < len(raw) {
				if validOff == 0 {
					return ErrDeltaNeedsCompaction
				}
				if tErr := os.Truncate(deltaPath, int64(validOff)); tErr != nil {
					return ErrDeltaNeedsCompaction
				}
			}
			if int64(validOff) >= maxDeltaBytes || validFrames >= maxDeltaFrames {
				return ErrDeltaNeedsCompaction
			}
		}
		frame := factsDeltaFrame{
			SchemaVersion: model.CacheSchemaVersion,
			LangSpecHash:  c.LangSpecHash,
			BaseMtimeNano: baseInfo.ModTime().UnixNano(),
			Entries:       newEntries,
		}
		payload, err := cbor.Marshal(frame)
		if err != nil {
			return err
		}
		rec := make([]byte, 8+len(payload))
		binary.BigEndian.PutUint32(rec[0:4], uint32(len(payload)))
		binary.BigEndian.PutUint32(rec[4:8], crc32.ChecksumIEEE(payload))
		copy(rec[8:], payload)

		f, err := os.OpenFile(deltaPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
		if err != nil {
			return err
		}
		_, wErr := f.Write(rec)
		cErr := f.Close()
		if wErr != nil {
			return wErr
		}
		return cErr
	})
}

// scanValidDeltaPrefix walks self-framing records verifying both length and CRC32
// and returns (validByteOffset, validFrameCount) so torn tail bytes can be repaired before appending.
func scanValidDeltaPrefix(raw []byte) (int, int) {
	off := 0
	frames := 0
	for off+8 <= len(raw) {
		frameLen := int(binary.BigEndian.Uint32(raw[off : off+4]))
		wantCRC := binary.BigEndian.Uint32(raw[off+4 : off+8])
		if frameLen <= 0 || off+8+frameLen > len(raw) {
			break
		}
		payload := raw[off+8 : off+8+frameLen]
		if crc32.ChecksumIEEE(payload) != wantCRC {
			break
		}
		off += 8 + frameLen
		frames++
	}
	return off, frames
}

// Prune removes stale cache entries not present in activeKeys (prevents unbounded cache growth).
func (c *FactsCache) Prune(activeKeys map[string]bool) {
	for k := range c.ByContentKey {
		if !activeKeys[k] {
			delete(c.ByContentKey, k)
		}
	}
}

// PruneHysteresis enforces 2-generation OID cache retention with a strict low-water target:
// evicts non-`oid:` dirty content-hash keys first, then trims excess inactive `oid:` keys down to
// `len(activeKeys) + budget/2` so `HEAD~1` Base blobs stay warm without causing prune thrash!
func (c *FactsCache) PruneHysteresis(activeKeys map[string]bool) {
	budget := max(256, len(activeKeys)/4)
	lowWater := len(activeKeys) + budget/2
	if len(c.ByContentKey) <= lowWater {
		return
	}
	// Phase 1: evict inactive non-OID (ephemeral working-tree SHA-256) keys first!
	for k := range c.ByContentKey {
		if !activeKeys[k] && !strings.HasPrefix(k, "oid:") {
			delete(c.ByContentKey, k)
		}
	}
	if len(c.ByContentKey) <= lowWater {
		return
	}
	// Phase 2: trim deterministic excess inactive `oid:` keys down to lowWater.
	excess := len(c.ByContentKey) - lowWater
	var inactiveOIDs []string
	for k := range c.ByContentKey {
		if !activeKeys[k] {
			inactiveOIDs = append(inactiveOIDs, k)
		}
	}
	slices.Sort(inactiveOIDs)
	for i := 0; i < excess && i < len(inactiveOIDs); i++ {
		delete(c.ByContentKey, inactiveOIDs[i])
	}
}

// Save atomically persists the full cache under `facts.lock` using zstd WithLowerEncoderMem(true) +
// Windows-safe rename retry, and unlinks `facts-delta.cbor` ONLY when its (Size, ModTime) is unchanged.
func (c *FactsCache) Save(cacheDir string) error {
	return withFactsLock(cacheDir, func() error {
		c.SchemaVersion = model.CacheSchemaVersion
		plain, err := cbor.Marshal(c)
		if err != nil {
			return fmt.Errorf("cbor marshal facts cache: %w", err)
		}

		comp, err := encodeGraphZstd(plain)
		if err != nil {
			return fmt.Errorf("zstd encode facts cache: %w", err)
		}

		deltaPath := filepath.Join(cacheDir, FactsDeltaFileName)
		preDeltaInfo, preDeltaErr := os.Stat(deltaPath)

		target := filepath.Join(cacheDir, FactsCacheFileName)
		f, err := os.CreateTemp(cacheDir, "facts.cbor.zst.*.tmp")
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
			return fmt.Errorf("atomic rename facts cache: %w", err)
		}

		// Only unlink delta sidecar if it existed before save and its (Size, ModTime) remained untouched.
		if preDeltaErr == nil {
			if postInfo, postErr := os.Stat(deltaPath); postErr == nil &&
				postInfo.Size() == preDeltaInfo.Size() && postInfo.ModTime().Equal(preDeltaInfo.ModTime()) {
				_ = os.Remove(deltaPath)
			}
		}
		return nil
	})
}
