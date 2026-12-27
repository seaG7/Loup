package graph

import (
	"bytes"
	"crypto/rand"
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
	maxDeltaFrames     = 64
)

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
	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		return err
	}
	lockPath := filepath.Join(cacheDir, factsLockFileName)
	var nonceBuf [8]byte
	_, _ = rand.Read(nonceBuf[:])
	nonce := fmt.Sprintf("%d:%d:%s", os.Getpid(), time.Now().UnixNano(), hex.EncodeToString(nonceBuf[:]))
	acquired := false
	for range 50 {
		f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			_, _ = f.WriteString(nonce)
			_ = f.Close()
			acquired = true
			break
		}
		if info, sErr := os.Stat(lockPath); sErr == nil && time.Since(info.ModTime()) > factsLockStale {
			_ = os.Remove(lockPath)
			continue
		}
		time.Sleep(30 * time.Millisecond)
	}
	if !acquired {
		return fmt.Errorf("facts cache lock busy (%s)", lockPath)
	}
	defer func() {
		// Verify lock ownership nonce before unlinking so a slow writer never deletes a successor's lock!
		if raw, err := os.ReadFile(lockPath); err == nil && string(raw) == nonce {
			_ = os.Remove(lockPath)
		}
	}()
	return fn()
}

// LoadFactsCache loads <cacheDir>/facts.cbor.zst, silently rebuilding on schema mismatch.
func LoadFactsCache(cacheDir string) *FactsCache {
	return LoadFactsCacheWithSpec(cacheDir, "")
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

		deltaPath := filepath.Join(cacheDir, FactsDeltaFileName)
		preDeltaInfo, preDeltaErr := os.Stat(deltaPath)

		target := filepath.Join(cacheDir, FactsCacheFileName)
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

		delays := []time.Duration{5 * time.Millisecond, 15 * time.Millisecond, 30 * time.Millisecond, 50 * time.Millisecond, 80 * time.Millisecond}
		var lastErr error
		renamed := false
		for i := range len(delays) + 1 {
			if err := os.Rename(tmp, target); err == nil {
				renamed = true
				break
			} else {
				lastErr = err
			}
			if i < len(delays) {
				time.Sleep(delays[i])
			}
		}
		if !renamed {
			_ = os.Remove(tmp)
			return fmt.Errorf("atomic rename facts cache: %w", lastErr)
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
