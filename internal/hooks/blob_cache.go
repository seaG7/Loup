package hooks

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/klauspost/compress/zstd"

	"github.com/seaG7/Loup/internal/gitrepo"
)

const (
	headBlobsDirName  = "head-blobs"
	maxCachedBlobSize = 2 * 1024 * 1024 // 2 MiB max single cached HEAD blob
)

var (
	blobZstdDecPool = sync.Pool{
		New: func() any {
			d, err := zstd.NewReader(nil, zstd.WithDecoderMaxMemory(8*1024*1024))
			if err != nil {
				return nil
			}
			return d
		},
	}
	blobZstdEncPool = sync.Pool{
		New: func() any {
			e, err := zstd.NewWriter(nil, zstd.WithLowerEncoderMem(true))
			if err != nil {
				return nil
			}
			return e
		},
	}
)

// loadHeadBlobCachedReadOnly reads a pre-cached HEAD blob from `<cacheDir>/head-blobs/`
// with ZERO `git.exe` subprocesses and ZERO disk writes (for PreToolUse hot path).
func loadHeadBlobCachedReadOnly(repo *gitrepo.Repo, headSHA, rel string) []byte {
	if repo == nil || rel == "" || repo.CacheDir() == "" {
		return nil
	}
	if len(headSHA) < 12 {
		if _, fastSHA, err := gitrepo.OpenFast(context.Background(), repo.TopLevel); err == nil && len(fastSHA) >= 12 {
			headSHA = fastSHA
		} else {
			return nil
		}
	}
	normRel := filepath.ToSlash(rel)
	key := headSHA[:12] + "-" + shortSHA256(normRel)
	dataPath := filepath.Join(repo.CacheDir(), headBlobsDirName, key+".zst")
	comp, err := os.ReadFile(dataPath)
	if err != nil || len(comp) == 0 {
		return nil
	}
	if dec, ok := blobZstdDecPool.Get().(*zstd.Decoder); ok && dec != nil {
		raw, decErr := dec.DecodeAll(comp, nil)
		blobZstdDecPool.Put(dec)
		if decErr == nil {
			return raw
		}
	}
	return nil
}

// loadHeadBlobCached returns committed `HEAD:<rel>` bytes using `<cacheDir>/head-blobs/<headSHA[:12]>-<pathHash>.zst`.
// First edit of a file per commit pays 1 `git show`; every subsequent edit on the same HEAD hits disk in <3ms
// with zero git subprocess forks and pooled zstd codecs!
func loadHeadBlobCached(ctx context.Context, repo *gitrepo.Repo, rel string) []byte {
	if repo == nil || rel == "" {
		return nil
	}
	normRel := filepath.ToSlash(rel)
	cacheDir := repo.CacheDir()
	_, headSHA, fErr := gitrepo.OpenFast(ctx, repo.TopLevel)
	if fErr != nil || len(headSHA) < 12 || cacheDir == "" {
		raw, _ := repo.ShowFile(ctx, "HEAD", normRel)
		return raw
	}
	prefix := headSHA[:12]
	blobDir := filepath.Join(cacheDir, headBlobsDirName)
	key := prefix + "-" + shortSHA256(normRel)
	dataPath := filepath.Join(blobDir, key+".zst")
	absentPath := filepath.Join(blobDir, key+".absent")

	if _, err := os.Stat(absentPath); err == nil {
		return nil
	}
	if comp, err := os.ReadFile(dataPath); err == nil && len(comp) > 0 {
		if dec, ok := blobZstdDecPool.Get().(*zstd.Decoder); ok && dec != nil {
			raw, decErr := dec.DecodeAll(comp, nil)
			blobZstdDecPool.Put(dec)
			if decErr == nil {
				return raw
			}
		}
	}

	raw, err := repo.ShowFile(ctx, "HEAD", normRel)
	_ = os.MkdirAll(blobDir, 0o700)
	pruneOldHeadBlobs(blobDir, prefix+"-")
	if err != nil || len(raw) == 0 {
		writeHookTempAtomic(absentPath, []byte("0"))
		return nil
	}
	if len(raw) <= maxCachedBlobSize {
		if enc, ok := blobZstdEncPool.Get().(*zstd.Encoder); ok && enc != nil {
			comp := enc.EncodeAll(raw, make([]byte, 0, len(raw)/3))
			blobZstdEncPool.Put(enc)
			writeHookTempAtomic(dataPath, comp)
		}
	}
	return raw
}

func pruneOldHeadBlobs(blobDir, keepPrefix string) {
	entries, err := os.ReadDir(blobDir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if !strings.HasPrefix(e.Name(), keepPrefix) {
			_ = os.Remove(filepath.Join(blobDir, e.Name()))
		}
	}
}
