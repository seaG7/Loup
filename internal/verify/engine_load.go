package verify

import (
	"cmp"
	"context"
	"crypto/sha1"
	"encoding/hex"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/model"
)

type loadedChange struct {
	ch        gitrepo.FileChange
	baseBytes []byte
	headBytes []byte
	headNorm  string
}

// targetBlobSpec returns the git object spec (`:0:<path>` for --staged, `<HeadRef>:<path>` for commits)
// and true when target bytes MUST be fetched from Git rather than the disk working tree.
func targetBlobSpec(opts Options, relPath string) (string, bool) {
	if opts.StagedOnly {
		return ":0:" + filepath.ToSlash(relPath), true
	}
	if opts.HeadRef != "" {
		return opts.HeadRef + ":" + filepath.ToSlash(relPath), true
	}
	return "", false
}

func readTargetFileBytes(ctx context.Context, repo *gitrepo.Repo, opts Options, relPath string) ([]byte, error) {
	if opts.StagedOnly {
		return repo.ShowStagedFile(ctx, relPath)
	}
	if opts.HeadRef != "" {
		return repo.ShowFile(ctx, opts.HeadRef, relPath)
	}
	return repo.ReadWorkingFile(relPath)
}

// checkExcludedTextSecurity runs HardBlocker Unicode backdoor, secret, and lockfile checks on excluded
// text files so `exclude_paths` can NEVER bypass security gates (batched in a single `git cat-file`).
func checkExcludedTextSecurity(ctx context.Context, repo *gitrepo.Repo, excludedTextChanges []gitrepo.FileChange, opts Options, policyCfg config.Config) []model.Finding {
	if len(excludedTextChanges) == 0 || repo == nil {
		return nil
	}
	var exSpecs []string
	for _, ch := range excludedTextChanges {
		if spec, ok := targetBlobSpec(opts, ch.Path); ok {
			exSpecs = append(exSpecs, spec)
		}
		if ch.Kind != gitrepo.ChangeAdded && !ch.Untracked && opts.BaseRef != "" {
			exSpecs = append(exSpecs, opts.BaseRef+":"+filepath.ToSlash(cmp.Or(ch.OldPath, ch.Path)))
		}
	}
	var exBlobs map[string][]byte
	if len(exSpecs) > 0 {
		exBlobs, _ = repo.BatchShowFiles(ctx, exSpecs)
	}
	var out []model.Finding
	for _, ch := range excludedTextChanges {
		var hb, bb []byte
		if spec, ok := targetBlobSpec(opts, ch.Path); ok {
			if exBlobs != nil {
				hb = exBlobs[spec]
			} else if opts.StagedOnly {
				hb, _ = repo.ShowStagedFile(ctx, ch.Path)
			} else {
				hb, _ = repo.ShowFile(ctx, opts.HeadRef, ch.Path)
			}
		} else {
			hb, _ = repo.ReadWorkingFile(ch.Path)
		}
		if len(hb) == 0 || isBinaryForPath(ch.Path, hb) {
			continue
		}
		if f, ok := detectUnicodeBackdoorWithConfig(ch.Path, string(hb), true, policyCfg); ok {
			out = append(out, f)
		}
		if ch.Kind != gitrepo.ChangeAdded && !ch.Untracked && opts.BaseRef != "" {
			refPath := filepath.ToSlash(cmp.Or(ch.OldPath, ch.Path))
			if exBlobs != nil {
				bb = exBlobs[opts.BaseRef+":"+refPath]
			} else {
				bb, _ = repo.ShowFile(ctx, opts.BaseRef, refPath)
			}
		}
		out = append(out, CheckSecretsOnly(ch.Path, bb, hb)...)
		out = append(out, CheckGitHubActionsSecurity(ch.Path, bb, hb)...)
		if isLockfileName(strings.ToLower(filepath.Base(ch.Path))) {
			out = append(out, CheckLockfileIntegrity(ch.Path, bb, hb)...)
		}
	}
	return out
}

// loadFilteredChanges batch-fetches BaseRef and HeadRef/staged/working-tree blobs for filtered changes.
func loadFilteredChanges(ctx context.Context, repo *gitrepo.Repo, filtered []gitrepo.FileChange, opts Options) (
	loaded []loadedChange,
	baseRawByPath map[string][]byte,
	headRawByPath map[string][]byte,
	headFileBytes map[string][]byte,
	deletedFiles map[string]bool,
	liveFiles map[string]bool,
) {
	var batchSpecs []string
	for _, ch := range filtered {
		if ch.Kind != gitrepo.ChangeAdded && !ch.Untracked && opts.BaseRef != "" {
			refPath := cmp.Or(ch.OldPath, ch.Path)
			batchSpecs = append(batchSpecs, opts.BaseRef+":"+filepath.ToSlash(refPath))
		}
		if ch.Kind != gitrepo.ChangeDeleted {
			if spec, ok := targetBlobSpec(opts, ch.Path); ok {
				batchSpecs = append(batchSpecs, spec)
			}
		}
	}
	var batchBlobs map[string][]byte
	if repo != nil && len(batchSpecs) > 0 {
		var batchErr error
		batchBlobs, batchErr = repo.BatchShowFiles(ctx, batchSpecs)
		if batchErr != nil {
			batchBlobs = nil // Trigger clean ShowFile fallback instead of failing open!
		}
	}

	baseRawByPath = make(map[string][]byte, len(filtered))
	headRawByPath = make(map[string][]byte, len(filtered))
	if opts.HeadRef != "" || opts.StagedOnly {
		headFileBytes = make(map[string][]byte, len(filtered))
	}
	deletedFiles = make(map[string]bool)
	liveFiles = make(map[string]bool)
	loaded = make([]loadedChange, 0, len(filtered))

	var workingRaw map[string][]byte
	if repo != nil && opts.HeadRef == "" && !opts.StagedOnly {
		var diskRels []string
		for _, ch := range filtered {
			if ch.Kind != gitrepo.ChangeDeleted {
				diskRels = append(diskRels, ch.Path)
			}
		}
		workingRaw = repo.ReadWorkingFiles(diskRels, 0)
	}
	for _, ch := range filtered {
		var baseBytes, headBytes []byte
		if ch.Kind != gitrepo.ChangeAdded && !ch.Untracked && opts.BaseRef != "" {
			refPath := cmp.Or(ch.OldPath, ch.Path)
			spec := opts.BaseRef + ":" + filepath.ToSlash(refPath)
			if b, ok := batchBlobs[spec]; ok {
				baseBytes = b
			} else if batchBlobs == nil && repo != nil {
				if b, err := repo.ShowFile(ctx, opts.BaseRef, refPath); err == nil {
					baseBytes = b
				}
			}
		}
		if ch.Kind == gitrepo.ChangeRenamed && ch.OldPath != "" {
			deletedFiles[ch.OldPath] = true
		}
		if ch.Kind != gitrepo.ChangeDeleted {
			liveFiles[ch.Path] = true
			if spec, ok := targetBlobSpec(opts, ch.Path); ok {
				if b, hit := batchBlobs[spec]; hit {
					headBytes = b
					headFileBytes[ch.Path] = b
				} else if batchBlobs == nil && repo != nil {
					var b []byte
					var err error
					if opts.StagedOnly {
						b, err = repo.ShowStagedFile(ctx, ch.Path)
					} else {
						b, err = repo.ShowFile(ctx, opts.HeadRef, ch.Path)
					}
					if err == nil {
						headBytes = b
						headFileBytes[ch.Path] = b
					}
				}
			} else if b, hit := workingRaw[filepath.ToSlash(ch.Path)]; hit {
				headBytes = b
			} else if repo != nil {
				if b, err := repo.ReadWorkingFile(ch.Path); err == nil {
					headBytes = b
				}
			}
		} else {
			deletedFiles[ch.Path] = true
			if len(baseBytes) > 0 && !isBinaryForPath(ch.Path, baseBytes) {
				baseRawByPath[filepath.ToSlash(ch.Path)] = baseBytes
			}
		}

		headNorm := ""
		if len(headBytes) > 0 && !isBinaryForPath(ch.Path, headBytes) {
			normPath := filepath.ToSlash(ch.Path)
			if len(baseBytes) > 0 {
				baseRawByPath[normPath] = baseBytes
			}
			headRawByPath[normPath] = headBytes
			headNorm = strings.ReplaceAll(string(headBytes), "\r\n", "\n")
		}
		loaded = append(loaded, loadedChange{ch: ch, baseBytes: baseBytes, headBytes: headBytes, headNorm: headNorm})
	}
	return loaded, baseRawByPath, headRawByPath, headFileBytes, deletedFiles, liveFiles
}

// trustedArchetypeExcludeGlobs returns unit-scoped ExcludeGlobs/VendoredGlobs ONLY for game-engine
// units whose canonical project marker file already existed in BaseRef (preventing untrusted working-tree
// injection of `project.godot` or `ProjectSettings/ProjectVersion.txt` from disabling verification).
func trustedArchetypeExcludeGlobs(ctx context.Context, repo *gitrepo.Repo, baseRef string, arch config.WorkspaceTopology) []string {
	if repo == nil || baseRef == "" || len(arch.Units) == 0 {
		return nil
	}
	type unitCheck struct {
		unit    config.WorkspaceUnit
		markers []string
	}
	var checks []unitCheck
	var specs []string
	for _, u := range arch.Units {
		if len(u.ExcludeGlobs) == 0 && len(u.VendoredGlobs) == 0 {
			continue
		}
		var ms []string
		pfx := ""
		if u.Root != "" {
			pfx = u.Root + "/"
		}
		switch u.Kind {
		case config.ArchetypeUnity:
			ms = []string{pfx + "ProjectSettings/ProjectVersion.txt", pfx + "Packages/manifest.json"}
		case config.ArchetypeGodot:
			ms = []string{pfx + "project.godot"}
		default:
			continue
		}
		checks = append(checks, unitCheck{unit: u, markers: ms})
		for _, m := range ms {
			specs = append(specs, baseRef+":"+m)
		}
	}
	if len(specs) == 0 {
		return nil
	}
	blobs, err := repo.BatchShowFiles(ctx, specs)
	if err != nil {
		return nil
	}
	var out []string
	for _, uc := range checks {
		trusted := false
		for _, m := range uc.markers {
			if len(blobs[baseRef+":"+m]) > 0 {
				trusted = true
				break
			}
		}
		if trusted {
			out = append(out, uc.unit.ExcludeGlobs...)
			out = append(out, uc.unit.VendoredGlobs...)
		}
	}
	return out
}

// isNonCodeBinaryOrAssetPath returns true for binary media, compiled artifacts, and Unity serialized
// asset files (.meta, .prefab, .unity, .asset, .mat, etc.) that cannot contain source code, SQL, or lockfiles.
// Skipping them before git show / LCS prevents multi-minute stalls on 1,000-file Unity scene/asset commits.
func isNonCodeBinaryOrAssetPath(relPath string) bool {
	ext := strings.ToLower(filepath.Ext(relPath))
	switch ext {
	case ".meta", ".prefab", ".unity", ".asset", ".mat", ".anim", ".controller", ".overridecontroller",
		".rendertexture", ".lighting", ".cubemap", ".physicmaterial", ".physicsmaterial2d", ".flare",
		".fontsettings", ".guiskin", ".mixer", ".terrainlayer", ".terrain", ".brush", ".mask", ".playable",
		".signal", ".spriteatlas", ".shadervariants", ".mesh", ".raw", ".r16", ".dds", ".ktx", ".ktx2", ".astc",
		".bank", ".fsb", ".bytes",
		".png", ".jpg", ".jpeg", ".gif", ".bmp", ".tga", ".psd", ".tif", ".tiff", ".webp", ".ico", ".exr", ".hdr",
		".mp3", ".wav", ".ogg", ".flac", ".aif", ".aiff", ".mp4", ".mov", ".avi", ".webm",
		".fbx", ".obj", ".blend", ".dae", ".3ds", ".glb", ".gltf",
		".ttf", ".otf", ".woff", ".woff2", ".eot",
		".zip", ".gz", ".tar", ".tgz", ".7z", ".rar", ".bz2", ".xz", ".pdf",
		".dll", ".so", ".dylib", ".exe", ".a", ".lib", ".bin", ".dat", ".pak", ".bundle", ".pyc", ".pyo", ".class", ".jar", ".wasm",
		".sqlite", ".sqlite3", ".db", ".parquet", ".arrow", ".npy", ".npz", ".pkl", ".pt", ".onnx":
		return true
	}
	return false
}

func gitBlobOIDVerify(raw []byte) string {
	h := sha1.New()
	_, _ = h.Write([]byte("blob "))
	_, _ = h.Write([]byte(strconv.Itoa(len(raw))))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write(raw)
	return hex.EncodeToString(h.Sum(nil))
}
