package hooks

import (
	"context"
	"path/filepath"
	"time"

	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/design"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/model"
)

func init() {
	// Wire opt-in Design System Capsule into PreToolUse (strictly read-only cache lookup, 0 git.exe).
	PreEditDesignCapsuleFunc = buildPreEditDesignCapsule
}

// buildPreEditDesignCapsule injects a Design System Anchor ONCE per session strictly when:
// 1) opt-in `hooks.jit_design_capsule = true` is active,
// 2) relPath is a UI/capsule target (`design.IsDesignCapsuleTarget`), and
// 3) a pre-warmed HEAD-trusted `<cacheDir>/design-profile.json` already exists.
// Executes ZERO `git.exe` subprocesses and writes ZERO JSON files on the PreToolUse hot path.
func buildPreEditDesignCapsule(_ context.Context, repo *gitrepo.Repo, cfg config.Config, ev Event, relPath string) string {
	if repo == nil || !design.IsDesignCapsuleTarget(relPath) {
		return ""
	}
	headSHA := ev.HeadSHA
	if len(headSHA) < 8 {
		return ""
	}
	now := time.Now().UTC()
	sessionKey := resolveHookSessionKey(repo, ev)
	markerPath := designCapsuleMarkerPath(repo.CacheDir(), sessionKey, headSHA)
	if isHookSeenFresh(markerPath, now) {
		return ""
	}

	profile, ok := design.LoadCachedProfileForPath(repo.CacheDir(), headSHA, cfg.Verify.DesignSystemPath)
	if !ok {
		return "" // Cache miss -> instant 0ms noop (pre-warmed off-hot-path by indexRepo/check/init).
	}
	if !profile.HasSemanticTokens && !profile.HasDESIGNMD {
		markHookSeenMarker(repo.CacheDir(), markerPath, now)
		return ""
	}
	capText := design.FormatCapsule(profile)
	if capText == "" {
		return ""
	}
	markHookSeenMarker(repo.CacheDir(), markerPath, now)
	return capText
}

// designCapsuleMarkerPath uses the canonical `hook-seen-<sessHash>-*.mark` naming scheme
// so HandlePreCompact and setup.Uninstall handle it automatically.
func designCapsuleMarkerPath(cacheDir, sessionKey, headSHA string) string {
	if cacheDir == "" {
		return ""
	}
	sessHash := shortSHA256(sessionKey)[:12]
	n := min(12, len(headSHA))
	return filepath.Join(cacheDir, "hook-seen-"+sessHash+"-design-"+headSHA[:n]+".mark")
}

// LoadHeadDesignProfile loads or discovers the HEAD-trusted DesignProfile (reusable by cmd/loup & hooks).
func LoadHeadDesignProfile(ctx context.Context, repo *gitrepo.Repo, cfg config.Config, treePaths []string) model.DesignProfile {
	return loadHeadDesignProfile(ctx, repo, cfg, treePaths, false)
}

// LoadHeadDesignProfileReadOnly loads or discovers the HEAD-trusted DesignProfile with ZERO disk writes.
func LoadHeadDesignProfileReadOnly(ctx context.Context, repo *gitrepo.Repo, cfg config.Config, treePaths []string) model.DesignProfile {
	return loadHeadDesignProfile(ctx, repo, cfg, treePaths, true)
}

func loadHeadDesignProfile(ctx context.Context, repo *gitrepo.Repo, cfg config.Config, treePaths []string, readOnly bool) model.DesignProfile {
	if repo == nil {
		return model.DesignProfile{}
	}
	headSHA, _ := repo.HeadSHA(ctx)
	if p, ok := design.LoadCachedProfileForPath(repo.CacheDir(), headSHA, cfg.Verify.DesignSystemPath); ok {
		return p
	}
	if len(treePaths) == 0 {
		if fastProf, ok := discoverExplicitDesignMD(ctx, repo, cfg.Verify.DesignSystemPath); ok {
			if !readOnly {
				design.SaveCachedProfile(repo.CacheDir(), headSHA, fastProf)
			}
			return fastProf
		}
		var tErr error
		treePaths, tErr = repo.ListTreeFiles(ctx, "HEAD", "")
		if tErr != nil || ctx.Err() != nil {
			return model.DesignProfile{}
		}
	}
	blobs, ok := collectDesignBlobs(ctx, repo, treePaths, cfg.Verify.DesignSystemPath)
	if !ok {
		return model.DesignProfile{}
	}
	prof := design.Discover(blobs, treePaths, cfg.Verify.DesignSystemPath)
	if !readOnly && ctx.Err() == nil {
		design.SaveCachedProfile(repo.CacheDir(), headSHA, prof)
	}
	return prof
}

func collectDesignBlobs(ctx context.Context, repo *gitrepo.Repo, treePaths []string, designPath string) (map[string][]byte, bool) {
	var allCands []string
	for _, p := range treePaths {
		if design.IsDesignCandidatePath(p, designPath) {
			allCands = append(allCands, p)
		}
	}
	candPaths := design.SortDesignCandidates(allCands, designPath)
	if len(candPaths) > design.MaxCSSFiles+8 {
		candPaths = candPaths[:design.MaxCSSFiles+8]
	}
	specs := make([]string, 0, len(candPaths))
	for _, p := range candPaths {
		specs = append(specs, "HEAD:"+filepath.ToSlash(p))
	}
	blobs := make(map[string][]byte, len(candPaths))
	if len(specs) == 0 {
		return blobs, true
	}
	rawMap, bErr := repo.BatchShowFiles(ctx, specs)
	if bErr != nil || ctx.Err() != nil {
		return nil, false
	}
	for _, p := range candPaths {
		if raw := rawMap["HEAD:"+filepath.ToSlash(p)]; len(raw) > 0 {
			blobs[p] = raw
		}
	}
	return blobs, true
}

// discoverExplicitDesignMD reads an explicit `verify.design_system_path` (e.g. `DESIGN.md`)
// directly from HEAD without a full-repo `git ls-tree`, and optionally lists only its declared `primitives_dir`.
func discoverExplicitDesignMD(ctx context.Context, repo *gitrepo.Repo, designPath string) (model.DesignProfile, bool) {
	norm := filepath.ToSlash(filepath.Clean(designPath))
	if repo == nil || designPath == "" || norm == "." || norm == "" {
		return model.DesignProfile{}, false
	}
	spec := "HEAD:" + norm
	rawMap, err := repo.BatchShowFiles(ctx, []string{spec})
	if err != nil || ctx.Err() != nil {
		return model.DesignProfile{}, false
	}
	raw := rawMap[spec]
	if len(raw) == 0 {
		return model.DesignProfile{}, false
	}
	blobs := map[string][]byte{norm: raw}
	prof := design.Discover(blobs, nil, designPath)
	if !prof.HasDESIGNMD {
		return model.DesignProfile{}, false
	}
	if prof.PrimitivesDir != "" {
		if primPaths, pErr := repo.ListTreeFiles(ctx, "HEAD", prof.PrimitivesDir); pErr == nil && len(primPaths) > 0 {
			prof = design.Discover(blobs, primPaths, designPath)
		}
	}
	return prof, true
}

// IsHeadDesignProfileStale reports in <0.1ms (0 git.exe spawns) whether `<cacheDir>/design-profile.json`
// needs warming for (headSHA, designSystemPath) on a repo that actually contains UI/design files.
func IsHeadDesignProfileStale(cacheDir, headSHA, designPath string, paths []string) bool {
	if cacheDir == "" || len(headSHA) < 8 || len(paths) == 0 {
		return false
	}
	hasUIOrDesign := false
	for _, p := range paths {
		if design.IsDesignCapsuleTarget(p) || design.IsDesignCandidatePath(p, designPath) {
			hasUIOrDesign = true
			break
		}
	}
	if !hasUIOrDesign {
		return false
	}
	_, ok := design.LoadCachedProfileForPath(cacheDir, headSHA, designPath)
	return !ok
}

// WarmHeadDesignProfile pre-warms `<cacheDir>/design-profile.json` during off-hot-path indexRepo
// ONLY when the repo has UI/design files and the cache for (HEAD, designSystemPath) is not yet populated.
func WarmHeadDesignProfile(ctx context.Context, repo *gitrepo.Repo, paths []string) {
	WarmHeadDesignProfileWithSHA(ctx, repo, "", paths)
}

// WarmHeadDesignProfileWithSHA pre-warms `<cacheDir>/design-profile.json` using an already-resolved headSHA
// (avoiding any extra git lookup) ONLY when the repo has UI/design files and the cache is stale.
func WarmHeadDesignProfileWithSHA(ctx context.Context, repo *gitrepo.Repo, headSHA string, paths []string) {
	if repo == nil || len(paths) == 0 {
		return
	}
	wCtx, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
	defer cancel()
	if headSHA == "" {
		var err error
		headSHA, err = repo.HeadSHA(wCtx)
		if err != nil || len(headSHA) < 8 {
			return
		}
	}
	cfg := LoadHeadConfigCached(wCtx, repo, headSHA)
	hasUIOrDesign := false
	for _, p := range paths {
		if design.IsDesignCapsuleTarget(p) || design.IsDesignCandidatePath(p, cfg.Verify.DesignSystemPath) {
			hasUIOrDesign = true
			break
		}
	}
	if !hasUIOrDesign {
		return
	}
	if _, ok := design.LoadCachedProfileForPath(repo.CacheDir(), headSHA, cfg.Verify.DesignSystemPath); ok {
		return
	}
	_ = LoadHeadDesignProfile(wCtx, repo, cfg, paths)
}
