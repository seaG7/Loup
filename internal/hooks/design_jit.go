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
	// Wire Seam S3: Shift-Left Design System Capsule into PreToolUse dedicated once-per-session slot.
	PreEditDesignCapsuleFunc = buildPreEditDesignCapsule
}

// buildPreEditDesignCapsule injects a <=220-token Design System Anchor ONCE per session strictly
// when editing a UI file in a repository with semantic design tokens or DESIGN.md.
// Returns "" (0 tokens) on all backend/non-UI files and enforces a hard 15ms cold discovery cap.
func buildPreEditDesignCapsule(ctx context.Context, repo *gitrepo.Repo, cfg config.Config, ev Event, relPath string) string {
	if repo == nil || !design.IsUIFile(relPath) {
		return ""
	}
	headSHA, err := repo.HeadSHA(ctx)
	if err != nil || len(headSHA) < 8 {
		return ""
	}
	now := time.Now().UTC()
	sessionKey := resolveHookSessionKey(repo, ev)
	markerPath := designCapsuleMarkerPath(repo.CacheDir(), sessionKey, headSHA)
	if isHookSeenFresh(markerPath, now) {
		return "" // <0.2ms skip after first UI edit in this session!
	}

	profile, ok := design.LoadCachedProfile(repo.CacheDir(), headSHA)
	if !ok {
		// Hard 15ms cold discovery budget in PreToolUse (fail-open; Stop/loup check warms the cache).
		dCtx, cancel := context.WithTimeout(ctx, 15*time.Millisecond)
		defer cancel()
		treePaths, tErr := repo.ListTreeFiles(dCtx, "HEAD", "")
		if tErr != nil || dCtx.Err() != nil {
			return ""
		}
		var specs []string
		var candPaths []string
		for _, p := range treePaths {
			if design.IsDesignCandidatePath(p, cfg.Verify.DesignSystemPath) {
				candPaths = append(candPaths, p)
				specs = append(specs, "HEAD:"+filepath.ToSlash(p))
				if len(candPaths) >= design.MaxCSSFiles+8 {
					break
				}
			}
		}
		blobs := make(map[string][]byte, len(candPaths))
		if len(specs) > 0 {
			rawMap, bErr := repo.BatchShowFiles(dCtx, specs)
			if bErr != nil || dCtx.Err() != nil {
				return ""
			}
			for _, p := range candPaths {
				if raw := rawMap["HEAD:"+filepath.ToSlash(p)]; len(raw) > 0 {
					blobs[p] = raw
				}
			}
		}
		profile = design.Discover(blobs, treePaths, cfg.Verify.DesignSystemPath)
		design.SaveCachedProfile(repo.CacheDir(), headSHA, profile)
	}

	if !profile.HasSemanticTokens && !profile.HasDESIGNMD {
		markHookSeenMarker(repo.CacheDir(), markerPath, now)
		return ""
	}
	capText := design.FormatCapsule(profile)
	if capText == "" {
		return ""
	}
	// Stamp marker ONLY when the capsule is actually emitted!
	markHookSeenMarker(repo.CacheDir(), markerPath, now)
	return capText
}

// designCapsuleMarkerPath uses the canonical `hook-seen-<sessHash>-*.mark` naming scheme
// so HandlePreCompact, cleanupStaleHookSeen, and setup.Uninstall all handle it automatically!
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
	if repo == nil {
		return model.DesignProfile{}
	}
	headSHA, _ := repo.HeadSHA(ctx)
	if p, ok := design.LoadCachedProfile(repo.CacheDir(), headSHA); ok {
		return p
	}
	if len(treePaths) == 0 {
		treePaths, _ = repo.ListTreeFiles(ctx, "HEAD", "")
	}
	var specs []string
	var candPaths []string
	for _, p := range treePaths {
		if design.IsDesignCandidatePath(p, cfg.Verify.DesignSystemPath) {
			candPaths = append(candPaths, p)
			specs = append(specs, "HEAD:"+filepath.ToSlash(p))
			if len(candPaths) >= design.MaxCSSFiles+8 {
				break
			}
		}
	}
	blobs := make(map[string][]byte, len(candPaths))
	if len(specs) > 0 {
		if rawMap, err := repo.BatchShowFiles(ctx, specs); err == nil {
			for _, p := range candPaths {
				if raw := rawMap["HEAD:"+filepath.ToSlash(p)]; len(raw) > 0 {
					blobs[p] = raw
				}
			}
		}
	}
	prof := design.Discover(blobs, treePaths, cfg.Verify.DesignSystemPath)
	design.SaveCachedProfile(repo.CacheDir(), headSHA, prof)
	return prof
}
