package design

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"

	"github.com/seaG7/Loup/internal/model"
)

const designProfileCacheFile = "design-profile.json"

type cachedDesignProfile struct {
	HeadSHA string              `json:"head_sha"`
	Profile model.DesignProfile `json:"profile"`
}

// LoadCachedProfile reads `<cacheDir>/design-profile.json` if present and matching headSHA.
func LoadCachedProfile(cacheDir, headSHA string) (model.DesignProfile, bool) {
	return LoadCachedProfileForPath(cacheDir, headSHA, "")
}

// LoadCachedProfileForPath reads `<cacheDir>/design-profile.json` only when both headSHA and
// DesignSystemPath match (preventing stale cache hits or cache poisoning from custom DESIGN.md configs).
func LoadCachedProfileForPath(cacheDir, headSHA, designPath string) (model.DesignProfile, bool) {
	if cacheDir == "" || len(headSHA) < 8 {
		return model.DesignProfile{}, false
	}
	raw, err := os.ReadFile(filepath.Join(cacheDir, designProfileCacheFile))
	if err != nil || len(raw) == 0 {
		return model.DesignProfile{}, false
	}
	var wrap cachedDesignProfile
	if json.Unmarshal(raw, &wrap) != nil || wrap.HeadSHA != headSHA {
		return model.DesignProfile{}, false
	}
	if strings.TrimSpace(wrap.Profile.DesignSystemPath) != strings.TrimSpace(designPath) {
		return model.DesignProfile{}, false
	}
	if wrap.Profile.CSSVars == nil {
		wrap.Profile.CSSVars = make(map[string]bool)
	}
	return wrap.Profile, true
}

// SaveCachedProfile writes `<cacheDir>/design-profile.json` atomically and removes any legacy
// `design-profile-<sha>.json` files left by older versions.
func SaveCachedProfile(cacheDir, headSHA string, p model.DesignProfile) {
	if cacheDir == "" || len(headSHA) < 8 {
		return
	}
	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		return
	}
	raw, err := json.Marshal(cachedDesignProfile{
		HeadSHA: headSHA,
		Profile: p,
	})
	if err != nil {
		return
	}
	dst := filepath.Join(cacheDir, designProfileCacheFile)
	_ = model.AtomicWriteFile(dst, raw, 0o600)
	pruneLegacyDesignProfiles(cacheDir)
}

func pruneLegacyDesignProfiles(cacheDir string) {
	entries, err := os.ReadDir(cacheDir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if !e.IsDir() && strings.HasPrefix(e.Name(), "design-profile-") && strings.HasSuffix(e.Name(), ".json") {
			_ = os.Remove(filepath.Join(cacheDir, e.Name()))
		}
	}
}
