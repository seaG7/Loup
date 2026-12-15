package hooks

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/gitrepo"
)

// loadPreEditHubAndCoChange reads strictly from tiny precomputed caches (`jit-index.json` <= 20 KiB
// and `analytics-cache.json` <= 8 MiB — ZERO `facts.cbor.zst` decode, ZERO `graph.Build`, ZERO git spawns!)
// so `PreToolUse` stays genuinely <20ms while still warning once per session on hub files and hidden co-change partners.
func loadPreEditHubAndCoChange(repo *gitrepo.Repo, relPath string) (hubLine, coChangeLine string) {
	if repo == nil || relPath == "" || astcore.IsTestFile(relPath) {
		return "", ""
	}
	normRel := filepath.ToSlash(relPath)
	directLinked := make(map[string]bool)
	if entry, ok := LookupJITIndex(repo.CacheDir(), normRel); ok {
		for _, dep := range entry.Dependents {
			directLinked[filepath.ToSlash(dep)] = true
		}
		if entry.Hub && len(entry.Dependents) >= 3 {
			top := entry.Dependents[:min(3, len(entry.Dependents))]
			hubLine = fmt.Sprintf("%d+ direct dependents (top: %s) — preserve exported contracts", len(entry.Dependents), strings.Join(top, ", "))
		}
	}

	return hubLine, loadPreEditCoChange(repo, normRel, directLinked)
}

// loadPreEditCoChange inspects cached commit changesets in `analytics-cache.json` (<2ms) to warn about
// hidden co-change partners not already directly linked in the static import graph.
func loadPreEditCoChange(repo *gitrepo.Repo, normRel string, directLinked map[string]bool) string {
	if repo == nil || normRel == "" || astcore.IsTestFile(normRel) {
		return ""
	}
	// Read cached commit changesets from analytics-cache.json without importing internal/analytics (preserves DAG!).
	acPath := filepath.Join(repo.CacheDir(), "analytics-cache.json")
	info, err := os.Stat(acPath)
	if err != nil || info.Size() == 0 || info.Size() > maxPostFactsCacheBytes {
		return ""
	}
	raw, err := os.ReadFile(acPath)
	if err != nil {
		return ""
	}
	var disk struct {
		SchemaVersion int `json:"schema_version"`
		Changesets    map[string][]struct {
			Files []string `json:"Files"`
		} `json:"changesets"`
	}
	if json.Unmarshal(raw, &disk) != nil || disk.SchemaVersion != 1 || len(disk.Changesets) == 0 {
		return ""
	}
	var bestKey string
	for k := range disk.Changesets {
		if k == "300" || bestKey == "" || k > bestKey {
			bestKey = k
			if k == "300" {
				break
			}
		}
	}
	cs := disk.Changesets[bestKey]
	if len(cs) < 15 {
		return ""
	}

	fileCnt := make(map[string]int)
	sharedCnt := make(map[string]int)
	validCommits := 0
	for _, c := range cs {
		if len(c.Files) < 2 || len(c.Files) > 20 {
			continue
		}
		validCommits++
		seen := make(map[string]bool, len(c.Files))
		hasTarget := false
		for _, f := range c.Files {
			nf := filepath.ToSlash(f)
			if seen[nf] {
				continue
			}
			seen[nf] = true
			fileCnt[nf]++
			if nf == normRel {
				hasTarget = true
			}
		}
		if hasTarget {
			for nf := range seen {
				if nf != normRel {
					sharedCnt[nf]++
				}
			}
		}
	}
	cntA := fileCnt[normRel]
	if validCommits < 15 || cntA < 3 {
		return ""
	}

	bestPartner := ""
	bestLift := 0.0
	bestProb := 0.0
	for partner, shared := range sharedCnt {
		if shared < 3 || directLinked[partner] || astcore.IsTestFile(partner) {
			continue
		}
		cntB := fileCnt[partner]
		if cntB == 0 {
			continue
		}
		condP := float64(shared) / float64(cntA)
		lift := (float64(shared) * float64(validCommits)) / (float64(cntA) * float64(cntB))
		if lift >= 2.5 && condP >= 0.45 && (lift > bestLift || (lift == bestLift && partner < bestPartner)) {
			bestPartner = partner
			bestLift = lift
			bestProb = condP
		}
	}
	if bestPartner != "" {
		return fmt.Sprintf("often edited with `%s` (%.0f%%, lift=%.1fx)", bestPartner, bestProb*100, bestLift)
	}
	return ""
}
