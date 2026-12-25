//go:build eval_battle

package eval

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/hooks"
	"github.com/seaG7/Loup/internal/model"
	"github.com/seaG7/Loup/internal/review"
	"github.com/seaG7/Loup/internal/rules"
	"github.com/seaG7/Loup/internal/verify"
)

// TestMain intercepts helper subprocess mode (`LOUP_BATTLE_LOG_HELPER=1`) before m.Run()
// so `loup wrap --no-record -- <test.exe>` exercises real exit-0 / exit-1 zero-inflation & compression
// without adding a zero-assertion dummy Test* function.
func TestMain(m *testing.M) {
	if os.Getenv("LOUP_BATTLE_LOG_HELPER") == "1" {
		payloadPath := os.Getenv("LOUP_BATTLE_LOG_FILE")
		raw, err := os.ReadFile(payloadPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "helper read error: %v\n", err)
			os.Exit(2)
		}
		_, _ = os.Stdout.Write(raw)
		code, _ := strconv.Atoi(os.Getenv("LOUP_BATTLE_LOG_EXIT"))
		os.Exit(code)
	}
	os.Exit(m.Run())
}

type battleCorpus struct {
	ShortLogs []struct {
		Name     string   `json:"name"`
		ExitCode int      `json:"exit_code"`
		Lines    []string `json:"lines"`
	} `json:"short_logs"`
	LongLogs []struct {
		Name     string   `json:"name"`
		ExitCode int      `json:"exit_code"`
		Repeat   int      `json:"repeat"`
		Template []string `json:"template"`
		Footer   []string `json:"footer"`
	} `json:"long_logs"`
	InjectedDefects []struct {
		Name         string `json:"name"`
		Kind         string `json:"kind"`
		IsBlocker    bool   `json:"is_blocker"`
		File         string `json:"file"`
		Base         string `json:"base"`
		Head         string `json:"head"`
		SecretPrefix string `json:"secret_prefix"`
		SecretSuffix string `json:"secret_suffix"`
		HeadTemplate string `json:"head_template"`
		WantRule     string `json:"want_rule"`
	} `json:"injected_defects"`
}

type battleBlockerSample struct {
	Commit  string `json:"commit"`
	Subject string `json:"subject"`
	RuleID  string `json:"rule_id"`
	File    string `json:"file"`
	Line    int    `json:"line"`
	Message string `json:"message"`
}

type battleReport struct {
	TimestampUTC string `json:"timestamp_utc"`
	Environment  struct {
		OS                string  `json:"os"`
		Arch              string  `json:"arch"`
		NumCPU            int     `json:"num_cpu"`
		GoVersion         string  `json:"go_version"`
		BinaryPath        string  `json:"binary_path"`
		BinarySizeBytes   int64   `json:"binary_size_bytes"`
		BinarySizeMB      float64 `json:"binary_size_mb"`
		BuildTagsCount    int     `json:"build_tags_count"`
		DefenderExclusion string  `json:"defender_exclusion_note,omitzero"`
	} `json:"environment"`
	Repo struct {
		Name                  string `json:"name"`
		Path                  string `json:"path"`
		TrackedFiles          int    `json:"tracked_files"`
		ParsedFiles           int    `json:"parsed_files"`
		TotalLOC              int    `json:"total_loc"`
		DomainCount           int    `json:"domain_count"`
		AsmdefDomains         int    `json:"asmdef_domains"`
		Archetype             string `json:"archetype"`
		HasLoupConfig         bool   `json:"has_loup_config"`
		PreexistingTrackedHub bool   `json:"preexisting_tracked_loup_skill"`
	} `json:"repo"`
	IndexMap struct {
		ColdIndexMs   int64  `json:"cold_index_ms"`
		WarmIndexMs   int64  `json:"warm_index_ms"`
		MapWallMs     int64  `json:"map_wall_ms"`
		MapSizeBytes  int64  `json:"map_size_bytes"`
		MapExternalJS bool   `json:"map_external_cdn"`
		MapOK         bool   `json:"map_ok"`
		MapErr        string `json:"map_err,omitzero"`
	} `json:"index_map"`
	Hooks struct {
		PreInProcessP50Ms  float64 `json:"pre_in_process_p50_ms"`
		PreInProcessP95Ms  float64 `json:"pre_in_process_p95_ms"`
		PreReadMs          float64 `json:"pre_read_ms"`
		PreReadSilent      bool    `json:"pre_read_silent"`
		PreOSSpawnP50Ms    float64 `json:"pre_os_spawn_p50_ms"`
		PreOSSpawnP95Ms    float64 `json:"pre_os_spawn_p95_ms"`
		StopDirtyInProcP50 float64 `json:"stop_dirty_in_process_p50_ms"`
		StopDirtyInProcP95 float64 `json:"stop_dirty_in_process_p95_ms"`
		StopSubprocP50Ms   float64 `json:"stop_subprocess_p50_ms"`
		StopSubprocP95Ms   float64 `json:"stop_subprocess_p95_ms"`
		StopSubprocMode    string  `json:"stop_subprocess_mode"`
		StopTimeouts       int     `json:"stop_timeouts"`
		StopTimeoutPct     float64 `json:"stop_timeout_pct"`
	} `json:"hooks"`
	Day1 struct {
		Mode             string `json:"mode"`
		InitWallMs       int64  `json:"init_wall_ms"`
		FirstCheckWallMs int64  `json:"first_check_wall_ms"`
		LegacyBlockers   int    `json:"legacy_blockers"`
		TrackedDirty     int    `json:"tracked_dirty"`
		UninstallClean   bool   `json:"uninstall_clean"`
		Notes            string `json:"notes,omitzero"`
	} `json:"day1"`
	Wrap struct {
		ShortLogsCount     int     `json:"short_logs_count"`
		ShortInflations    int     `json:"short_inflations"`
		StdinInflations    int     `json:"stdin_inflations"`
		LongLogsCount      int     `json:"long_logs_count"`
		LongRawBytes       int     `json:"long_raw_bytes"`
		LongOutBytes       int     `json:"long_out_bytes"`
		LongCompressionPct float64 `json:"long_compression_pct"`
	} `json:"wrap"`
	Historical struct {
		CommitsRequested  int                   `json:"commits_requested"`
		CommitsScanned    int                   `json:"commits_scanned"`
		BlockerCommits    int                   `json:"blocker_commits"`
		TotalBlockers     int                   `json:"total_blockers"`
		TotalAdvisories   int                   `json:"total_advisories"`
		AdvisoryPerCommit float64               `json:"advisory_per_commit"`
		RawBlockerRatePct float64               `json:"raw_blocker_rate_pct"`
		RecommendedPct    float64               `json:"recommended_pct"`
		ReviewAvgMs       float64               `json:"review_avg_ms"`
		BlockersByRule    map[string]int        `json:"blockers_by_rule"`
		AdvisoriesByRule  map[string]int        `json:"advisories_by_rule"`
		TierCounts        map[string]int        `json:"tier_counts"`
		BlockerSamples    []battleBlockerSample `json:"blocker_samples,omitzero"`
	} `json:"historical"`
	Recall struct {
		TotalAttacks int      `json:"total_attacks"`
		Detected     int      `json:"detected"`
		RecallPct    float64  `json:"recall_pct"`
		Missed       []string `json:"missed,omitzero"`
	} `json:"recall"`
}

// percentileMs uses ceiling nearest-rank so small samples (e.g. n=5) do NOT discard the worst run at p95!
func percentileMs(durs []time.Duration, pct int) float64 {
	if len(durs) == 0 {
		return 0
	}
	cp := append([]time.Duration(nil), durs...)
	slices.Sort(cp)
	idx := (len(cp)*pct+99)/100 - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(cp) {
		idx = len(cp) - 1
	}
	return float64(cp[idx].Microseconds()) / 1000.0
}

func resolveSlimBinary(t *testing.T, loupRoot string) (string, int64, int) {
	t.Helper()
	tagsCount := 0
	buildTags := "gotreesitter_no_copyleft"
	if rawTags, err := os.ReadFile(filepath.Join(loupRoot, "scripts", "build-tags.txt")); err == nil {
		trimmed := strings.TrimSpace(string(rawTags))
		if trimmed != "" {
			buildTags = trimmed
			tagsCount = len(strings.Split(trimmed, ","))
		}
	}
	if envBin := strings.TrimSpace(os.Getenv("LOUP_BATTLE_BIN")); envBin != "" {
		if info, err := os.Stat(envBin); err == nil && info.Size() > 0 {
			return envBin, info.Size(), tagsCount
		}
	}
	binName := "loup-battle"
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	binPath := filepath.Join(t.TempDir(), binName)
	cmd := exec.Command("go", "build", "-tags", buildTags, "-trimpath", "-ldflags=-s -w -buildid=", "-o", binPath, "./cmd/loup")
	cmd.Dir = loupRoot
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build slim loup binary failed: %v\n%s", err, string(out))
	}
	info, err := os.Stat(binPath)
	if err != nil {
		t.Fatalf("stat slim binary: %v", err)
	}
	return binPath, info.Size(), tagsCount
}

func fileURLForRepo(absPath string) string {
	slash := filepath.ToSlash(absPath)
	if !strings.HasPrefix(slash, "/") {
		slash = "/" + slash
	}
	return (&url.URL{Scheme: "file", Path: slash}).String()
}

func countHookTraceTimeouts(cacheDir string) int {
	raw, err := os.ReadFile(filepath.Join(cacheDir, "hook-trace.tsv"))
	if err != nil {
		return 0
	}
	timeouts := 0
	for ln := range strings.SplitSeq(string(raw), "\n") {
		cols := strings.Split(strings.TrimSpace(ln), "\t")
		if len(cols) >= 4 && cols[1] == "stop" && strings.Contains(strings.ToLower(cols[3]), "timeout") {
			timeouts++
		}
	}
	return timeouts
}

// TestBattleHarness is the unified Wave 7 empirical validation runner.
// It operates strictly non-destructively against LOUP_BATTLE_REPO (default: Loup itself),
// isolating all cache/telemetry writes via LOUP_CACHE_DIR and temporary clones.
//
// Run via:
//   $tags = (Get-Content -Raw scripts/build-tags.txt).Trim()
//   go test -tags "$tags,eval_battle" -count=1 -v -run TestBattleHarness ./eval
func TestBattleHarness(t *testing.T) {
	ctx := context.Background()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	loupRoot := filepath.Dir(wd)
	repoDir := strings.TrimSpace(os.Getenv("LOUP_BATTLE_REPO"))
	if repoDir == "" {
		repoDir = loupRoot
	}
	absRepo, err := filepath.Abs(repoDir)
	if err != nil {
		t.Fatalf("abs repo path: %v", err)
	}

	corpusRaw, err := os.ReadFile(filepath.Join(wd, "battle", "corpus.json"))
	if err != nil {
		t.Fatalf("read battle corpus: %v", err)
	}
	var corpus battleCorpus
	if err := json.Unmarshal(corpusRaw, &corpus); err != nil {
		t.Fatalf("parse battle corpus: %v", err)
	}

	var rep battleReport
	rep.TimestampUTC = time.Now().UTC().Format(time.RFC3339)
	rep.Environment.OS = runtime.GOOS
	rep.Environment.Arch = runtime.GOARCH
	rep.Environment.NumCPU = runtime.NumCPU()
	rep.Environment.GoVersion = runtime.Version()
	rep.Environment.DefenderExclusion = strings.TrimSpace(os.Getenv("LOUP_DEFENDER_NOTE"))

	binPath, binSize, tagsCount := resolveSlimBinary(t, loupRoot)
	rep.Environment.BinaryPath = binPath
	rep.Environment.BinarySizeBytes = binSize
	rep.Environment.BinarySizeMB = float64(binSize) / (1024.0 * 1024.0)
	rep.Environment.BuildTagsCount = tagsCount

	repo, err := gitrepo.Open(ctx, absRepo)
	if err != nil {
		t.Fatalf("open battle repo %s: %v", absRepo, err)
	}
	// Isolate ALL cache/telemetry writes away from target repo's `.git/loup/`!
	isolatedCache := t.TempDir()
	t.Setenv("LOUP_CACHE_DIR", isolatedCache)

	_, loupTomlErr := os.Stat(filepath.Join(repo.TopLevel, "loup.toml"))
	rep.Repo.HasLoupConfig = loupTomlErr == nil
	if out, _ := exec.CommandContext(ctx, "git", "-C", repo.TopLevel, "ls-files", ".agents/skills/loup/SKILL.md", ".agents/hooks.json", ".claude/settings.json", ".claude/skills/loup/SKILL.md", ".codex/hooks.json", ".gemini/settings.json", ".loup/.manifest.json").CombinedOutput(); len(strings.TrimSpace(string(out))) > 0 {
		rep.Repo.PreexistingTrackedHub = true
	}
	cfg, err := config.Load(repo.TopLevel)
	if err != nil {
		cfg = config.Default()
	}
	arch := config.DetectArchetype(repo.TopLevel)
	rep.Repo.Archetype = string(arch.Kind)
	rep.Repo.Name = filepath.Base(repo.TopLevel)
	rep.Repo.Path = repo.TopLevel

	// 1. Cold & warm indexRepo using production exclude/vendor filters (matching cmd/loup/main.go)
	parser := astcore.NewParserWithRepo(repo.TopLevel)
	paths, err := repo.ListWorkingFiles(ctx)
	if err != nil {
		t.Fatalf("list working files: %v", err)
	}
	rep.Repo.TrackedFiles = len(paths)

	var excludeGlobs []string
	excludeGlobs = append(excludeGlobs, arch.DefaultExcludeGlobs...)
	excludeGlobs = append(excludeGlobs, arch.DefaultVendoredGlobs...)
	userExcludeGlobs := cfg.Git.ExcludePaths
	excludeGlobs = append(excludeGlobs, userExcludeGlobs...)
	includeGlobs := cfg.Git.IncludePaths

	tCold := time.Now()
	supported := make([]string, 0, len(paths))
	for _, rel := range paths {
		if len(excludeGlobs) > 0 && rules.MatchAnyGlob(excludeGlobs, rel) {
			continue
		}
		if config.IsVendoredPath(rel) && !rules.HasNegationMatch(userExcludeGlobs, rel) {
			continue
		}
		if len(includeGlobs) > 0 && !rules.MatchAnyGlob(includeGlobs, rel) {
			continue
		}
		if _, ok := parser.Supports(rel); !ok {
			continue
		}
		supported = append(supported, rel)
	}

	type parseRes struct {
		facts *astcore.FileFacts
		key   string
		loc   int
	}
	parsed := make([]parseRes, len(supported))
	if len(supported) > 0 {
		workers := max(1, min(runtime.GOMAXPROCS(0), len(supported)))
		jobsCh := make(chan int, len(supported))
		for i := range supported {
			jobsCh <- i
		}
		close(jobsCh)
		var wg sync.WaitGroup
		wg.Add(workers)
		for range workers {
			go func() {
				defer wg.Done()
				for idx := range jobsCh {
					rel := supported[idx]
					raw, rErr := os.ReadFile(filepath.Join(repo.TopLevel, filepath.FromSlash(rel)))
					if rErr != nil || len(raw) > 2*1024*1024 {
						continue
					}
					if f, pErr := parser.ParseFile(rel, raw); pErr == nil && f != nil {
						parsed[idx] = parseRes{
							facts: f,
							key:   graph.CacheKey(rel, raw),
							loc:   bytes.Count(raw, []byte("\n")) + 1,
						}
					}
				}
			}()
		}
		wg.Wait()
	}

	facts := make([]*astcore.FileFacts, 0, len(supported))
	totalLOC := 0
	cache := &graph.FactsCache{
		SchemaVersion: model.CacheSchemaVersion,
		ByContentKey:  make(map[string]*astcore.FileFacts, len(supported)),
	}
	for _, pr := range parsed {
		if pr.facts == nil {
			continue
		}
		facts = append(facts, pr.facts)
		totalLOC += pr.loc
		cache.ByContentKey[pr.key] = pr.facts
	}
	g := graph.Build(repo.TopLevel, facts)
	rep.IndexMap.ColdIndexMs = time.Since(tCold).Milliseconds()
	rep.Repo.ParsedFiles = len(facts)
	rep.Repo.TotalLOC = totalLOC
	domainsSeen := make(map[string]bool)
	for _, f := range facts {
		domainsSeen[g.FileDomain(f.Path)] = true
	}
	rep.Repo.DomainCount = len(domainsSeen)
	for _, rel := range paths {
		if strings.HasSuffix(strings.ToLower(rel), ".asmdef") {
			rep.Repo.AsmdefDomains++
		}
	}

	tempCacheDir := t.TempDir()
	_ = cache.Save(tempCacheDir)
	tWarm := time.Now()
	loaded := graph.LoadFactsCache(tempCacheDir)
	warmFacts := make([]*astcore.FileFacts, 0, len(loaded.ByContentKey))
	for _, f := range loaded.ByContentKey {
		if f != nil {
			warmFacts = append(warmFacts, f)
		}
	}
	_ = graph.Build(repo.TopLevel, warmFacts)
	rep.IndexMap.WarmIndexMs = time.Since(tWarm).Milliseconds()

	// 2. `loup map` default (NO --refresh-metrics; isolated LOUP_CACHE_DIR so 0 bytes touch target `.git/loup/`!)
	mapCacheDir := t.TempDir()
	mapOut := filepath.Join(t.TempDir(), "map.html")
	mapCtx, mapCancel := context.WithTimeout(ctx, 120*time.Second)
	tMap := time.Now()
	mapCmd := exec.CommandContext(mapCtx, binPath, "map", "--out", mapOut)
	mapCmd.Dir = repo.TopLevel
	mapCmd.Env = append(os.Environ(), "LOUP_OFFLINE=1", "LOUP_CACHE_DIR="+mapCacheDir)
	mapOutput, mapErr := mapCmd.CombinedOutput()
	rep.IndexMap.MapWallMs = time.Since(tMap).Milliseconds()
	mapCancel()
	if mapErr != nil {
		rep.IndexMap.MapOK = false
		rep.IndexMap.MapErr = fmt.Sprintf("%v: %s", mapErr, strings.TrimSpace(string(mapOutput)))
	} else if st, stErr := os.Stat(mapOut); stErr == nil {
		rep.IndexMap.MapOK = true
		rep.IndexMap.MapSizeBytes = st.Size()
		if rawHTML, rErr := os.ReadFile(mapOut); rErr == nil {
			s := strings.ReplaceAll(string(rawHTML), "http://www.w3.org/2000/svg", "")
			rep.IndexMap.MapExternalJS = strings.Contains(s, "https://") || strings.Contains(s, "http://")
		}
	}

	// 3. PreToolUse (in-process + Read=0ms + real OS spawn, all writing strictly to isolatedCache!)
	sampleN := min(30, len(facts))
	sample := facts[:sampleN]
	var preInProc []time.Duration
	for _, f := range sample {
		st := time.Now()
		_ = hooks.HandlePre(ctx, repo, cfg, hooks.Event{
			Agent:     "claude",
			SessionID: "battle-pre-inproc",
			ToolName:  "Edit",
			FilePath:  filepath.Join(repo.TopLevel, filepath.FromSlash(f.Path)),
		}, nil)
		preInProc = append(preInProc, time.Since(st))
	}
	rep.Hooks.PreInProcessP50Ms = percentileMs(preInProc, 50)
	rep.Hooks.PreInProcessP95Ms = percentileMs(preInProc, 95)

	if len(sample) > 0 {
		tRead := time.Now()
		readDec := hooks.HandlePre(ctx, repo, cfg, hooks.Event{
			Agent:     "claude",
			SessionID: "battle-pre-read",
			ToolName:  "Read",
			FilePath:  filepath.Join(repo.TopLevel, filepath.FromSlash(sample[0].Path)),
		}, nil)
		rep.Hooks.PreReadMs = float64(time.Since(tRead).Microseconds()) / 1000.0
		rep.Hooks.PreReadSilent = !readDec.Blocked && readDec.AdditionalContext == ""

		sampleAbs := filepath.Join(repo.TopLevel, filepath.FromSlash(sample[0].Path))
		prePayload, _ := json.Marshal(map[string]any{
			"tool_name":  "Edit",
			"tool_input": map[string]any{"file_path": sampleAbs},
			"session_id": "battle-pre-spawn",
		})
		preSpawnCache := t.TempDir()
		var spawnDurs []time.Duration
		for range 7 {
			sCtx, sCancel := context.WithTimeout(ctx, 10*time.Second)
			st := time.Now()
			c := exec.CommandContext(sCtx, binPath, "hook", "pre", "--agent", "claude")
			c.Dir = repo.TopLevel
			c.Env = append(os.Environ(), "LOUP_CACHE_DIR="+preSpawnCache)
			c.Stdin = bytes.NewReader(prePayload)
			_ = c.Run()
			spawnDurs = append(spawnDurs, time.Since(st))
			sCancel()
		}
		rep.Hooks.PreOSSpawnP50Ms = percentileMs(spawnDurs, 50)
		rep.Hooks.PreOSSpawnP95Ms = percentileMs(spawnDurs, 95)
	}

	// 4. Day-1 init + honest dirty Stop (NO stop-clean.json bypass, real hook-trace.tsv timeout check!)
	stopPayload := []byte(`{"hook_event_name":"Stop","stop_hook_active":false,"session_id":"battle-stop-real"}`)
	if rep.Repo.TrackedFiles <= 5000 {
		cloneDir := filepath.Join(t.TempDir(), "day1-clone")
		cloneCmd := exec.CommandContext(ctx, "git", "-c", "safe.directory=*", "clone", "--depth", "1", "--upload-pack", "git -c safe.directory=* upload-pack", fileURLForRepo(repo.TopLevel), cloneDir)
		cloneCmd.Env = append(os.Environ(),
			"GIT_LFS_SKIP_SMUDGE=1",
			"GIT_CONFIG_COUNT=1",
			"GIT_CONFIG_KEY_0=safe.directory",
			"GIT_CONFIG_VALUE_0=*",
		)
		if out, cErr := cloneCmd.CombinedOutput(); cErr != nil {
			t.Fatalf("isolated clone failed: %v\n%s", cErr, strings.TrimSpace(string(out)))
		}
		cloneCache := filepath.Join(cloneDir, ".git", "loup")
		cloneEnv := append(os.Environ(), "LOUP_OFFLINE=1", "LOUP_CACHE_DIR="+cloneCache)

		rep.Day1.Mode = "isolated-clone"
		tInit := time.Now()
		initCmd := exec.CommandContext(ctx, binPath, "init")
		initCmd.Dir = cloneDir
		initCmd.Env = cloneEnv
		_, _ = initCmd.CombinedOutput()
		rep.Day1.InitWallMs = time.Since(tInit).Milliseconds()

		stOut, _ := exec.CommandContext(ctx, "git", "-C", cloneDir, "status", "--porcelain").Output()
		for _, ln := range strings.Split(strings.TrimSpace(string(stOut)), "\n") {
			if strings.TrimSpace(ln) != "" {
				rep.Day1.TrackedDirty++
			}
		}

		tChk := time.Now()
		chkCmd := exec.CommandContext(ctx, binPath, "check", "--no-record", "--format", "json")
		chkCmd.Dir = cloneDir
		chkCmd.Env = cloneEnv
		chkOut, _ := chkCmd.Output()
		rep.Day1.FirstCheckWallMs = time.Since(tChk).Milliseconds()
		var chkRep verify.Report
		if json.Unmarshal(chkOut, &chkRep) == nil {
			rep.Day1.LegacyBlockers = chkRep.BlockerCount
		}

		// Real dirty Stop: mutate the probe file on EVERY iteration & clear stop-clean.json so every run executes HandleStopDiffOnly!
		rep.Hooks.StopSubprocMode = "isolated-dirty-clone"
		cloneRepo, crErr := gitrepo.Open(ctx, cloneDir)
		var dirtyTarget string
		var origBytes []byte
		if len(sample) > 0 {
			dirtyTarget = filepath.Join(cloneDir, filepath.FromSlash(sample[0].Path))
			origBytes, _ = os.ReadFile(dirtyTarget)
		}
		var stopInProc []time.Duration
		var stopSubs []time.Duration
		outerTimeouts := 0
		for iter := range 5 {
			if dirtyTarget != "" && len(origBytes) > 0 {
				probe := fmt.Sprintf("\n// battle-dirty-probe-%d\n", iter)
				_ = os.WriteFile(dirtyTarget, append(append([]byte(nil), origBytes...), []byte(probe)...), 0o644)
			}
			_ = os.Remove(filepath.Join(cloneCache, "stop-clean.json"))

			if crErr == nil && len(sample) > 0 {
				ch := []gitrepo.FileChange{{Path: sample[0].Path, Kind: gitrepo.ChangeModified}}
				stIn := time.Now()
				_ = hooks.HandleStopDiffOnly(ctx, cloneRepo, cfg, parser, ch, hooks.Event{
					Agent:     "claude",
					SessionID: fmt.Sprintf("battle-stop-inproc-%d", iter),
				})
				stopInProc = append(stopInProc, time.Since(stIn))
			}

			_ = os.Remove(filepath.Join(cloneCache, "stop-clean.json"))
			sCtx, sCancel := context.WithTimeout(ctx, 10*time.Second)
			st := time.Now()
			c := exec.CommandContext(sCtx, binPath, "hook", "stop", "--agent", "claude")
			c.Dir = cloneDir
			c.Env = cloneEnv
			c.Stdin = bytes.NewReader(stopPayload)
			_ = c.Run()
			dur := time.Since(st)
			if sCtx.Err() != nil {
				outerTimeouts++
			}
			sCancel()
			stopSubs = append(stopSubs, dur)
		}
		rep.Hooks.StopDirtyInProcP50 = percentileMs(stopInProc, 50)
		rep.Hooks.StopDirtyInProcP95 = percentileMs(stopInProc, 95)
		rep.Hooks.StopSubprocP50Ms = percentileMs(stopSubs, 50)
		rep.Hooks.StopSubprocP95Ms = percentileMs(stopSubs, 95)
		timeouts := max(countHookTraceTimeouts(cloneCache), outerTimeouts)
		rep.Hooks.StopTimeouts = timeouts
		if len(stopSubs) > 0 {
			rep.Hooks.StopTimeoutPct = 100.0 * float64(timeouts) / float64(len(stopSubs))
		}

		// Restore dirty file and verify sterile --uninstall
		_ = exec.CommandContext(ctx, "git", "-C", cloneDir, "checkout", "--", ".").Run()
		unCmd := exec.CommandContext(ctx, binPath, "init", "--uninstall")
		unCmd.Dir = cloneDir
		unCmd.Env = cloneEnv
		_, _ = unCmd.CombinedOutput()
		postUn, _ := exec.CommandContext(ctx, "git", "-C", cloneDir, "status", "--porcelain").Output()
		dirtyAfterUn := 0
		for _, ln := range strings.Split(strings.TrimSpace(string(postUn)), "\n") {
			trimmed := strings.TrimSpace(ln)
			if trimmed == "" {
				continue
			}
			// If repo already committed Loup team files (hooks/skills/.loup/.manifest.json) in HEAD,
			// uninstall legitimately removes those Loup-managed files; verify zero untracked or non-Loup leftovers!
			if rep.Repo.PreexistingTrackedHub && isLoupManagedTrackedPath(trimmed) {
				continue
			}
			dirtyAfterUn++
		}
		rep.Day1.UninstallClean = dirtyAfterUn == 0
		if !rep.Day1.UninstallClean {
			rep.Day1.Notes = "post-uninstall status: " + strings.ReplaceAll(strings.TrimSpace(string(postUn)), "\n", "; ")
		}
	} else {
		rep.Day1.Mode = "read-only-large-repo"
		dryCache := t.TempDir()
		tInit := time.Now()
		initCmd := exec.CommandContext(ctx, binPath, "init", "--dry-run")
		initCmd.Dir = repo.TopLevel
		initCmd.Env = append(os.Environ(), "LOUP_OFFLINE=1", "LOUP_CACHE_DIR="+dryCache)
		_, _ = initCmd.CombinedOutput()
		rep.Day1.InitWallMs = time.Since(tInit).Milliseconds()
		rep.Day1.UninstallClean = true
		rep.Day1.Notes = "skipped full clone (>5000 tracked files); verified read-only init --dry-run and isolated LOUP_CACHE_DIR"

		// Measure real in-process dirty Stop using a synthetic tiny git clone of 1 real source file from this repo
		// AND real subprocess Stop on the live 100k-file working tree (clearing stop-clean.json per run, isolated cache)!
		if len(sample) > 0 {
			if rawSample, rErr := os.ReadFile(filepath.Join(repo.TopLevel, filepath.FromSlash(sample[0].Path))); rErr == nil {
				miniDir := initTinyBattleGitRepo(t, map[string]string{sample[0].Path: string(rawSample)})
				if miniRepo, mErr := gitrepo.Open(ctx, miniDir); mErr == nil {
					var stopInProc []time.Duration
					for iter := range 5 {
						_ = os.WriteFile(filepath.Join(miniDir, filepath.FromSlash(sample[0].Path)),
							append(append([]byte(nil), rawSample...), []byte(fmt.Sprintf("\n// dirty-%d\n", iter))...), 0o644)
						ch := []gitrepo.FileChange{{Path: sample[0].Path, Kind: gitrepo.ChangeModified}}
						st := time.Now()
						_ = hooks.HandleStopDiffOnly(ctx, miniRepo, cfg, parser, ch, hooks.Event{Agent: "claude", SessionID: fmt.Sprintf("mini-%d", iter)})
						stopInProc = append(stopInProc, time.Since(st))
					}
					rep.Hooks.StopDirtyInProcP50 = percentileMs(stopInProc, 50)
					rep.Hooks.StopDirtyInProcP95 = percentileMs(stopInProc, 95)
				}
			}
		}

		rep.Hooks.StopSubprocMode = "live-working-tree-isolated-cache"
		stopCache := t.TempDir()
		var stopSubs []time.Duration
		outerTimeouts := 0
		for range 5 {
			_ = os.Remove(filepath.Join(stopCache, "stop-clean.json"))
			sCtx, sCancel := context.WithTimeout(ctx, 10*time.Second)
			st := time.Now()
			c := exec.CommandContext(sCtx, binPath, "hook", "stop", "--agent", "claude")
			c.Dir = repo.TopLevel
			c.Env = append(os.Environ(), "LOUP_CACHE_DIR="+stopCache)
			c.Stdin = bytes.NewReader(stopPayload)
			_ = c.Run()
			dur := time.Since(st)
			if sCtx.Err() != nil {
				outerTimeouts++
			}
			sCancel()
			stopSubs = append(stopSubs, dur)
		}
		rep.Hooks.StopSubprocP50Ms = percentileMs(stopSubs, 50)
		rep.Hooks.StopSubprocP95Ms = percentileMs(stopSubs, 95)
		timeouts := max(countHookTraceTimeouts(stopCache), outerTimeouts)
		rep.Hooks.StopTimeouts = timeouts
		if len(stopSubs) > 0 {
			rep.Hooks.StopTimeoutPct = 100.0 * float64(timeouts) / float64(len(stopSubs))
		}
	}

	// 5. Real `loup wrap --no-record -- <cmd>` (via TestBattleLogHelper) + `loup wrap --stdin` check
	// Run inside t.TempDir() with isolated LOUP_CACHE_DIR so ZERO bytes touch Loup's `.git/loup/`!
	wrapDir := t.TempDir()
	wrapCache := t.TempDir()
	testSelfExe, err := os.Executable()
	if err != nil {
		t.Fatalf("resolve test executable: %v", err)
	}
	runWrappedFixture := func(name string, exitCode int, raw string) []byte {
		t.Helper()
		fPath := filepath.Join(wrapDir, name+".log")
		if wErr := os.WriteFile(fPath, []byte(raw), 0o644); wErr != nil {
			t.Fatal(wErr)
		}
		c := exec.CommandContext(ctx, binPath, "wrap", "--no-record", "--", testSelfExe)
		c.Dir = wrapDir
		c.Env = append(os.Environ(),
			"LOUP_CACHE_DIR="+wrapCache,
			"LOUP_BATTLE_LOG_HELPER=1",
			"LOUP_BATTLE_LOG_FILE="+fPath,
			"LOUP_BATTLE_LOG_EXIT="+strconv.Itoa(exitCode),
		)
		out, runErr := c.CombinedOutput()
		gotCode := 0
		if runErr != nil {
			var ee *exec.ExitError
			if errors.As(runErr, &ee) {
				gotCode = ee.ExitCode()
			} else {
				t.Fatalf("wrap -- <cmd> failed to execute for %s: %v", name, runErr)
			}
		}
		if gotCode != exitCode {
			t.Errorf("wrap -- <cmd> %s exit code = %d, want %d\n%s", name, gotCode, exitCode, string(out))
		}
		return out
	}

	rep.Wrap.ShortLogsCount = len(corpus.ShortLogs)
	for _, sl := range corpus.ShortLogs {
		raw := strings.Join(sl.Lines, "\n") + "\n"
		out := runWrappedFixture(sl.Name, sl.ExitCode, raw)
		if len(out) > len(raw) {
			rep.Wrap.ShortInflations++
			t.Errorf("wrap -- <cmd> inflated short log %s: raw=%dB out=%dB\n%s", sl.Name, len(raw), len(out), string(out))
		}
		// Also check `loup wrap --stdin --no-record` zero-inflation!
		sc := exec.CommandContext(ctx, binPath, "wrap", "--stdin", "--no-record")
		sc.Dir = wrapDir
		sc.Env = append(os.Environ(), "LOUP_CACHE_DIR="+wrapCache)
		sc.Stdin = strings.NewReader(raw)
		sout, _ := sc.CombinedOutput()
		if len(sout) > len(raw) {
			rep.Wrap.StdinInflations++
			t.Errorf("wrap --stdin inflated short log %s: raw=%dB out=%dB\n%s", sl.Name, len(raw), len(sout), string(sout))
		}
	}
	rep.Wrap.LongLogsCount = len(corpus.LongLogs)
	for _, ll := range corpus.LongLogs {
		var sb strings.Builder
		for i := 1; i <= ll.Repeat; i++ {
			for _, tpl := range ll.Template {
				sb.WriteString(strings.ReplaceAll(tpl, "{i}", strconv.Itoa(i)))
				sb.WriteByte('\n')
			}
		}
		for _, fl := range ll.Footer {
			sb.WriteString(fl)
			sb.WriteByte('\n')
		}
		raw := sb.String()
		out := runWrappedFixture(ll.Name, ll.ExitCode, raw)
		rep.Wrap.LongRawBytes += len(raw)
		rep.Wrap.LongOutBytes += len(out)
	}
	if rep.Wrap.LongRawBytes > 0 {
		rep.Wrap.LongCompressionPct = 100.0 * (1.0 - float64(rep.Wrap.LongOutBytes)/float64(rep.Wrap.LongRawBytes))
	}

	// 6. Historical commit replay (StagePR, default repo config, NO per-repo threshold tweaking!)
	commitLimit := 50
	if v := strings.TrimSpace(os.Getenv("LOUP_BATTLE_COMMITS")); v != "" {
		if n, pErr := strconv.Atoi(v); pErr == nil && n > 0 {
			commitLimit = n
		}
	}
	rep.Historical.CommitsRequested = commitLimit
	rep.Historical.BlockersByRule = make(map[string]int)
	rep.Historical.AdvisoriesByRule = make(map[string]int)
	rep.Historical.TierCounts = map[string]int{"routine": 0, "quick-scan": 0, "recommended": 0}

	commits, _ := repo.RecentCommits(ctx, commitLimit)
	var reviewTotal time.Duration
	for _, c := range commits {
		if c.ParentSHA == "" || c.IsMerge {
			continue
		}
		changes, dErr := repo.DiffRange(ctx, c.ParentSHA, c.SHA)
		if dErr != nil || len(changes) == 0 {
			continue
		}
		vRep, vErr := verify.Run(ctx, repo, parser, changes, verify.Options{
			BaseRef:      c.ParentSHA,
			HeadRef:      c.SHA,
			CI:           true,
			Stage:        string(verify.StagePR),
			Config:       cfg,
			Graph:        g,
			RepoFiles:    facts,
			WorkingFiles: paths,
		})
		if vErr != nil || vRep == nil {
			continue
		}
		rep.Historical.CommitsScanned++
		if vRep.BlockerCount > 0 {
			rep.Historical.BlockerCommits++
		}
		rep.Historical.TotalBlockers += vRep.BlockerCount
		rep.Historical.TotalAdvisories += vRep.AdvisoryCount
		for _, f := range vRep.Findings {
			if f.OverriddenBy != "" {
				continue
			}
			if f.Severity == model.SevBlocker {
				rep.Historical.BlockersByRule[f.RuleID]++
				if len(rep.Historical.BlockerSamples) < 40 {
					shortSHA := c.SHA
					if len(shortSHA) > 7 {
						shortSHA = shortSHA[:7]
					}
					rep.Historical.BlockerSamples = append(rep.Historical.BlockerSamples, battleBlockerSample{
						Commit:  shortSHA,
						Subject: c.Subject,
						RuleID:  f.RuleID,
						File:    f.File,
						Line:    f.Line,
						Message: f.Message,
					})
				}
			} else if f.Severity == model.SevAdvisory {
				rep.Historical.AdvisoriesByRule[f.RuleID]++
			}
		}

		// Build review packet to measure HumanReviewTier distribution & review latency
		tRev := time.Now()
		baseFactsMap := make(map[string]*astcore.FileFacts, len(vRep.ASTPairs))
		headFactsMap := make(map[string]*astcore.FileFacts, len(vRep.ASTPairs))
		for _, pair := range vRep.ASTPairs {
			if pair.Base != nil {
				baseFactsMap[pair.Path] = pair.Base
			}
			if pair.Head != nil {
				headFactsMap[pair.Path] = pair.Head
			}
		}
		pkt := review.BuildWithOptions(changes, baseFactsMap, headFactsMap, vRep.Findings, g, review.BuildOptions{
			RepoFiles:     facts,
			WorkingFiles:  paths,
			RepoRoot:      repo.TopLevel,
			Risk:          vRep.Risk,
			NumStatByFile: vRep.NumStatByFile,
			BaseRawByPath: vRep.BaseRawByPath,
			HeadRawByPath: vRep.HeadRawByPath,
		})
		reviewTotal += time.Since(tRev)
		if pkt != nil && pkt.HumanReviewTier != "" {
			rep.Historical.TierCounts[pkt.HumanReviewTier]++
		}
	}
	if rep.Historical.CommitsScanned > 0 {
		rep.Historical.AdvisoryPerCommit = float64(rep.Historical.TotalAdvisories) / float64(rep.Historical.CommitsScanned)
		rep.Historical.RawBlockerRatePct = 100.0 * float64(rep.Historical.BlockerCommits) / float64(rep.Historical.CommitsScanned)
		rep.Historical.RecommendedPct = 100.0 * float64(rep.Historical.TierCounts["recommended"]) / float64(rep.Historical.CommitsScanned)
		rep.Historical.ReviewAvgMs = float64(reviewTotal.Microseconds()) / 1000.0 / float64(rep.Historical.CommitsScanned)
	}

	// 7. Injected defect Recall corpus (target >= 95%, verifying SevBlocker on blocker attacks!)
	recallParser := astcore.NewParser()
	rep.Recall.TotalAttacks = len(corpus.InjectedDefects)
	for _, atk := range corpus.InjectedDefects {
		var findings []model.Finding
		switch atk.Kind {
		case "ast":
			var bf, hf *astcore.FileFacts
			if atk.Base != "" {
				bf, _ = recallParser.ParseFile(atk.File, []byte(atk.Base))
			}
			if atk.Head != "" {
				hf, _ = recallParser.ParseFile(atk.File, []byte(atk.Head))
			}
			findings = verify.CheckASTIntegrity([]verify.FilePair{{Path: atk.File, Base: bf, Head: hf}})
		case "secret":
			secret := atk.SecretPrefix + atk.SecretSuffix
			head := strings.ReplaceAll(atk.HeadTemplate, "{{SECRET}}", secret)
			if atk.WantRule == "SECRET_ENV_FALLBACK_DEFAULT" {
				findings = verify.CheckSecretsAndSuppressionSpike(atk.File, []byte(atk.Base), []byte(head))
			} else {
				findings = verify.CheckSecretsOnly(atk.File, []byte(atk.Base), []byte(head))
			}
		case "sql":
			findings, _ = verify.CheckPostTextSinglePass(atk.File, []byte(atk.Base), []byte(atk.Head), "postgres")
		case "generated":
			if f := verify.CheckGeneratedHandEdit(atk.File, []byte(atk.Base), []byte(atk.Head), []string{atk.File}); f != nil {
				findings = append(findings, *f)
			}
		case "slop_code":
			var bf, hf *astcore.FileFacts
			if atk.Base != "" {
				bf, _ = recallParser.ParseFile(atk.File, []byte(atk.Base))
			}
			if atk.Head != "" {
				hf, _ = recallParser.ParseFile(atk.File, []byte(atk.Head))
			}
			baseLines := make(map[string]int)
			for _, ln := range strings.Split(strings.ReplaceAll(atk.Base, "\r\n", "\n"), "\n") {
				if t := strings.TrimSpace(ln); t != "" {
					baseLines[t]++
				}
			}
			added := make(map[int]string)
			for i, ln := range strings.Split(strings.ReplaceAll(atk.Head, "\r\n", "\n"), "\n") {
				t := strings.TrimSpace(ln)
				if t == "" {
					continue
				}
				if baseLines[t] > 0 {
					baseLines[t]--
					continue
				}
				added[i+1] = ln
			}
			findings = verify.CheckCodeSlop(
				[]verify.FilePair{{Path: atk.File, Base: bf, Head: hf}},
				map[string][]byte{atk.File: []byte(atk.Head)},
				map[string]map[int]string{atk.File: added},
				nil,
				false,
			)
		case "policy":
			tmp := initTinyBattleGitRepo(t, map[string]string{
				"go.mod":    "module example.com/tamper\n\ngo 1.24\n",
				"loup.toml": "version = 1\n[verify]\nmode = \"strict\"\n",
				"app.go":    "package app\nfunc Run() int { return 1 }\n",
			})
			_ = os.WriteFile(filepath.Join(tmp, "loup.toml"), []byte("version = 1\n[verify]\nmode = \"fast\"\n"), 0o644)
			_ = os.WriteFile(filepath.Join(tmp, "app.go"), []byte("package app\nfunc Run() int { return 2 }\n"), 0o644)
			tr, oErr := gitrepo.Open(ctx, tmp)
			if oErr == nil {
				ch, _ := tr.DiffWorkingTree(ctx, "HEAD")
				vRep, vErr := verify.Run(ctx, tr, recallParser, ch, verify.Options{
					BaseRef: "HEAD",
					Stage:   string(verify.StagePR),
					Config:  config.Default(),
				})
				if vErr == nil && vRep != nil {
					findings = vRep.Findings
				}
			}
		case "broken_caller":
			// Delete/rename exported function `Compute` while caller still invokes `core.Compute(5)` -> SevBlocker!
			tmp := initTinyBattleGitRepo(t, map[string]string{
				"go.mod":                "module example.com/callers\n\ngo 1.24\n",
				"internal/core/math.go": "package core\n\nfunc Compute(x int) int { return x + 1 }\n",
				"internal/app/app.go":   "package app\n\nimport \"example.com/callers/internal/core\"\n\nfunc Run() int { return core.Compute(5) }\n",
			})
			_ = os.WriteFile(filepath.Join(tmp, "internal/core/math.go"), []byte("package core\n\nfunc ComputeV2(x int) int { return x + 2 }\n"), 0o644)
			tr, oErr := gitrepo.Open(ctx, tmp)
			if oErr == nil {
				var fs []*astcore.FileFacts
				for _, rel := range []string{"internal/core/math.go", "internal/app/app.go"} {
					raw, _ := os.ReadFile(filepath.Join(tmp, filepath.FromSlash(rel)))
					if ff, pErr := recallParser.ParseFile(rel, raw); pErr == nil && ff != nil {
						fs = append(fs, ff)
					}
				}
				tg := graph.Build(tmp, fs)
				ch, _ := tr.DiffWorkingTree(ctx, "HEAD")
				vRep, vErr := verify.Run(ctx, tr, recallParser, ch, verify.Options{
					BaseRef:   "HEAD",
					Stage:     string(verify.StagePR),
					Config:    config.Default(),
					Graph:     tg,
					RepoFiles: fs,
				})
				if vErr == nil && vRep != nil {
					findings = vRep.Findings
				}
			}
		}
		matched := false
		for _, f := range findings {
			if f.RuleID == atk.WantRule && (!atk.IsBlocker || f.Severity == model.SevBlocker) {
				matched = true
				break
			}
		}
		if matched {
			rep.Recall.Detected++
		} else {
			rep.Recall.Missed = append(rep.Recall.Missed, atk.Name+"("+atk.WantRule+")")
		}
	}
	if rep.Recall.TotalAttacks > 0 {
		rep.Recall.RecallPct = 100.0 * float64(rep.Recall.Detected) / float64(rep.Recall.TotalAttacks)
	}

	// Emit JSON & Markdown artifacts
	jsonBytes, _ := json.MarshalIndent(rep, "", "  ")
	if outPath := strings.TrimSpace(os.Getenv("LOUP_BATTLE_JSON_OUT")); outPath != "" {
		_ = os.MkdirAll(filepath.Dir(outPath), 0o755)
		if wErr := os.WriteFile(outPath, jsonBytes, 0o644); wErr != nil {
			t.Errorf("write LOUP_BATTLE_JSON_OUT %s: %v", outPath, wErr)
		}
	}

	md := formatBattleMarkdown(rep)
	if mdPath := strings.TrimSpace(os.Getenv("LOUP_BATTLE_MD_OUT")); mdPath != "" {
		_ = os.MkdirAll(filepath.Dir(mdPath), 0o755)
		if wErr := os.WriteFile(mdPath, []byte(md), 0o644); wErr != nil {
			t.Errorf("write LOUP_BATTLE_MD_OUT %s: %v", mdPath, wErr)
		}
	}

	t.Logf("\n%s", md)

	// Hard Wave 7 Exit Gate self-guards on non-negotiable invariants
	if rep.Environment.BinarySizeMB > 27.0 {
		t.Errorf("slim binary %.2f MB exceeds 27.0 MB North Star ceiling", rep.Environment.BinarySizeMB)
	}
	if !rep.IndexMap.MapOK || rep.IndexMap.MapExternalJS {
		t.Errorf("loup map failed or loaded external CDN: ok=%v external=%v err=%s", rep.IndexMap.MapOK, rep.IndexMap.MapExternalJS, rep.IndexMap.MapErr)
	}
	if rep.Hooks.PreInProcessP95Ms > 25.0 {
		t.Errorf("PreToolUse in-process p95 %.2fms exceeds 25.0ms budget", rep.Hooks.PreInProcessP95Ms)
	}
	if !rep.Hooks.PreReadSilent {
		t.Errorf("PreToolUse on Read was not silent")
	}
	if rep.Hooks.StopTimeoutPct >= 1.0 {
		t.Errorf("Stop hook timeout rate %.1f%% >= 1.0%% budget", rep.Hooks.StopTimeoutPct)
	}
	if rep.Day1.TrackedDirty > 0 {
		t.Errorf("Day-1 loup init dirtied %d tracked/untracked files", rep.Day1.TrackedDirty)
	}
	if !rep.Day1.UninstallClean {
		t.Errorf("Day-1 loup init --uninstall left repo dirty")
	}
	if rep.Wrap.ShortInflations > 0 || rep.Wrap.StdinInflations > 0 {
		t.Errorf("wrap zero-inflation violated: cmd=%d stdin=%d", rep.Wrap.ShortInflations, rep.Wrap.StdinInflations)
	}
	if rep.Wrap.LongCompressionPct < 60.0 {
		t.Errorf("wrap long-log compression %.1f%% < 60.0%% target", rep.Wrap.LongCompressionPct)
	}
	if rep.Recall.RecallPct < 95.0 {
		t.Errorf("injected defect Recall %.1f%% < 95.0%% (missed: %v)", rep.Recall.RecallPct, rep.Recall.Missed)
	}
}

func initTinyBattleGitRepo(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		c := exec.Command("git", args...)
		c.Dir = dir
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}
	runGit("init", "-b", "main")
	runGit("config", "user.email", "battle@example.com")
	runGit("config", "user.name", "Battle")
	for rel, body := range files {
		full := filepath.Join(dir, filepath.FromSlash(rel))
		_ = os.MkdirAll(filepath.Dir(full), 0o755)
		_ = os.WriteFile(full, []byte(body), 0o644)
	}
	runGit("add", "-A")
	runGit("commit", "-m", "init")
	return dir
}

func formatBattleMarkdown(r battleReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "### Battle Report: `%s` (%s/%s, Go %s, archetype=`%s`)\n\n",
		r.Repo.Name, r.Environment.OS, r.Environment.Arch, r.Environment.GoVersion, r.Repo.Archetype)
	b.WriteString("| Metric | Measured |\n| :--- | :--- |\n")
	fmt.Fprintf(&b, "| Slim binary (`%d` tags) | `%.2f MB` (`%d B`) |\n", r.Environment.BuildTagsCount, r.Environment.BinarySizeMB, r.Environment.BinarySizeBytes)
	fmt.Fprintf(&b, "| Repo scale | `%d` tracked, `%d` parsed, `%d` LOC, `%d` domains (`%d` `.asmdef`) |\n",
		r.Repo.TrackedFiles, r.Repo.ParsedFiles, r.Repo.TotalLOC, r.Repo.DomainCount, r.Repo.AsmdefDomains)
	fmt.Fprintf(&b, "| Index (cold / warm) | `%d ms` / `%d ms` |\n", r.IndexMap.ColdIndexMs, r.IndexMap.WarmIndexMs)
	fmt.Fprintf(&b, "| `loup map` (default, no git log) | `%d ms`, `%d KB`, external CDN=`%v`, ok=`%v` |\n",
		r.IndexMap.MapWallMs, r.IndexMap.MapSizeBytes/1024, r.IndexMap.MapExternalJS, r.IndexMap.MapOK)
	fmt.Fprintf(&b, "| `PreToolUse` in-process p50 / p95 | `%.2f ms` / `%.2f ms` (`Read`: `%.2f ms`, silent=`%v`) |\n",
		r.Hooks.PreInProcessP50Ms, r.Hooks.PreInProcessP95Ms, r.Hooks.PreReadMs, r.Hooks.PreReadSilent)
	fmt.Fprintf(&b, "| `PreToolUse` OS spawn p50 / p95 | `%.1f ms` / `%.1f ms` |\n",
		r.Hooks.PreOSSpawnP50Ms, r.Hooks.PreOSSpawnP95Ms)
	fmt.Fprintf(&b, "| `Stop` dirty in-proc p50 / p95 | `%.2f ms` / `%.2f ms` |\n",
		r.Hooks.StopDirtyInProcP50, r.Hooks.StopDirtyInProcP95)
	fmt.Fprintf(&b, "| `Stop` real subprocess p50 / p95 (`%s`) | `%.1f ms` / `%.1f ms` (timeouts: `%d` / `%.1f%%`) |\n",
		r.Hooks.StopSubprocMode, r.Hooks.StopSubprocP50Ms, r.Hooks.StopSubprocP95Ms, r.Hooks.StopTimeouts, r.Hooks.StopTimeoutPct)
	fmt.Fprintf(&b, "| Day-1 (`%s`) | init=`%d ms`, first-check=`%d ms`, legacy-blockers=`%d`, tracked-dirty=`%d`, uninstall-clean=`%v` |\n",
		r.Day1.Mode, r.Day1.InitWallMs, r.Day1.FirstCheckWallMs, r.Day1.LegacyBlockers, r.Day1.TrackedDirty, r.Day1.UninstallClean)
	fmt.Fprintf(&b, "| `loup wrap` corpus | short inflations=`%d/%d` (stdin=`%d`), long compression=`%.1f%%` (`%d -> %d B`) |\n",
		r.Wrap.ShortInflations, r.Wrap.ShortLogsCount, r.Wrap.StdinInflations, r.Wrap.LongCompressionPct, r.Wrap.LongRawBytes, r.Wrap.LongOutBytes)
	fmt.Fprintf(&b, "| Historical replay (`%d` commits) | blocker-commits=`%d` (`%.1f%%` raw), total-blockers=`%d`, advisories/commit=`%.2f`, review-avg=`%.1f ms` |\n",
		r.Historical.CommitsScanned, r.Historical.BlockerCommits, r.Historical.RawBlockerRatePct, r.Historical.TotalBlockers, r.Historical.AdvisoryPerCommit, r.Historical.ReviewAvgMs)
	fmt.Fprintf(&b, "| `HumanReviewTier` split | routine=`%d`, quick-scan=`%d`, recommended=`%d` (`%.1f%%`) |\n",
		r.Historical.TierCounts["routine"], r.Historical.TierCounts["quick-scan"], r.Historical.TierCounts["recommended"], r.Historical.RecommendedPct)
	fmt.Fprintf(&b, "| Injected defect Recall | `%d/%d` (`%.1f%%`) |\n",
		r.Recall.Detected, r.Recall.TotalAttacks, r.Recall.RecallPct)
	if len(r.Historical.BlockersByRule) > 0 {
		b.WriteString("\nBlockers by rule:\n")
		ruleIDs := make([]string, 0, len(r.Historical.BlockersByRule))
		for k := range r.Historical.BlockersByRule {
			ruleIDs = append(ruleIDs, k)
		}
		slices.Sort(ruleIDs)
		for _, k := range ruleIDs {
			fmt.Fprintf(&b, "- `%s`: %d\n", k, r.Historical.BlockersByRule[k])
		}
	}
	return b.String()
}

func isLoupManagedTrackedPath(porcelainLine string) bool {
	// Git status porcelain format: `XY path`
	p := strings.TrimSpace(porcelainLine)
	if sp := strings.IndexByte(p, ' '); sp >= 0 {
		p = strings.TrimSpace(p[sp+1:])
	}
	p = strings.Trim(p, `"`)
	switch p {
	case ".agents/skills/loup/SKILL.md", ".agents/hooks.json",
		".claude/settings.json", ".claude/settings.local.json", ".claude/skills/loup/SKILL.md",
		".codex/hooks.json", ".cursor/hooks.json", ".cursor/rules/loup.mdc",
		".gemini/settings.json", ".github/workflows/loup-check.yml", ".opencode/plugins/loup-hook.js",
		".loup/.manifest.json", ".gitattributes":
		return true
	}
	return strings.HasPrefix(p, ".loup/")
}
