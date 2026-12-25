package astcore

import (
	"slices"
	"testing"
)

func TestWave3B_MinHashZeroFPOnLookupTablesAndQualifiedCalls(t *testing.T) {
	// Exact historical FP pair from Loup's own codebase:
	// isIdiomaticGoTestSeamVar vs isStandardShadcnColorSlug previously collided at 100%!
	fnSeam := `func isIdiomaticGoTestSeamVar(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "now", "timenow", "nowfunc", "clocknow", "clock",
		"timesleep", "sleepfunc", "timeafter", "afterfunc",
		"execcommand", "execcommandcontext", "execlookpath", "lookpath",
		"osexit", "exitfunc", "osgetenv", "osreadfile", "oswritefile", "osstat", "osopen", "osremove",
		"netdial", "netdialcontext", "httpdo", "httpget",
		"randread", "randbytes", "randfloat64", "randintn", "newuuid":
		return true
	}
	return false
}`
	fnSlug := `func isStandardShadcnColorSlug(slug string) bool {
	switch strings.ToLower(strings.TrimSpace(slug)) {
	case "background", "foreground",
		"card", "card-foreground",
		"popover", "popover-foreground",
		"primary", "primary-foreground",
		"secondary", "secondary-foreground",
		"muted", "muted-foreground",
		"accent", "accent-foreground",
		"destructive", "destructive-foreground",
		"border", "input", "ring":
		return true
	}
	return false
}`
	sigA, okA := ComputeProdMinHash(fnSeam)
	sigB, okB := ComputeProdMinHash(fnSlug)
	if okA && okB && Jaccard(sigA, sigB) >= 0.80 {
		t.Fatalf("lookup-table FP pair still collided at %.2f similarity", Jaccard(sigA, sigB))
	}
	if okA || okB {
		t.Fatalf("pure switch lookup tables should be excluded by isPureLookupTable (okA=%v okB=%v)", okA, okB)
	}

	// Pure map literal return lookup table -> also excluded (0% FP)
	fnMapA := `func statusMessages() map[string]string {
	return map[string]string{
		"ok": "success", "err": "failure", "pending": "waiting",
		"retry": "retrying", "done": "finished", "cancel": "cancelled",
		"timeout": "timed out", "denied": "forbidden",
	}
}`
	if _, ok := ComputeProdMinHash(fnMapA); ok {
		t.Fatalf("pure map literal lookup table should be excluded from prod MinHash")
	}

	// Pure JS/TS object literal lookup table -> also excluded (0% FP)
	fnObjJS := `export function colorMap() {
  return {
    primary: "#2563eb", secondary: "#64748b", muted: "#94a3b8",
    accent: "#0ea5e9", danger: "#ef4444", border: "#e2e8f0"
  };
}`
	if _, ok := ComputeProdMinHashForLang(fnObjJS, LangTypeScript); ok {
		t.Fatalf("pure JS/TS object literal lookup table should be excluded from prod MinHash")
	}

	// Real business-logic switches (void state reducer & pricing calculator) MUST NOT be excluded by isPureLookupTable!
	fnReducer := `func applyOrderEvent(state *OrderState, kind string, qty int, price int) {
	switch kind {
	case "ADD":
		state.Total += qty * price
		state.ItemCount += qty
	case "REMOVE":
		state.Total -= qty * price
		state.ItemCount -= qty
	case "DISCOUNT":
		state.Total = state.Total * (100 - price) / 100
	case "RESET":
		state.Total = 0
		state.ItemCount = 0
	}
	state.Updated = true
}`
	if _, ok := ComputeProdMinHash(fnReducer); !ok {
		t.Fatalf("business-logic void switch reducer was wrongly excluded by isPureLookupTable!")
	}
	fnPricing := `func calcShipping(tier string, base, dist float64) float64 {
	switch tier {
	case "express":
		return base*2.5 + dist*0.40 + 15.0
	case "priority":
		return base*1.8 + dist*0.25 + 8.0
	case "ground":
		return base*1.1 + dist*0.10 + 3.0
	default:
		return base + dist*0.05
	}
}`
	if _, ok := ComputeProdMinHash(fnPricing); !ok {
		t.Fatalf("business-logic pricing calculation switch was wrongly excluded by isPureLookupTable!")
	}

	// Qualified call preservation: CALL:os.ReadFile vs CALL:strconv.Atoi; C# type names (`string`, `File`) not polluted into locals
	toksA := tokenizeNormalized(`raw, err := os.ReadFile(p)`, true, false)
	toksB := tokenizeNormalized(`n, err := strconv.Atoi(s)`, true, false)
	toksCS := tokenizeNormalized(`public string Read(string path) { if (string.IsNullOrEmpty(path)) return ""; return File.ReadAllText(path); }`, true, false)
	if !slices.Contains(toksA, "CALL:os.ReadFile") {
		t.Fatalf("expected CALL:os.ReadFile in normalized tokens, got %v", toksA)
	}
	if !slices.Contains(toksB, "CALL:strconv.Atoi") {
		t.Fatalf("expected CALL:strconv.Atoi in normalized tokens, got %v", toksB)
	}
	if !slices.Contains(toksCS, "CALL:File.ReadAllText") {
		t.Fatalf("expected C# static call CALL:File.ReadAllText preserved (not polluted by param type), got %v", toksCS)
	}
}

func TestWave3B_MinHashRecallOnRealType2AndType3Clones(t *testing.T) {
	// 10 realistic >=15 LOC Type-2 (renamed vars/literals) & Type-3 (minor added/changed line) clone pairs across Go, TS, Python, C#.
	type clonePair struct {
		name string
		lang Language
		a, b string
	}
	pairs := []clonePair{
		{
			name: "go_retry_http_type2",
			lang: LangGo,
			a: `func fetchOrder(ctx context.Context, client *http.Client, url string) ([]byte, error) {
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Accept", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			time.Sleep(time.Duration(attempt+1) * time.Second)
			continue
		}
		body, rErr := io.ReadAll(resp.Body)
		resp.Body.Close()
		if rErr == nil && resp.StatusCode == http.StatusOK {
			return body, nil
		}
		lastErr = fmt.Errorf("status %d", resp.StatusCode)
	}
	return nil, lastErr
}`,
			b: `func loadInvoice(c context.Context, hc *http.Client, endpoint string) ([]byte, error) {
	var prevErr error
	for tries := 0; tries < 5; tries++ {
		r, e := http.NewRequestWithContext(c, http.MethodGet, endpoint, nil)
		if e != nil {
			return nil, e
		}
		r.Header.Set("Accept", "application/json")
		res, e := hc.Do(r)
		if e != nil {
			prevErr = e
			time.Sleep(time.Duration(tries+1) * time.Second)
			continue
		}
		payload, readErr := io.ReadAll(res.Body)
		res.Body.Close()
		if readErr == nil && res.StatusCode == http.StatusOK {
			return payload, nil
		}
		prevErr = fmt.Errorf("http %d", res.StatusCode)
	}
	return nil, prevErr
}`,
		},
		{
			name: "go_csv_filter_type3",
			lang: LangGo,
			a: `func filterOrders(rows [][]string, minTotal int) []string {
	var out []string
	seen := make(map[string]bool)
	for i, row := range rows {
		if i == 0 || len(row) < 3 {
			continue
		}
		id := strings.TrimSpace(row[0])
		if id == "" || seen[id] {
			continue
		}
		val, err := strconv.Atoi(strings.TrimSpace(row[2]))
		if err != nil || val < minTotal {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	slices.Sort(out)
	return out
}`,
			b: `func filterInvoices(records [][]string, floor int) []string {
	var res []string
	visited := make(map[string]bool)
	for idx, rec := range records {
		if idx == 0 || len(rec) < 3 {
			continue
		}
		key := strings.TrimSpace(rec[0])
		if key == "" || visited[key] {
			continue
		}
		amt, parseErr := strconv.Atoi(strings.TrimSpace(rec[2]))
		if parseErr != nil || amt < floor {
			continue
		}
		visited[key] = true
		if len(res) > 1000 {
			break
		}
		res = append(res, key)
	}
	slices.Sort(res)
	return res
}`,
		},
		{
			name: "go_cache_evict_type2",
			lang: LangGo,
			a: `func evictStaleSessions(store map[string]int64, now int64, ttl int64) int {
	removed := 0
	var keys []string
	for k, ts := range store {
		if ts <= 0 || now-ts > ttl {
			keys = append(keys, k)
		}
	}
	slices.Sort(keys)
	for _, k := range keys {
		delete(store, k)
		removed++
		if removed >= 100 {
			break
		}
	}
	return removed
}`,
			b: `func pruneExpiredTokens(entries map[string]int64, cur int64, maxAge int64) int {
	count := 0
	var doomed []string
	for id, stamp := range entries {
		if stamp <= 0 || cur-stamp > maxAge {
			doomed = append(doomed, id)
		}
	}
	slices.Sort(doomed)
	for _, id := range doomed {
		delete(entries, id)
		count++
		if count >= 250 {
			break
		}
	}
	return count
}`,
		},
		{
			name: "ts_paginate_type2",
			lang: LangTypeScript,
			a: `export async function fetchAllUsers(baseUrl: string, token: string): Promise<any[]> {
  const results: any[] = [];
  let cursor = "";
  for (let page = 0; page < 20; page++) {
    const query = cursor ? "?cursor=" + encodeURIComponent(cursor) : "";
    const resp = await fetch(baseUrl + query, { headers: { Authorization: "Bearer " + token } });
    if (!resp.ok) {
      throw new Error("request failed: " + resp.status);
    }
    const data = await resp.json();
    for (const item of data.items) {
      if (item && item.active) {
        results.push(item);
      }
    }
    if (!data.nextCursor) {
      break;
    }
    cursor = data.nextCursor;
  }
  return results;
}`,
			b: `export async function fetchAllProjects(endpoint: string, secret: string): Promise<any[]> {
  const items: any[] = [];
  let next = "";
  for (let idx = 0; idx < 50; idx++) {
    const qs = next ? "?after=" + encodeURIComponent(next) : "";
    const res = await fetch(endpoint + qs, { headers: { Authorization: "Bearer " + secret } });
    if (!res.ok) {
      throw new Error("fetch error: " + res.status);
    }
    const body = await res.json();
    for (const entry of body.rows) {
      if (entry && entry.enabled) {
        items.push(entry);
      }
    }
    if (!body.nextToken) {
      break;
    }
    next = body.nextToken;
  }
  return items;
}`,
		},
		{
			name: "ts_diff_merge_type2",
			lang: LangTypeScript,
			a: `export function mergeOrderLines(base: Line[], delta: Line[]): Line[] {
  const byId = new Map<string, Line>();
  for (const row of base) {
    if (row.qty > 0) {
      byId.set(row.id, { ...row });
    }
  }
  for (const patch of delta) {
    const prev = byId.get(patch.id);
    if (!prev) {
      if (patch.qty > 0) {
        byId.set(patch.id, { ...patch });
      }
      continue;
    }
    const total = prev.qty + patch.qty;
    if (total <= 0) {
      byId.delete(patch.id);
    } else {
      byId.set(patch.id, { ...prev, qty: total });
    }
  }
  return Array.from(byId.values());
}`,
			b: `export function mergeCartItems(existing: Item[], updates: Item[]): Item[] {
  const index = new Map<string, Item>();
  for (const item of existing) {
    if (item.count > 0) {
      index.set(item.sku, { ...item });
    }
  }
  for (const change of updates) {
    const cur = index.get(change.sku);
    if (!cur) {
      if (change.count > 0) {
        index.set(change.sku, { ...change });
      }
      continue;
    }
    const sum = cur.count + change.count;
    if (sum <= 0) {
      index.delete(change.sku);
    } else {
      index.set(change.sku, { ...cur, count: sum });
    }
  }
  return Array.from(index.values());
}`,
		},
		{
			name: "py_batch_dedup_type2",
			lang: LangPython,
			a: `def normalize_orders(records, min_amount):
    cleaned = []
    seen = set()
    for row in records:
        if not row or "id" not in row:
            continue
        rid = str(row["id"]).strip()
        if not rid or rid in seen:
            continue
        amount = float(row.get("amount", 0))
        if amount < min_amount:
            continue
        seen.add(rid)
        cleaned.append({"id": rid, "amount": round(amount, 2)})
    cleaned.sort(key=lambda x: x["id"])
    return cleaned`,
			b: `def normalize_payments(items, threshold):
    result = []
    visited = set()
    for entry in items:
        if not entry or "tx" not in entry:
            continue
        tid = str(entry["tx"]).strip()
        if not tid or tid in visited:
            continue
        value = float(entry.get("value", 0))
        if value < threshold:
            continue
        visited.add(tid)
        result.append({"tx": tid, "value": round(value, 2)})
    result.sort(key=lambda r: r["tx"])
    return result`,
		},
		{
			name: "py_rate_window_type2",
			lang: LangPython,
			a: `def allow_request(buckets, key, now, window, limit):
    entries = buckets.get(key, [])
    fresh = []
    for ts in entries:
        if now - ts <= window:
            fresh.append(ts)
    if len(fresh) >= limit:
        buckets[key] = fresh
        return False
    fresh.append(now)
    buckets[key] = fresh
    if len(buckets) > 10000:
        for old_k in list(buckets.keys()):
            if not buckets[old_k]:
                del buckets[old_k]
    return True`,
			b: `def check_quota(state, user_id, current, span, cap):
    stamps = state.get(user_id, [])
    active = []
    for t in stamps:
        if current - t <= span:
            active.append(t)
    if len(active) >= cap:
        state[user_id] = active
        return False
    active.append(current)
    state[user_id] = active
    if len(state) > 5000:
        for k in list(state.keys()):
            if not state[k]:
                del state[k]
    return True`,
		},
		{
			name: "cs_inventory_reconcile_type2",
			lang: Language("csharp"),
			a: `public int ReconcileInventory(List<Item> expected, Dictionary<string, int> actual)
{
    int mismatches = 0;
    foreach (var item in expected)
    {
        if (item == null || string.IsNullOrEmpty(item.Sku))
        {
            continue;
        }
        int found = 0;
        if (actual.TryGetValue(item.Sku, out var count))
        {
            found = count;
        }
        if (found != item.Quantity)
        {
            mismatches++;
            actual[item.Sku] = item.Quantity;
        }
    }
    return mismatches;
}`,
			b: `public int SyncStockLevels(List<Slot> target, Dictionary<string, int> current)
{
    int diffs = 0;
    foreach (var slot in target)
    {
        if (slot == null || string.IsNullOrEmpty(slot.Code))
        {
            continue;
        }
        int have = 0;
        if (current.TryGetValue(slot.Code, out var qty))
        {
            have = qty;
        }
        if (have != slot.Desired)
        {
            diffs++;
            current[slot.Code] = slot.Desired;
        }
    }
    return diffs;
}`,
		},
		{
			name: "go_graph_bfs_type2",
			lang: LangGo,
			a: `func collectReachable(adj map[string][]string, start string, maxDepth int) []string {
	visited := map[string]bool{start: true}
	queue := []string{start}
	var out []string
	for depth := 0; depth < maxDepth && len(queue) > 0; depth++ {
		next := make([]string, 0, len(queue))
		for _, cur := range queue {
			for _, nb := range adj[cur] {
				if visited[nb] {
					continue
				}
				visited[nb] = true
				out = append(out, nb)
				next = append(next, nb)
			}
		}
		queue = next
	}
	slices.Sort(out)
	return out
}`,
			b: `func findDependents(edges map[string][]string, root string, hops int) []string {
	seen := map[string]bool{root: true}
	frontier := []string{root}
	var found []string
	for step := 0; step < hops && len(frontier) > 0; step++ {
		upcoming := make([]string, 0, len(frontier))
		for _, node := range frontier {
			for _, dst := range edges[node] {
				if seen[dst] {
					continue
				}
				seen[dst] = true
				found = append(found, dst)
				upcoming = append(upcoming, dst)
			}
		}
		frontier = upcoming
	}
	slices.Sort(found)
	return found
}`,
		},
		{
			name: "go_checksum_walk_type2",
			lang: LangGo,
			a: `func hashFiles(root string, names []string) (map[string]string, error) {
	out := make(map[string]string, len(names))
	for _, rel := range names {
		clean := filepath.Clean(rel)
		if strings.HasPrefix(clean, "..") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(root, clean))
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return nil, err
		}
		sum := sha256.Sum256(raw)
		out[clean] = hex.EncodeToString(sum[:])
	}
	return out, nil
}`,
			b: `func digestPaths(baseDir string, rels []string) (map[string]string, error) {
	hashes := make(map[string]string, len(rels))
	for _, p := range rels {
		norm := filepath.Clean(p)
		if strings.HasPrefix(norm, "..") {
			continue
		}
		data, rErr := os.ReadFile(filepath.Join(baseDir, norm))
		if rErr != nil {
			if os.IsNotExist(rErr) {
				continue
			}
			return nil, rErr
		}
		h := sha256.Sum256(data)
		hashes[norm] = hex.EncodeToString(h[:])
	}
	return hashes, nil
}`,
		},
	}

	hits := 0
	for _, cp := range pairs {
		sigA, okA := ComputeProdMinHashForLang(cp.a, cp.lang)
		sigB, okB := ComputeProdMinHashForLang(cp.b, cp.lang)
		if !okA || !okB {
			t.Logf("%s: signature skipped (okA=%v okB=%v)", cp.name, okA, okB)
			continue
		}
		sim := Jaccard(sigA, sigB)
		if sim >= 0.80 {
			hits++
		} else {
			t.Logf("%s: sim=%.2f < 0.80", cp.name, sim)
		}
	}
	recall := float64(hits) / float64(len(pairs))
	if recall < 0.90 {
		t.Fatalf("MinHash Type-2/3 recall %.1f%% (%d/%d) below 90%% gate", recall*100, hits, len(pairs))
	}
	// Sanity check: unrelated pairs from different domains MUST NOT match!
	sig0, _ := ComputeProdMinHashForLang(pairs[0].a, pairs[0].lang)
	sig2, _ := ComputeProdMinHashForLang(pairs[2].a, pairs[2].lang)
	if sim := Jaccard(sig0, sig2); sim >= 0.50 {
		t.Fatalf("unrelated functions collided at %.2f similarity", sim)
	}
}
