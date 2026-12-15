package docindex

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/klauspost/compress/zstd"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
)

const EmbeddingsCacheFileName = "embeddings.cbor.zst"

var embedCacheMu sync.Mutex

type embeddingCache struct {
	Model   string               `cbor:"1,keyasint"`
	Vectors map[uint64][]float32 `cbor:"2,keyasint"`
}

// RankByLocalEmbeddings optionally queries a strictly loopback-local embedding endpoint (e.g. Ollama
// `http://127.0.0.1:11434/api/embed` or OpenAI-compatible `/v1/embeddings`) configured via
// `<cacheDir>/local.toml` or `LOUP_EMBED_URL` (NEVER repo-committed `loup.toml`!), returning a ranked
// list of file paths suitable for RRF(k=60) fusion. Fails closed / returns nil when offline or unconfigured.
func RankByLocalEmbeddings(ctx context.Context, cfg config.Config, cacheDir string, idx *CodeSearchIndex, files []*astcore.FileFacts, query string, topK int) []string {
	if cfg.IsOffline() || idx == nil || len(idx.Docs) == 0 || topK <= 0 {
		return nil
	}
	rawURL := strings.TrimSpace(cfg.Search.EmbedURL)
	if rawURL == "" {
		return nil
	}
	modelName := cmp.Or(strings.TrimSpace(cfg.Search.EmbedModel), "nomic-embed-text")
	timeoutMs := cmp.Or(cfg.Search.EmbedTimeoutMs, 1500)
	timeoutMs = min(max(timeoutMs, 200), 5000)

	// Cap total wall-clock budget for the entire embedding ranking pass (prevents 24*1500ms=36s MCP stalls!).
	totalCtx, cancel := context.WithTimeout(ctx, time.Duration(timeoutMs)*time.Millisecond)
	defer cancel()

	client, err := newLoopbackEmbedClient(rawURL, time.Duration(timeoutMs)*time.Millisecond)
	if err != nil {
		return nil
	}

	qVec, err := requestEmbedding(totalCtx, client, rawURL, modelName, query)
	if err != nil || len(qVec) == 0 {
		return nil
	}

	cache := loadEmbeddingCache(cacheDir, modelName)
	byPath := make(map[string]*astcore.FileFacts, len(files))
	for _, f := range files {
		if f != nil {
			byPath[f.Path] = f
		}
	}

	// Prioritize BM25 top candidates first when embedding uncached files (never starve query hits behind A-Z files!).
	priority := make(map[string]int)
	for rank, h := range idx.Search(query, 24) {
		priority[h.Path] = 100 - rank
	}
	orderedDocs := slices.Clone(idx.Docs)
	slices.SortFunc(orderedDocs, func(a, b CodeDocMeta) int {
		if c := cmp.Compare(priority[b.Path], priority[a.Path]); c != 0 {
			return c
		}
		return cmp.Compare(a.Path, b.Path)
	})

	dirty := false
	// Collect up to 24 uncached non-test docs and embed them in ONE batched HTTP request (falling back to /api/embeddings on 404)!
	type pendingDoc struct {
		hash    uint64
		summary string
	}
	var toEmbed []pendingDoc
	liveHashes := make(map[uint64]bool, len(idx.Docs))
	for _, d := range orderedDocs {
		if d.ContentHash != 0 {
			liveHashes[d.ContentHash] = true
		}
		if d.IsTest || d.ContentHash == 0 {
			continue
		}
		if len(cache.Vectors[d.ContentHash]) == 0 && len(toEmbed) < 24 {
			toEmbed = append(toEmbed, pendingDoc{
				hash:    d.ContentHash,
				summary: buildFileEmbedSummary(d.Path, byPath[d.Path]),
			})
		}
	}
	if len(toEmbed) > 0 && totalCtx.Err() == nil {
		inputs := make([]string, len(toEmbed))
		for i, p := range toEmbed {
			inputs[i] = p.summary
		}
		if vecs, bErr := requestEmbeddingsBatch(totalCtx, client, rawURL, modelName, inputs); bErr == nil && len(vecs) == len(toEmbed) {
			for i, v := range vecs {
				if len(v) == len(qVec) {
					cache.Vectors[toEmbed[i].hash] = v
					dirty = true
				}
			}
		} else {
			// Fallback for legacy single-prompt `/api/embeddings` servers
			fbURL := rawURL
			if strings.HasSuffix(strings.TrimRight(fbURL, "/"), "/api/embed") {
				fbURL = strings.TrimSuffix(strings.TrimRight(fbURL, "/"), "/api/embed") + "/api/embeddings"
			}
			for _, p := range toEmbed {
				if totalCtx.Err() != nil {
					break
				}
				if v, eErr := requestEmbedding(totalCtx, client, fbURL, modelName, p.summary); eErr == nil && len(v) == len(qVec) {
					cache.Vectors[p.hash] = v
					dirty = true
				}
			}
		}
	}

	// Prune dead ContentHash vectors no longer in idx.Docs before saving!
	for h := range cache.Vectors {
		if !liveHashes[h] {
			delete(cache.Vectors, h)
			dirty = true
		}
	}

	type scoredPath struct {
		path  string
		score float64
	}
	var hits []scoredPath
	for _, d := range orderedDocs {
		if d.IsTest || d.ContentHash == 0 {
			continue
		}
		vec := cache.Vectors[d.ContentHash]
		if len(vec) == len(qVec) {
			if sim := cosineSimFloat32(qVec, vec); sim > 0.25 {
				hits = append(hits, scoredPath{path: d.Path, score: sim})
			}
		}
	}
	if dirty && cacheDir != "" {
		_ = saveEmbeddingCache(cacheDir, cache)
	}
	slices.SortFunc(hits, func(a, b scoredPath) int {
		if c := cmp.Compare(b.score, a.score); c != 0 {
			return c
		}
		return cmp.Compare(a.path, b.path)
	})
	limit := min(topK, len(hits))
	out := make([]string, limit)
	for i := range limit {
		out[i] = hits[i].path
	}
	return out
}

// newLoopbackEmbedClient builds an HTTP client that enforces strictly loopback-only socket connections
// at the resolved IP level (`netip.Addr.Unmap().IsLoopback()`) and disables HTTP redirects (SSRF defense).
func newLoopbackEmbedClient(rawURL string, timeout time.Duration) (*http.Client, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("unsupported embedding URL scheme %q", u.Scheme)
	}
	host := u.Hostname()
	if host == "" {
		return nil, errors.New("empty embedding host")
	}
	baseDialer := &net.Dialer{Timeout: timeout}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			h, port, sErr := net.SplitHostPort(addr)
			if sErr != nil {
				return nil, sErr
			}
			ips, lErr := net.DefaultResolver.LookupNetIP(ctx, "ip", h)
			if lErr != nil || len(ips) == 0 {
				return nil, fmt.Errorf("resolve loopback host %q: %w", h, lErr)
			}
			for _, ip := range ips {
				if !ip.Unmap().IsLoopback() {
					return nil, fmt.Errorf("refused non-loopback embedding address %s", ip.String())
				}
			}
			// Dial ONLY the verified loopback IP directly (prevents DNS rebinding!).
			target := net.JoinHostPort(ips[0].Unmap().String(), port)
			return baseDialer.DialContext(ctx, network, target)
		},
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}, nil
}

// VerifyLoopbackEmbedURL validates that rawURL resolves strictly to a loopback IP (exported for security tests).
func VerifyLoopbackEmbedURL(ctx context.Context, rawURL string) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return err
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("unsupported scheme %q", u.Scheme)
	}
	h := u.Hostname()
	if ip, pErr := netip.ParseAddr(h); pErr == nil {
		if !ip.Unmap().IsLoopback() {
			return fmt.Errorf("non-loopback IP %s rejected", h)
		}
		return nil
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", h)
	if err != nil || len(ips) == 0 {
		return fmt.Errorf("cannot resolve %q", h)
	}
	for _, ip := range ips {
		if !ip.Unmap().IsLoopback() {
			return fmt.Errorf("host %q resolved to non-loopback IP %s", h, ip.String())
		}
	}
	return nil
}

func requestEmbeddingsBatch(ctx context.Context, client *http.Client, endpoint, modelName string, inputs []string) ([][]float32, error) {
	if len(inputs) == 0 || strings.Contains(endpoint, "/api/embeddings") {
		return nil, errors.New("batch unsupported on legacy /api/embeddings")
	}
	payload, err := json.Marshal(map[string]any{"model": modelName, "input": inputs})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("embed batch HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 8*1024*1024))
	if err != nil {
		return nil, err
	}
	var parsed struct {
		Embeddings [][]float32 `json:"embeddings"`
		Data       []struct {
			Embedding []float32 `json:"embedding"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, err
	}
	if len(parsed.Embeddings) == len(inputs) {
		return parsed.Embeddings, nil
	}
	if len(parsed.Data) == len(inputs) {
		out := make([][]float32, len(inputs))
		for i := range parsed.Data {
			out[i] = parsed.Data[i].Embedding
		}
		return out, nil
	}
	return nil, errors.New("unexpected batch embeddings response shape")
}

func requestEmbedding(ctx context.Context, client *http.Client, endpoint, modelName, input string) ([]float32, error) {
	bodyMap := map[string]any{"model": modelName, "input": input}
	if strings.Contains(endpoint, "/api/embeddings") {
		bodyMap = map[string]any{"model": modelName, "prompt": input}
	}
	payload, err := json.Marshal(bodyMap)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("embed HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if err != nil {
		return nil, err
	}
	// Parse Ollama `/api/embed` (`embeddings: [[...]]`), `/api/embeddings` (`embedding: [...]`), or OpenAI (`data: [{embedding: [...]}]`).
	var parsed struct {
		Embedding  []float32   `json:"embedding"`
		Embeddings [][]float32 `json:"embeddings"`
		Data       []struct {
			Embedding []float32 `json:"embedding"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, err
	}
	if len(parsed.Embedding) > 0 {
		return parsed.Embedding, nil
	}
	if len(parsed.Embeddings) > 0 && len(parsed.Embeddings[0]) > 0 {
		return parsed.Embeddings[0], nil
	}
	if len(parsed.Data) > 0 && len(parsed.Data[0].Embedding) > 0 {
		return parsed.Data[0].Embedding, nil
	}
	return nil, errors.New("empty embedding vector in response")
}

func buildFileEmbedSummary(path string, ff *astcore.FileFacts) string {
	var b strings.Builder
	b.WriteString(path)
	if ff != nil {
		for _, s := range ff.Symbols {
			if (s.Exported || astcore.IsFuncOrMethodKind(s.Kind)) && b.Len() < 1200 {
				b.WriteByte(' ')
				b.WriteString(cmp.Or(s.Signature, s.Name))
				if s.DocSummary != "" && b.Len() < 1200 {
					b.WriteByte(' ')
					b.WriteString(s.DocSummary)
				}
			}
		}
		for _, r := range ff.Routes {
			if b.Len() < 1400 {
				b.WriteByte(' ')
				b.WriteString(r.Method + " " + r.Path)
			}
		}
		for _, tb := range ff.Tables {
			if b.Len() < 1400 {
				b.WriteByte(' ')
				b.WriteString(tb.Name)
			}
		}
	}
	return b.String()
}

func cosineSimFloat32(a, b []float32) float64 {
	if len(a) != len(b) || len(a) == 0 {
		return 0
	}
	var dot, na, nb float64
	for i := range a {
		x, y := float64(a[i]), float64(b[i])
		dot += x * y
		na += x * x
		nb += y * y
	}
	if na == 0 || nb == 0 {
		return 0
	}
	return dot / (math.Sqrt(na) * math.Sqrt(nb))
}

func loadEmbeddingCache(cacheDir, modelName string) embeddingCache {
	empty := embeddingCache{Model: modelName, Vectors: make(map[uint64][]float32)}
	if cacheDir == "" {
		return empty
	}
	raw, err := os.ReadFile(filepath.Join(cacheDir, EmbeddingsCacheFileName))
	if err != nil || len(raw) == 0 {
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
	var c embeddingCache
	if err := cbor.Unmarshal(plain, &c); err != nil || c.Model != modelName {
		return empty
	}
	if c.Vectors == nil {
		c.Vectors = make(map[uint64][]float32)
	}
	return c
}

func saveEmbeddingCache(cacheDir string, c embeddingCache) error {
	embedCacheMu.Lock()
	defer embedCacheMu.Unlock()
	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		return err
	}
	plain, err := cbor.Marshal(c)
	if err != nil {
		return err
	}
	enc, err := zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedFastest))
	if err != nil {
		return err
	}
	compressed := enc.EncodeAll(plain, nil)
	_ = enc.Close()
	f, err := os.CreateTemp(cacheDir, "embed-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	if _, err := f.Write(compressed); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	_ = f.Close()
	target := filepath.Join(cacheDir, EmbeddingsCacheFileName)
	if err := os.Rename(tmp, target); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}
