package analytics

import (
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
)

func TestWave3B_CloneDetectionLOCRatioGuardAndZeroFPLookupTables(t *testing.T) {
	p := astcore.NewParser()

	// 1. Lookup-table FP pair from Loup codebase MUST NOT appear in TopClonePairs or ASTCloneRatio!
	fSeam, err := p.ParseFile("internal/astcore/go_parser.go", []byte(`package astcore
import "strings"
func isIdiomaticGoTestSeamVar(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "now", "timenow", "nowfunc", "clocknow", "clock",
		"timesleep", "sleepfunc", "timeafter", "afterfunc",
		"execcommand", "execcommandcontext", "execlookpath", "lookpath",
		"osexit", "exitfunc", "osgetenv", "osreadfile", "oswritefile":
		return true
	}
	return false
}
`))
	if err != nil {
		t.Fatal(err)
	}
	fSlug, err := p.ParseFile("internal/verify/slop_design_drift.go", []byte(`package verify
import "strings"
func isStandardShadcnColorSlug(slug string) bool {
	switch strings.ToLower(strings.TrimSpace(slug)) {
	case "background", "foreground",
		"card", "card-foreground",
		"popover", "popover-foreground",
		"primary", "primary-foreground",
		"secondary", "secondary-foreground",
		"muted", "muted-foreground",
		"border", "input", "ring":
		return true
	}
	return false
}
`))
	if err != nil {
		t.Fatal(err)
	}
	ent, err := ComputeStructuralEntropy(t.Context(), "", []*astcore.FileFacts{fSeam, fSlug}, nil, DefaultCoChangeOptions())
	if err != nil {
		t.Fatal(err)
	}
	if ent.ClonedFunctions != 0 || len(ent.TopClonePairs) != 0 || ent.ASTCloneRatio != 0 {
		t.Fatalf("expected 0 clones on lookup-table pair, got cloned=%d ratio=%.2f pairs=%v", ent.ClonedFunctions, ent.ASTCloneRatio, ent.TopClonePairs)
	}

	// 2. LOC-ratio guard (>= 0.60) in countClonedFunctionsLSH:
	//    12 LOC vs 30 LOC (ratio 0.40) MUST NOT pair even with identical MinHash!
	//    18 LOC vs 22 LOC (ratio 0.82) MUST pair!
	var sameSig astcore.MinHashSig
	for i := range sameSig {
		sameSig[i] = uint32(i + 1)
	}
	cntReject, pairsReject := countClonedFunctionsLSH([]lshFuncEntry{
		{file: "a.go", name: "ShortFn", loc: 12, sig: sameSig},
		{file: "b.go", name: "LongFn", loc: 30, sig: sameSig},
	})
	if cntReject != 0 || len(pairsReject) != 0 {
		t.Fatalf("LOC-ratio guard failed: 12 LOC vs 30 LOC (0.40 < 0.60) paired as clone: cnt=%d pairs=%v", cntReject, pairsReject)
	}

	cntAccept, pairsAccept := countClonedFunctionsLSH([]lshFuncEntry{
		{file: "a.go", name: "CloneA", loc: 12, sig: sameSig},
		{file: "b.go", name: "CloneB", loc: 20, sig: sameSig}, // exact 0.60 boundary -> accept!
	})
	if cntAccept != 2 || len(pairsAccept) != 1 {
		t.Fatalf("expected 12 LOC vs 20 LOC (exact 0.60 boundary) to pair as clone, got cnt=%d pairs=%v", cntAccept, pairsAccept)
	}

	cntRejectEdge, _ := countClonedFunctionsLSH([]lshFuncEntry{
		{file: "a.go", name: "CloneA", loc: 11, sig: sameSig},
		{file: "b.go", name: "CloneB", loc: 20, sig: sameSig}, // 0.55 < 0.60 -> reject!
	})
	if cntRejectEdge != 0 {
		t.Fatalf("expected 11 LOC vs 20 LOC (0.55 < 0.60) to be rejected, got cnt=%d", cntRejectEdge)
	}

	// Mixed 3-member group (10, 15, 30): 10 & 15 pair (0.67 >= 0.60), 30 has ratio 0.50 with 15 -> cloned == 2 (NOT 3)!
	cntMixed, _ := countClonedFunctionsLSH([]lshFuncEntry{
		{file: "a.go", name: "F10", loc: 10, sig: sameSig},
		{file: "b.go", name: "F15", loc: 15, sig: sameSig},
		{file: "c.go", name: "F30", loc: 30, sig: sameSig},
	})
	if cntMixed != 2 {
		t.Fatalf("expected mixed LOC group (10, 15, 30) to mark only 2 cloned (not 3), got %d", cntMixed)
	}

	// End-to-end Go ParseFile test with method receivers & renamed params (verifies go_parser.go passes full declSpan!)
	goA, err := p.ParseFile("svc/order_fetch.go", []byte(`package svc
import (
	"context"
	"fmt"
	"io"
	"net/http"
	"time"
)
func (s *OrderSvc) FetchOrder(ctx context.Context, client *http.Client, url string) ([]byte, error) {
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
}
`))
	if err != nil {
		t.Fatal(err)
	}
	goB, err := p.ParseFile("svc/invoice_fetch.go", []byte(`package svc
import (
	"context"
	"fmt"
	"io"
	"net/http"
	"time"
)
func (i *InvoiceSvc) LoadInvoice(c context.Context, hc *http.Client, endpoint string) ([]byte, error) {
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
}
`))
	if err != nil {
		t.Fatal(err)
	}
	entGo, err := ComputeStructuralEntropy(t.Context(), "", []*astcore.FileFacts{goA, goB}, nil, DefaultCoChangeOptions())
	if err != nil {
		t.Fatal(err)
	}
	if entGo.ClonedFunctions != 2 || len(entGo.TopClonePairs) != 1 {
		t.Fatalf("expected E2E Go receiver methods to detect Type-2 clone (2 cloned, 1 pair), got cloned=%d pairs=%v", entGo.ClonedFunctions, entGo.TopClonePairs)
	}
}
