package verify

import (
	"strings"
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/model"
)

func TestWave24_SinkWeightedSilentFallback(t *testing.T) {
	// 1. Critical DB write swallow (`return None` on `state_store.set_kv` / `db.execute`) MUST be caught!
	pyBad := `def save_state(state_store, k, v):
    try:
        state_store.set_kv(k, v)
    except Exception:
        return None
`
	added := map[int]string{1: "def save_state", 2: "try:", 3: "state_store.set_kv(k, v)", 4: "except Exception:", 5: "return None"}
	fs := checkSilentFallbacksWithContext("src/state.py", "", pyBad, added, nil, nil)
	if len(fs) != 1 || fs[0].RuleID != "SILENT_ERROR_FALLBACK" || fs[0].Severity != model.SevAdvisory {
		t.Fatalf("expected 1 Advisory SILENT_ERROR_FALLBACK on write-sink fallback return, got %+v", fs)
	}

	// 2. Non-write telemetry / JSON parse / 2-word rationale / optional import MUST be exempt!
	pySafe := `def load_optional(raw):
    try:
        import uvloop
    except Exception:
        pass
    try:
        data = json.loads(raw)
        cache.set("k", data)
    except Exception:
        pass
    try:
        do_other()
    except Exception:  # best effort
        pass
`
	addedSafe := map[int]string{}
	for i, ln := range strings.Split(pySafe, "\n") {
		addedSafe[i+1] = ln
	}
	if safeFs := checkSilentFallbacksWithContext("src/safe.py", "", pySafe, addedSafe, nil, nil); len(safeFs) != 0 {
		t.Fatalf("expected 0 findings on optional import / json.loads+cache / 2-word rationale, got %+v", safeFs)
	}

	// 3. Go blank-identifier discard `_ = tx.Commit()` MUST be caught, while `_ = cache.Save()` & `_ = tx.Rollback()` MUST NOT!
	goSrc := `package billing
func Save(tx Tx, cache Cache) {
	_ = tx.Commit()
	_ = tx.Rollback()
	_ = cache.Save()
}
`
	addedGo := map[int]string{3: "\t_ = tx.Commit()", 4: "\t_ = tx.Rollback()", 5: "\t_ = cache.Save()"}
	goFs := checkSilentFallbacksWithContext("internal/billing/save.go", "", goSrc, addedGo, nil, nil)
	if len(goFs) != 1 || goFs[0].Line != 3 {
		t.Fatalf("expected exactly 1 SILENT_ERROR_FALLBACK on `_ = tx.Commit()` (line 3), got %+v", goFs)
	}

	// 4. Reviewer 24 B1 + I1 + I2 regressions:
	//    - Unicode `'İ'` / trailing space in isCriticalWriteSinkName MUST NOT panic
	//    - `contextlib.suppress(IntegrityException)` MUST NOT trigger (only broad Exception/BaseException)
	//    - `try: cache.close(); x = f(charge_card())` MUST NOT be excused as best-effort cleanup
	if isCriticalWriteSinkName("db.İnsertRow ") {
		t.Fatalf("unexpected match on non-ASCII verb")
	}
	if !isCriticalWriteSinkName("  db.insertRow  ") {
		t.Fatalf("expected trimmed camelCase db.insertRow to match critical write sink")
	}
	pySpecificSuppress := "import contextlib\ndef save(db):\n    with contextlib.suppress(IntegrityException):\n        db.execute('INSERT')\n"
	addedSup := map[int]string{3: "with contextlib.suppress(IntegrityException):"}
	if supFs := checkSilentFallbacksWithContext("src/sup.py", "", pySpecificSuppress, addedSup, nil, nil); len(supFs) != 0 {
		t.Fatalf("expected 0 findings on contextlib.suppress(IntegrityException), got %+v", supFs)
	}
}

func TestWave24_PythonAsyncHazards(t *testing.T) {
	pySrc := `import asyncio, time, requests

def sync_ok():
    time.sleep(1)

async def handle_webhook(executor):
    time.sleep(2)
    requests.post("https://example.com")
    await asyncio.to_thread(time.sleep, 1)
    executor.submit(lambda: requests.get("https://example.com"))
    try:
        await asyncio.sleep(0.1)
    except BaseException:
        log_err()
    try:
        await asyncio.sleep(0.1)
    except asyncio.CancelledError:
        raise
    except BaseException:
        log_err()
    try:
        await asyncio.sleep(0.1)
    except MyBaseException:
        log_err()
    try:
        await asyncio.sleep(0.1)
    except (asyncio.CancelledError, BaseException):
        log_err()
`
	added := map[int]string{}
	for i, ln := range strings.Split(pySrc, "\n") {
		added[i+1] = ln
	}
	fs := checkPyAsyncHazards("src/bot.py", pySrc, added, nil)
	blocking, cancelled := 0, 0
	for _, f := range fs {
		switch f.RuleID {
		case "ASYNC_BLOCKING_IO":
			blocking++
			if f.Line == 4 || f.Line == 9 || f.Line == 10 {
				t.Fatalf("unexpected ASYNC_BLOCKING_IO on sync fn (L4), to_thread (L9), or lambda (L10): %+v", f)
			}
		case "ASYNC_CANCELLED_SWALLOWED":
			cancelled++
			if f.Line != 13 && f.Line != 27 {
				t.Fatalf("expected ASYNC_CANCELLED_SWALLOWED only on L13 and L27 (not L19 or MyBaseException L23), got %+v", f)
			}
		}
	}
	if blocking != 2 || cancelled != 2 {
		t.Fatalf("expected 2 ASYNC_BLOCKING_IO + 2 ASYNC_CANCELLED_SWALLOWED, got blocking=%d cancelled=%d (%+v)", blocking, cancelled, fs)
	}
}

func TestWave24_SignatureDriftVsTestMock(t *testing.T) {
	p := astcore.NewParser()
	baseProd := "def fetch_news(url, timeout):\n    return url\n"
	headProd := "def fetch_news(url, timeout, fallback_counter):\n    return url\n"
	testSrc := `import news
def test_news(monkeypatch):
    def fake(url, /, *, timeout=1):
        return []
    monkeypatch.setattr(news, "fetch_news", lambda url, timeout: [])
    monkeypatch.setattr(news, "fetch_news", lambda *args, **kwargs: [])
    monkeypatch.setattr(news, "fetch_news", fake)

def test_other(monkeypatch):
    def fake(*args, **kwargs):
        return []
    monkeypatch.setattr(news, "fetch_news", fake)
`
	bp, _ := p.ParseFile("src/news.py", []byte(baseProd))
	hp, _ := p.ParseFile("src/news.py", []byte(headProd))
	tf, _ := p.ParseFile("tests/test_news.py", []byte(testSrc))

	fs := CheckSignatureDriftVsTestMocks(
		"",
		[]FilePair{{Path: "src/news.py", Base: bp, Head: hp}, {Path: "tests/test_news.py", Head: tf}},
		[]*astcore.FileFacts{hp, tf},
		map[string][]byte{"tests/test_news.py": []byte(testSrc)},
	)
	if len(fs) != 2 || fs[0].Line != 5 || fs[1].Line != 7 {
		t.Fatalf("expected 2 SIGNATURE_DRIFT_VS_TEST_MOCK on L5 (lambda) and L7 (bare-* non-variadic fake), skipping L6 (*args) and L12 (scoped variadic fake), got %+v", fs)
	}

	// Cross-class FP guard: OrderService.send MUST NOT flag unrelated mailer.send!
	baseOrder := "class OrderService:\n    def send(self, order_id):\n        return order_id\n"
	headOrder := "class OrderService:\n    def send(self, order_id, priority):\n        return order_id\n"
	unrelatedTest := "def test_mail(monkeypatch):\n    monkeypatch.setattr(mailer, \"send\", lambda msg: True)\n"
	bo, _ := p.ParseFile("src/orders.py", []byte(baseOrder))
	ho, _ := p.ParseFile("src/orders.py", []byte(headOrder))
	mt, _ := p.ParseFile("tests/test_mailer.py", []byte(unrelatedTest))
	if fpFs := CheckSignatureDriftVsTestMocks(
		"",
		[]FilePair{{Path: "src/orders.py", Base: bo, Head: ho}},
		[]*astcore.FileFacts{ho, mt},
		map[string][]byte{"tests/test_mailer.py": []byte(unrelatedTest)},
	); len(fpFs) != 0 {
		t.Fatalf("expected 0 cross-class FPs on mailer.send when OrderService.send changed, got %+v", fpFs)
	}
}
