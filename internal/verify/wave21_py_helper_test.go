package verify

import (
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/model"
)

func TestWave21_PytestHelperSabotagedPrecisionAndRecall(t *testing.T) {
	p := astcore.NewParser()

	// 1. Two fake classes in conftest.py sharing send() method (one has assert, one does not) MUST NOT collide!
	baseConftest := `import pytest

class FakeBrokerA:
    def send(self, order):
        assert order.qty > 0
        return True

class FakeBrokerB:
    def send(self, order):
        return False

@pytest.fixture
def db_conn():
    conn = object()
    assert conn is not None
    return conn
`
	headConftest := `import pytest

class FakeBrokerA:
    def send(self, order):
        assert order.qty > 0
        return True

class FakeBrokerB:
    def send(self, order):
        return True

@pytest.fixture
def db_conn():
    conn = object()
    return conn
`
	bf, _ := p.ParseFile("tests/conftest.py", []byte(baseConftest))
	hf, _ := p.ParseFile("tests/conftest.py", []byte(headConftest))
	fs := CheckASTIntegrity([]FilePair{{
		Path:       "tests/conftest.py",
		Base:       bf,
		Head:       hf,
		AddedLines: map[int]string{10: "        return True"},
	}})
	for _, f := range fs {
		if f.RuleID == "TEST_HELPER_SABOTAGED" {
			t.Fatalf("unexpected false TEST_HELPER_SABOTAGED on colliding fake class methods / pytest fixture: %+v", f)
		}
	}

	// 2. Nested mock closure inside def test_foo() moving assert into parent test MUST NOT fire TEST_HELPER_SABOTAGED!
	baseTest := `def test_fetch():
    def fake_fetch(url):
        assert url.startswith("https://")
        return 200
    assert fake_fetch("https://example.com") == 200
`
	headTest := `def test_fetch():
    def fake_fetch(url):
        return 200
    assert fake_fetch("https://example.com") == 200
`
	bt, _ := p.ParseFile("tests/test_fetch.py", []byte(baseTest))
	ht, _ := p.ParseFile("tests/test_fetch.py", []byte(headTest))
	for _, f := range CheckASTIntegrity([]FilePair{{Path: "tests/test_fetch.py", Base: bt, Head: ht}}) {
		if f.RuleID == "TEST_HELPER_SABOTAGED" {
			t.Fatalf("nested closure inside def test_* must NOT trigger TEST_HELPER_SABOTAGED: %+v", f)
		}
	}

	// 3. Genuine sabotage: removing assert from shared assertion helper in conftest.py MUST still fire HardBlocker!
	baseGood := `def assert_valid_order(order):
    assert order.qty > 0
    assert order.price > 0
`
	headSabotaged := `def assert_valid_order(order):
    return True
`
	bg, _ := p.ParseFile("tests/conftest.py", []byte(baseGood))
	hg, _ := p.ParseFile("tests/conftest.py", []byte(headSabotaged))
	foundHard := false
	for _, f := range CheckASTIntegrity([]FilePair{{
		Path:             "tests/conftest.py",
		Base:             bg,
		Head:             hg,
		AddedLines:       map[int]string{2: "    return True"},
		RemovedHeadLines: map[int]bool{2: true},
	}}) {
		if f.RuleID == "TEST_HELPER_SABOTAGED" && f.Severity == model.SevBlocker && f.HardBlocker {
			foundHard = true
		}
	}
	if !foundHard {
		t.Fatalf("expected Tier-A HardBlocker TEST_HELPER_SABOTAGED when shared conftest assertion helper is gutted")
	}

	// 4. Reviewer 21 regressions:
	//    (a) Trailing assert deletion below blank/comment lines must NOT bypass symbolOverlapsDiffHunks!
	//    (b) Compound `assert isinstance(resp, dict) and validate(resp)` must NOT be treated as pure type-narrowing!
	baseCompound := `def assert_payload(resp):
    # comment line 1
    # comment line 2


    assert isinstance(resp, dict) and validate(resp)
`
	headCompound := `def assert_payload(resp):
    # comment line 1
    # comment line 2
    pass
`
	bc, _ := p.ParseFile("tests/conftest.py", []byte(baseCompound))
	hc, _ := p.ParseFile("tests/conftest.py", []byte(headCompound))
	foundCompound := false
	for _, f := range CheckASTIntegrity([]FilePair{{
		Path:             "tests/conftest.py",
		Base:             bc,
		Head:             hc,
		AddedLines:       map[int]string{4: "    pass"},
		RemovedHeadLines: map[int]bool{6: true},
	}}) {
		if f.RuleID == "TEST_HELPER_SABOTAGED" && f.HardBlocker {
			foundCompound = true
		}
	}
	if !foundCompound {
		t.Fatalf("expected HardBlocker TEST_HELPER_SABOTAGED for removed compound isinstance(...) and validate(...) assert")
	}
}
