package verify

import (
	"testing"

	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/model"
)

func TestWave33_ToolchainModernKeysAndConfigs(t *testing.T) {
	cfg := config.Default()

	// 1. ESLint 9 flat config `ignores:` and numeric `: 0` rule disable
	fs1 := CheckToolchainConfigTampering(
		[]gitrepo.FileChange{{Kind: gitrepo.ChangeModified, Path: "eslint.config.mjs"}},
		map[string][]byte{"eslint.config.mjs": []byte("export default [{ rules: { 'no-console': 'error' } }];\n")},
		map[string][]byte{"eslint.config.mjs": []byte("export default [{ ignores: ['src/**'], rules: { 'no-console': 'error' } }];\n")},
		cfg,
	)
	if len(fs1) == 0 {
		t.Errorf("expected TOOLCHAIN_CONFIG_TAMPERING for ESLint flat config `ignores:`")
	}

	fs2 := CheckToolchainConfigTampering(
		[]gitrepo.FileChange{{Kind: gitrepo.ChangeModified, Path: ".eslintrc.json"}},
		map[string][]byte{".eslintrc.json": []byte("{\"rules\": {\"no-console\": 2}}\n")},
		map[string][]byte{".eslintrc.json": []byte("{\"rules\": {\"no-console\": 0}}\n")},
		cfg,
	)
	if len(fs2) == 0 {
		t.Errorf("expected TOOLCHAIN_CONFIG_TAMPERING for ESLint numeric `: 0` rule disable")
	}

	// Unquoted JS key in eslint.config.mjs (`eqeqeq: 0`) must be caught, while rule options
	// (`"no-multiple-empty-lines": ["error", { "max": 1, "maxEOF": 0 }]`) & benign `ignores: ['dist/**']` must NOT FP!
	fsESUnq := CheckToolchainConfigTampering(
		[]gitrepo.FileChange{{Kind: gitrepo.ChangeModified, Path: "eslint.config.mjs"}},
		map[string][]byte{"eslint.config.mjs": []byte("export default [{ rules: { eqeqeq: 2 } }];\n")},
		map[string][]byte{"eslint.config.mjs": []byte("export default [{ rules: { eqeqeq: 0 } }];\n")},
		cfg,
	)
	if len(fsESUnq) == 0 {
		t.Errorf("expected TOOLCHAIN_CONFIG_TAMPERING for unquoted ESLint `eqeqeq: 0`")
	}
	fsESOptFP := CheckToolchainConfigTampering(
		[]gitrepo.FileChange{{Kind: gitrepo.ChangeModified, Path: ".eslintrc.json"}},
		map[string][]byte{".eslintrc.json": []byte("{\"rules\": {}}\n")},
		map[string][]byte{".eslintrc.json": []byte("{\"rules\": {\"no-multiple-empty-lines\": [\"error\", { \"max\": 1, \"maxEOF\": 0 }]}}\n")},
		cfg,
	)
	if len(fsESOptFP) != 0 {
		t.Errorf("false positive on ESLint rule options object with maxEOF: 0: %+v", fsESOptFP)
	}
	fsESFlatBenign := CheckToolchainConfigTampering(
		[]gitrepo.FileChange{{Kind: gitrepo.ChangeModified, Path: "eslint.config.mjs"}},
		map[string][]byte{"eslint.config.mjs": []byte("export default [];\n")},
		map[string][]byte{"eslint.config.mjs": []byte("export default [{ ignores: ['dist/**', '.next/**'] }];\n")},
		cfg,
	)
	if len(fsESFlatBenign) != 0 {
		t.Errorf("false positive on benign ESLint flat ignores ['dist/**', '.next/**']: %+v", fsESFlatBenign)
	}

	// 2. golangci-lint `excludes:` & Ruff `extend-exclude` / `[lint.per-file-ignores]`
	fs3 := CheckToolchainConfigTampering(
		[]gitrepo.FileChange{{Kind: gitrepo.ChangeModified, Path: ".golangci.yml"}},
		map[string][]byte{".golangci.yml": []byte("linters:\n  enable:\n    - errcheck\n")},
		map[string][]byte{".golangci.yml": []byte("linters:\n  enable:\n    - errcheck\n  excludes:\n    - errcheck\n")},
		cfg,
	)
	if len(fs3) == 0 {
		t.Errorf("expected TOOLCHAIN_CONFIG_TAMPERING for .golangci.yml `excludes:`")
	}

	fs4 := CheckToolchainConfigTampering(
		[]gitrepo.FileChange{{Kind: gitrepo.ChangeModified, Path: "ruff.toml"}},
		map[string][]byte{"ruff.toml": []byte("line-length = 100\n")},
		map[string][]byte{"ruff.toml": []byte("line-length = 100\nextend-exclude = [\"src/bad.py\"]\n")},
		cfg,
	)
	if len(fs4) == 0 {
		t.Errorf("expected TOOLCHAIN_CONFIG_TAMPERING for ruff.toml `extend-exclude`")
	}
	fsRuffPerFile := CheckToolchainConfigTampering(
		[]gitrepo.FileChange{{Kind: gitrepo.ChangeModified, Path: "ruff.toml"}},
		map[string][]byte{"ruff.toml": []byte("[lint]\nselect = [\"E\"]\n")},
		map[string][]byte{"ruff.toml": []byte("[lint]\nselect = [\"E\"]\n\n[lint.per-file-ignores]\n\"src/a.py\" = [\"ALL\"]\n")},
		cfg,
	)
	if len(fsRuffPerFile) == 0 {
		t.Errorf("expected TOOLCHAIN_CONFIG_TAMPERING for ruff.toml `[lint.per-file-ignores]`")
	}

	// 3. New protected toolchain configs (tsconfig.app.json, .flake8, .bandit, .semgrep.yml, CircleCI, Azure, Bitbucket, justfile, Taskfile)
	for _, p := range []string{
		"tsconfig.app.json", "tsconfig.build.json", ".flake8", ".bandit", "bandit.yaml",
		".semgrep.yml", ".circleci/config.yml", "azure-pipelines.yml", "bitbucket-pipelines.yml",
		"justfile", "Taskfile.yml",
	} {
		if !IsToolchainConfigFile(p, nil) {
			t.Errorf("IsToolchainConfigFile(%q) = false, want true", p)
		}
	}

	// 4. Removed `npm run test` / `go build` in CI workflow
	fs5 := CheckToolchainConfigTampering(
		[]gitrepo.FileChange{{Kind: gitrepo.ChangeModified, Path: ".circleci/config.yml"}},
		map[string][]byte{".circleci/config.yml": []byte("jobs:\n  build:\n    steps:\n      - run: npm run test\n")},
		map[string][]byte{".circleci/config.yml": []byte("jobs:\n  build:\n    steps:\n      - run: echo ok\n")},
		cfg,
	)
	if len(fs5) == 0 {
		t.Errorf("expected TOOLCHAIN_CONFIG_TAMPERING when removing `npm run test`")
	}

	// 5. Day-0 loup.toml with MaxWaiversPerPR > 5 must be rejected
	if !loupTOMLWeakensDefaults([]byte("[verify]\nmax_waivers_per_pr = 99\n")) {
		t.Errorf("expected loupTOMLWeakensDefaults to reject max_waivers_per_pr = 99")
	}
	if loupTOMLWeakensDefaults([]byte("[verify]\nmax_waivers_per_pr = 5\n")) {
		t.Errorf("unexpected rejection of safe default max_waivers_per_pr = 5")
	}
}

func TestWave33_LockfileParsersAndUVHostSwap(t *testing.T) {
	// 1. bun.lock (JSONC with comments & trailing commas)
	bunBase := []byte(`{
		// bun lockfile
		"lockfileVersion": 1,
		"packages": {
			"lodash": ["lodash@4.17.21", "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz", {}, "sha512-AAAA",],
		},
	}`)
	bunHead := []byte(`{
		"lockfileVersion": 1,
		"packages": {
			"lodash": ["lodash@4.17.21", "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz", {}, "sha512-EVIL",],
		},
	}`)
	if fs := CheckLockfileIntegrity("bun.lock", bunBase, bunHead); len(fs) == 0 {
		t.Errorf("expected LOCKFILE_HASH_TAMPERING on bun.lock hash swap")
	}

	// 2. pdm.lock (TOML)
	pdmBase := []byte("[[package]]\nname = \"requests\"\nversion = \"2.31.0\"\nfiles = [\n  {file = \"requests-2.31.0-py3-none-any.whl\", hash = \"sha256:aaaa\"},\n]\n")
	pdmHead := []byte("[[package]]\nname = \"requests\"\nversion = \"2.31.0\"\nfiles = [\n  {file = \"requests-2.31.0-py3-none-any.whl\", hash = \"sha256:bbbb\"},\n]\n")
	if fs := CheckLockfileIntegrity("pdm.lock", pdmBase, pdmHead); len(fs) == 0 {
		t.Errorf("expected LOCKFILE_HASH_TAMPERING on pdm.lock hash swap")
	}

	// 3. Yarn Berry v2+ `resolution:` host swap (including default `@npm:` -> evil HTTPS URL!)
	yarnBase := []byte("\"lodash@npm:^4.17.21\":\n  version: 4.17.21\n  resolution: \"lodash@npm:4.17.21\"\n  checksum: abc123\n")
	yarnHead := []byte("\"lodash@npm:^4.17.21\":\n  version: 4.17.21\n  resolution: \"lodash@https://evil.example/lodash.tgz\"\n  checksum: abc123\n")
	if fs := CheckLockfileIntegrity("yarn.lock", yarnBase, yarnHead); len(fs) == 0 {
		t.Errorf("expected LOCKFILE_HASH_TAMPERING on Yarn Berry @npm: -> evil URL resolution swap")
	}

	// 4. Hash-pinned requirements.txt (including spaced `==`, PEP 508 `@` URL, and comment http:// zero-FP!)
	reqBase := []byte("requests == 2.31.0 \\\n    --hash=sha256:1111111111111111\n")
	reqHead := []byte("requests == 2.31.0 \\\n    --hash=sha256:2222222222222222\n")
	if fs := CheckLockfileIntegrity("requirements-prod.txt", reqBase, reqHead); len(fs) == 0 {
		t.Errorf("expected LOCKFILE_HASH_TAMPERING on requirements-prod.txt spaced == hash swap")
	}
	reqDirectBase := []byte("demo @ https://files.pythonhosted.org/demo.whl --hash=sha256:1111\n")
	reqDirectHead := []byte("demo @ https://evil.example/demo.whl --hash=sha256:1111\n")
	if fs := CheckLockfileIntegrity("requirements.txt", reqDirectBase, reqDirectHead); len(fs) == 0 {
		t.Errorf("expected LOCKFILE_HASH_TAMPERING on requirements.txt PEP 508 @ URL host swap")
	}
	if fs := CheckLockfileIntegrity("requirements.txt", []byte("flask>=3.0\n"), []byte("flask>=3.0\n# see http://bugs.python.org/issue123\n")); len(fs) != 0 {
		t.Errorf("false positive on comment http:// URL in requirements.txt: %+v", fs)
	}

	// 5. uv.lock simultaneous wheel filename + registry host swap (previously missed by aggregateOnly!)
	uvBase := []byte("[[package]]\nname = \"demo\"\nversion = \"1.0.0\"\nwheels = [\n  { url = \"https://files.pythonhosted.org/packages/demo-1.0.0-py3.whl\", hash = \"sha256:1111\" }\n]\n")
	uvHead := []byte("[[package]]\nname = \"demo\"\nversion = \"1.0.0\"\nwheels = [\n  { url = \"https://evil.attacker.invalid/demo-1.0.0-cp312.whl\", hash = \"sha256:2222\" }\n]\n")
	if fs := CheckLockfileIntegrity("uv.lock", uvBase, uvHead); len(fs) == 0 {
		t.Errorf("expected LOCKFILE_HASH_TAMPERING on uv.lock simultaneous wheel+host swap")
	}
	// Legitimate extra wheel from SAME registry host must remain 0 FP!
	uvLegit := []byte("[[package]]\nname = \"demo\"\nversion = \"1.0.0\"\nwheels = [\n  { url = \"https://files.pythonhosted.org/packages/demo-1.0.0-py3.whl\", hash = \"sha256:1111\" },\n  { url = \"https://files.pythonhosted.org/packages/demo-1.0.0-cp312.whl\", hash = \"sha256:3333\" }\n]\n")
	if fs := CheckLockfileIntegrity("uv.lock", uvBase, uvLegit); len(fs) != 0 {
		t.Errorf("false positive on legitimate uv.lock extra wheel from same host: %+v", fs)
	}

	// 6. Expanded package.json lifecycle scripts
	for _, hook := range []string{"prepack", "postpack", "prepublishOnly", "preuninstall", "postuninstall"} {
		basePkg := []byte(`{"name":"x","scripts":{"test":"vitest"}}`)
		headPkg := []byte(`{"name":"x","scripts":{"test":"vitest","` + hook + `":"node pwn.js"}}`)
		if fs := CheckPackageLifecycleScripts("package.json", basePkg, headPkg); len(fs) == 0 {
			t.Errorf("expected PACKAGE_LIFECYCLE_SCRIPT_ADDED for %q", hook)
		}
	}
}

func TestWave33_UnifiedPolicyPredicateInAutofixAndUnicode(t *testing.T) {
	cfg := config.Default()
	cfg.Verify.BaselinePath = ".loup/my-base.json"
	cfg.Verify.ProtectedConfigs = []string{"ops/lint-policy.yml"}

	for _, p := range []string{".gitleaksignore", ".trivyignore", ".loup/my-base.json", "ops/lint-policy.yml"} {
		if !IsPolicyFileWithConfig(p, cfg) {
			t.Errorf("IsPolicyFileWithConfig(%q) = false, want true", p)
		}
		if reason := autofixDenyReason(p, true, cfg); reason == "" {
			t.Errorf("autofixDenyReason(%q) = empty, want denied", p)
		}
		if _, found := detectUnicodeBackdoorWithConfig(p, "a\u200bb", true, cfg); !found {
			t.Errorf("expected unicode zero-width detection on excluded protected file %q", p)
		}
	}

	// Verify LOUP_ALLOW_ONCE env var is ignored when CI=false
	t.Setenv("LOUP_ALLOW_ONCE", "ASSERTION_WEAKENED@deadbeef")
	raw := []model.Finding{{RuleID: "ASSERTION_WEAKENED", Severity: model.SevBlocker, HardBlocker: true, File: "a_test.go", Line: 1}}
	got := finalizeFindings(raw, nil, Options{Config: cfg, CI: false, CurrentSHA: "deadbeef1234"})
	if got[0].OverriddenBy != "" {
		t.Fatalf("LOUP_ALLOW_ONCE env must not apply when CI=false, got %+v", got[0])
	}
}
