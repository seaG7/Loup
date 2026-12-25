package hooks

import (
	"runtime"
	"testing"
)

func TestWave1D_PowerShellAutoWrapAllowAndSecurityRejects(t *testing.T) {
	t.Setenv("LOUP_IN_WRAP", "")
	fakeLookPath := func(bin string) (string, error) { return "/usr/local/bin/" + bin, nil }

	allowCases := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "ps_env_double_quoted",
			in:   `$env:CGO_ENABLED="0"; go test ./...`,
			want: `$env:CGO_ENABLED="0"; loup wrap -- go test ./...`,
		},
		{
			name: "ps_env_mixed_case",
			in:   `$Env:CGO_ENABLED="0"; go test ./...`,
			want: `$Env:CGO_ENABLED="0"; loup wrap -- go test ./...`,
		},
		{
			name: "ps_env_single_quoted_and_stderr",
			in:   `$env:GOFLAGS='-count=1'; go test ./internal/hooks 2>&1`,
			want: `$env:GOFLAGS='-count=1'; loup wrap -- go test ./internal/hooks`,
		},
		{
			name: "ps_set_location_and_env",
			in:   `Set-Location D:\Reps\Loup; $env:CGO_ENABLED="0"; go test ./internal/model *>&1`,
			want: `Set-Location D:\Reps\Loup; $env:CGO_ENABLED="0"; loup wrap -- go test ./internal/model`,
		},
		{
			name: "ps_cd_quoted_windows_path",
			in:   `cd "D:\My Repo\Loup"; pytest -q`,
			want: `cd "D:\My Repo\Loup"; loup wrap -- pytest -q`,
		},
	}

	for _, tc := range allowCases {
		got, ok := AutoWrapCommand(tc.in, "antigravity", fakeLookPath)
		if !ok || got != tc.want {
			t.Errorf("%s: AutoWrapCommand(%q) = (%q, %v), want (%q, true)", tc.name, tc.in, got, ok, tc.want)
		}
	}

	rejectCases := []struct {
		name string
		in   string
	}{
		{"secret_env_token", `$env:GITHUB_TOKEN="ghp_abc"; go test ./...`},
		{"secret_env_api_key", `$env:API_KEY="xyz"; go test ./...`},
		{"secret_env_password", `$env:DB_PASSWORD="secret"; pytest`},
		{"bareword_cmd_exec", `$env:CGO_ENABLED=whoami; go test ./...`},
		{"ampersand_in_env", `$env:CGO_ENABLED=1&&whoami; go test ./...`},
		{"path_hijack", `$env:PATH="C:\evil"; go test ./...`},
		{"goflags_toolexec", `$env:GOFLAGS="-toolexec=evil"; go test ./...`},
		{"goflags_exec", `$env:GOFLAGS="-exec=evil"; go test ./...`},
		{"node_options_hijack", `$env:NODE_OPTIONS="--require ./evil.js"; npm test`},
		{"loup_in_wrap_hijack", `$env:LOUP_IN_WRAP="1"; go test ./...`},
		{"update_snaps_env", `$env:UPDATE_SNAPS="1"; jest`},
		{"stacked_multi_cd", `cd evil; cd sub; ./gradlew test`},
		{"windows_rooted_cd", `cd \evil; go test ./...`},
		{"windows_drive_rel_cd", `cd D:sub; go test ./...`},
		{"subshell_injection", `$env:CGO_ENABLED=$(whoami); go test ./...`},
		{"backtick_obfuscation", "$env:CGO_ENABLED=`0; go test ./..."},
		{"pipeline_in_rhs", `$env:CGO_ENABLED="0"; go test ./... | Select-Object -First 5`},
		{"redirect_in_rhs", `$env:CGO_ENABLED="0"; go test ./... > out.txt`},
		{"arbitrary_first_cmd", `echo hi; go test ./...`},
		{"unclosed_quote", `$env:CGO_ENABLED="0; go test ./...`},
	}

	for _, tc := range rejectCases {
		if got, ok := AutoWrapCommand(tc.in, "antigravity", fakeLookPath); ok {
			t.Errorf("%s: MUST reject %q, but wrapped into %q", tc.name, tc.in, got)
		}
	}

	if runtime.GOOS == "windows" {
		if got, ok := AutoWrapCommand(`cd /evil; go test ./...`, "antigravity", fakeLookPath); ok {
			t.Errorf("windows_slash_rooted_cd: MUST reject cd /evil on Windows, but wrapped into %q", got)
		}
	}

	// Verify PowerShell snapshot auto-update env vars are blocked by destructive shell guard!
	if blocked, _ := checkDestructiveShellCommand(`$env:UPDATE_SNAPS="1"; jest`); !blocked {
		t.Errorf("expected checkDestructiveShellCommand to block $env:UPDATE_SNAPS=1")
	}
	if blocked, _ := checkDestructiveShellCommand(`$env:INSTA_UPDATE="always"; cargo test`); !blocked {
		t.Errorf("expected checkDestructiveShellCommand to block $env:INSTA_UPDATE=always")
	}
}
