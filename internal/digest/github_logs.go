package digest

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/seaG7/Loup/internal/model"
)

var (
	ownerRepoRe = model.NewLazyRegexp(`^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?/[A-Za-z0-9._-]+$`)
	runIDRe     = model.NewLazyRegexp(`^\d+$`)
)

func isValidOwnerRepo(ownerRepo string) bool {
	if !ownerRepoRe.MatchString(ownerRepo) {
		return false
	}
	owner, repo, ok := strings.Cut(ownerRepo, "/")
	if !ok || owner == "" || repo == "" || strings.Contains(repo, "/") {
		return false
	}
	if owner == "." || owner == ".." || repo == "." || repo == ".." {
		return false
	}
	return true
}

func isValidGitHubToken(token string) bool {
	for i := 0; i < len(token); i++ {
		b := token[i]
		// Reject whitespace, control chars, non-ASCII, double quotes, and backslashes so `curl -K -`
		// config quoting is 100% immune to directive injection or escape mismatches.
		if b < 0x21 || b > 0x7e || b == '"' || b == '\\' {
			return false
		}
	}
	return true
}

// FetchFailedGitHubRunLogs fetches failed job logs via `gh api` (preferred, reads GH_TOKEN/GITHUB_TOKEN
// from env, works with GHES, zero token leakage in argv) with fallback to `curl -K -` (token strictly on stdin,
// NEVER in argv!). Eliminates net/http + TLS/FIPS stdlib bloat from the single binary.
func FetchFailedGitHubRunLogs(ctx context.Context, ownerRepo, runID, token string, offline bool) ([]byte, error) {
	if offline {
		return nil, errors.New("network egress disabled (offline mode / LOUP_OFFLINE=1)")
	}
	if !isValidOwnerRepo(ownerRepo) {
		return nil, fmt.Errorf("invalid owner/repo %q", ownerRepo)
	}
	if !runIDRe.MatchString(runID) {
		return nil, fmt.Errorf("invalid run ID %q", runID)
	}
	if !isValidGitHubToken(token) {
		return nil, errors.New("invalid GitHub token (contains unsupported or control characters)")
	}

	ghPath, ghErr := exec.LookPath("gh")
	curlPath, curlErr := exec.LookPath("curl")
	if ghErr != nil && curlErr != nil {
		return nil, errors.New("loup wrap --from-gh requires either 'gh' (GitHub CLI) or 'curl' in PATH")
	}

	jobsEndpoint := fmt.Sprintf("repos/%s/actions/runs/%s/jobs?per_page=100", ownerRepo, runID)
	jobsRaw, err := fetchGitHubAPIBody(ctx, ghPath, curlPath, jobsEndpoint, token, 4*1024*1024)
	if err != nil {
		return nil, fmt.Errorf("fetch github jobs: %w", err)
	}

	var payload struct {
		Jobs []struct {
			ID         int64  `json:"id"`
			Name       string `json:"name"`
			Conclusion string `json:"conclusion"`
		} `json:"jobs"`
	}
	if err := json.Unmarshal(jobsRaw, &payload); err != nil {
		return nil, err
	}

	const maxTotalBytes = 32 * 1024 * 1024
	var combined bytes.Buffer
	var fetchErrs []error
	for _, job := range payload.Jobs {
		if job.Conclusion != "failure" && job.Conclusion != "timed_out" {
			continue
		}
		if combined.Len() >= maxTotalBytes {
			break
		}
		logEndpoint := fmt.Sprintf("repos/%s/actions/jobs/%d/logs", ownerRepo, job.ID)
		logBytes, err := fetchGitHubAPIBody(ctx, ghPath, curlPath, logEndpoint, token, 16*1024*1024)
		if err != nil {
			fetchErrs = append(fetchErrs, fmt.Errorf("job %s: %w", job.Name, err))
			continue
		}
		fmt.Fprintf(&combined, "=== JOB: %s ===\n", job.Name)
		remaining := maxTotalBytes - combined.Len()
		if remaining <= 0 {
			break
		}
		if len(logBytes) > remaining {
			logBytes = logBytes[:remaining]
		}
		combined.Write(logBytes)
		combined.WriteByte('\n')
	}
	if combined.Len() == 0 && len(fetchErrs) > 0 {
		return nil, errors.Join(fetchErrs...)
	}
	return combined.Bytes(), nil
}

type limitedBuffer struct {
	buf bytes.Buffer
	max int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	rem := l.max - l.buf.Len()
	if rem > 0 {
		if len(p) > rem {
			_, _ = l.buf.Write(p[:rem])
		} else {
			_, _ = l.buf.Write(p)
		}
	}
	return len(p), nil
}

func isCustomGitHubHost() bool {
	h := strings.TrimSpace(os.Getenv("GH_HOST"))
	return h != "" && !strings.EqualFold(h, "github.com")
}

func fetchGitHubAPIBody(ctx context.Context, ghPath, curlPath, apiEndpoint, token string, maxBytes int64) ([]byte, error) {
	reqCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()

	readLimited := func(cmd *exec.Cmd) ([]byte, error) {
		stderr := &limitedBuffer{max: 8 * 1024}
		cmd.Stderr = stderr
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			return nil, err
		}
		if err := cmd.Start(); err != nil {
			return nil, err
		}
		data, rErr := io.ReadAll(io.LimitReader(stdout, maxBytes))
		_, _ = io.Copy(io.Discard, stdout)
		wErr := cmd.Wait()
		if wErr != nil {
			msg := strings.TrimSpace(stderr.buf.String())
			if token != "" {
				msg = strings.ReplaceAll(msg, token, "[REDACTED]")
			}
			if msg != "" {
				return nil, fmt.Errorf("%w (%s)", wErr, msg)
			}
			return nil, wErr
		}
		return data, rErr
	}

	if ghPath != "" {
		cmd := exec.CommandContext(reqCtx, ghPath, "api", "-H", "Accept: application/vnd.github+json", apiEndpoint)
		if token != "" {
			cmd.Env = append(os.Environ(), "GH_TOKEN="+token)
		}
		if data, err := readLimited(cmd); err == nil {
			return data, nil
		} else if curlPath == "" || isCustomGitHubHost() {
			// SECURITY: never fall back to public api.github.com when GH_HOST targets GitHub Enterprise Server!
			return nil, err
		}
	}
	if isCustomGitHubHost() {
		return nil, fmt.Errorf("GH_HOST=%q requires 'gh' CLI in PATH (refusing to send corporate token to api.github.com)", strings.TrimSpace(os.Getenv("GH_HOST")))
	}

	// Fallback: `curl -K -` with URL + Authorization passed strictly via stdin (NEVER in process argv!).
	var cfg strings.Builder
	fullURL := "https://api.github.com/" + strings.TrimPrefix(apiEndpoint, "/")
	fmt.Fprintf(&cfg, "url = \"%s\"\n", fullURL)
	cfg.WriteString("header = \"Accept: application/vnd.github+json\"\n")
	if token != "" {
		fmt.Fprintf(&cfg, "header = \"Authorization: Bearer %s\"\n", token)
	}
	cmd := exec.CommandContext(reqCtx, curlPath, "-sS", "-L", "--fail", "--proto", "=https", "--proto-redir", "=https", "--max-time", "20", "-K", "-")
	cmd.Stdin = strings.NewReader(cfg.String())
	return readLimited(cmd)
}
