package gitrepo

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
)

// ListTreeFilesMulti returns all tracked file paths under any of `prefixes` at `ref`
// in a SINGLE `git ls-tree -r --name-only -z <ref> -- <prefixes...>` subprocess
// (eliminating N sequential `git ls-tree` forks in loopbreaker/JIT warmup!).
func (r *Repo) ListTreeFilesMulti(ctx context.Context, ref string, prefixes []string) ([]string, error) {
	if r == nil || ref == "" || len(prefixes) == 0 {
		return nil, nil
	}
	args := make([]string, 0, 6+len(prefixes))
	args = append(args, "--no-optional-locks", "ls-tree", "-r", "--name-only", "-z", ref, "--")
	seenPref := make(map[string]bool, len(prefixes))
	for _, p := range prefixes {
		clean := strings.Trim(strings.TrimSpace(filepath.ToSlash(p)), "/")
		if clean == "" || seenPref[clean] {
			continue
		}
		seenPref[clean] = true
		args = append(args, clean)
	}
	if len(args) <= 6 {
		return r.ListTreeFiles(ctx, ref, "")
	}
	raw, err := r.gitBytes(ctx, args...)
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 {
		return nil, nil
	}
	parts := bytes.Split(raw, []byte{0})
	out := make([]string, 0, len(parts))
	seen := make(map[string]bool, len(parts))
	for _, p := range parts {
		if len(p) == 0 {
			continue
		}
		s := filepath.ToSlash(string(p))
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out, nil
}

// IndexEntry holds a single Git index stage-0 path and its 40-char blob SHA-1 OID.
type IndexEntry struct {
	Path    string
	BlobOID string
}

// ListStagedEntries lists every stage-0 path and its exact Git blob OID from the Git index
// in ONE `git ls-files --stage -z` call (0 `git status`, 0 `git ls-files --cached`).
// Used by `--staged` verification so FactsCache keys match exact staged blobs with zero extra forks.
func (r *Repo) ListStagedEntries(ctx context.Context) ([]IndexEntry, error) {
	if r == nil {
		return nil, nil
	}
	raw, err := r.gitBytes(ctx, "--no-optional-locks", "ls-files", "--stage", "-z")
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 {
		return nil, nil
	}
	recs := bytes.Split(raw, []byte{0})
	out := make([]IndexEntry, 0, len(recs))
	seen := make(map[string]bool, len(recs))
	for _, rec := range recs {
		if len(rec) == 0 {
			continue
		}
		tab := bytes.IndexByte(rec, '\t')
		if tab <= 0 || tab+1 >= len(rec) {
			continue
		}
		meta := strings.Fields(string(rec[:tab]))
		if len(meta) < 3 {
			continue
		}
		// Only index regular files (skip 160000 gitlink submodules and 120000 symlinks) at stage 0
		// so `:0:<rel>` lookups in `index.go` never fail on submodules or unmerged slots!
		mode, stage := meta[0], meta[2]
		if (mode != "100644" && mode != "100755") || stage != "0" {
			continue
		}
		rel := filepath.ToSlash(string(rec[tab+1:]))
		if rel == "" || seen[rel] {
			continue
		}
		seen[rel] = true
		out = append(out, IndexEntry{
			Path:    rel,
			BlobOID: meta[1],
		})
	}
	return out, nil
}
