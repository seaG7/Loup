package gitrepo

import (
	"slices"
	"testing"
)

func TestSpec13E_CodeownersInlineCommentsSectionsAndBareDirs(t *testing.T) {
	raw := `
# Header comment
[Frontend]
^[Backend]
docs @docs-team # inline comment must NOT become an owner!
/internal/auth @sec-team @lead # security reviewers
*.go @go-team
`
	co := ParseCodeowners(".github/CODEOWNERS", raw)

	// 1. Bare dir without trailing slash + inline comment stripped
	docsOwners := co.OwnersFor("docs/guide/intro.md")
	if !slices.Equal(docsOwners, []string{"@docs-team"}) {
		t.Fatalf("expected [@docs-team] for docs/guide/intro.md, got %v", docsOwners)
	}
	// 2. Anchored bare dir + inline comment stripped
	authOwners := co.OwnersFor("internal/auth/jwt.go")
	// Note: *.go comes after /internal/auth so last-match-wins gives @go-team; check non-go file for @sec-team!
	authMD := co.OwnersFor("internal/auth/README.md")
	if !slices.Equal(authMD, []string{"@sec-team", "@lead"}) {
		t.Fatalf("expected [@sec-team @lead] for internal/auth/README.md, got %v", authMD)
	}
	if !slices.Equal(authOwners, []string{"@go-team"}) {
		t.Fatalf("expected last-match-wins [@go-team] for internal/auth/jwt.go, got %v", authOwners)
	}
	// 3. GitLab [Frontend] / ^[Backend] headers ignored (not parsed as owner rules!)
	for _, r := range co.Rules {
		if r.Pattern == "[Frontend]" || r.Pattern == "^[Backend]" {
			t.Fatalf("GitLab section header parsed as owner rule: %+v", r)
		}
	}
}
