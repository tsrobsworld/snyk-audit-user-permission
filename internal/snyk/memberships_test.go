package snyk

import (
	"encoding/json"
	"os"
	"testing"
)

func TestParseMembershipsOrgScope(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile("../../testdata/org_memberships.json")
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}

	var page membershipListPage
	if err := json.Unmarshal(raw, &page); err != nil {
		t.Fatalf("decode fixture: %v", err)
	}

	got := parseMemberships(page.Data, "", "org-1")
	if len(got) != 1 {
		t.Fatalf("memberships = %d, want 1", len(got))
	}
	m := got[0]
	if m.Email != "user@test.com" {
		t.Fatalf("email = %q", m.Email)
	}
	if m.Username != "user2" {
		t.Fatalf("username = %q", m.Username)
	}
	if m.AuthProvider != "github" {
		t.Fatalf("auth_provider = %q", m.AuthProvider)
	}
	if m.RoleName != "Admin role" {
		t.Fatalf("role = %q", m.RoleName)
	}
}
