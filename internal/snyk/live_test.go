//go:build integration

package snyk

import (
	"context"
	"os"
	"testing"

	"github.com/tsrobsworld/audit-user-permission/internal/config"
	"github.com/tsrobsworld/audit-user-permission/internal/httpx"
)

func TestLiveGroupMemberships(t *testing.T) {
	token := os.Getenv("SNYK_TOKEN")
	groupID := os.Getenv("SNYK_GROUP_ID")
	if token == "" || groupID == "" {
		t.Skip("SNYK_TOKEN and SNYK_GROUP_ID required")
	}

	auth := config.SnykAuth{APIToken: token}
	authenticator, err := NewAuthenticator(auth, httpx.NewClient(nil))
	if err != nil {
		t.Fatalf("auth: %v", err)
	}
	client, err := NewClientWithAuth("api.snyk.io", "2026-03-25", httpx.NewClient(nil), authenticator)
	if err != nil {
		t.Fatalf("client: %v", err)
	}

	orgs, err := client.ListGroupOrgs(context.Background(), groupID)
	if err != nil {
		t.Fatalf("ListGroupOrgs: %v", err)
	}
	t.Logf("orgs: %d", len(orgs))

	members, err := client.ListGroupMemberships(context.Background(), groupID)
	if err != nil {
		t.Fatalf("ListGroupMemberships: %v", err)
	}
	t.Logf("group members: %d", len(members))
	if len(members) == 0 {
		t.Fatal("expected group memberships")
	}
}
