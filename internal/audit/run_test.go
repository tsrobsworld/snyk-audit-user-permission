package audit

import (
	"context"
	"testing"

	"github.com/tsrobsworld/audit-user-permission/internal/config"
	"github.com/tsrobsworld/audit-user-permission/internal/snyk"
)

type fakeClient struct {
	groupOrgs        map[string][]snyk.Org
	groupMemberships map[string][]snyk.Membership
	orgMemberships   map[string][]snyk.Membership
	orgs             map[string]snyk.Org
}

func (f *fakeClient) ListGroupOrgs(_ context.Context, groupID string) ([]snyk.Org, error) {
	return f.groupOrgs[groupID], nil
}

func (f *fakeClient) ListGroupMemberships(_ context.Context, groupID string) ([]snyk.Membership, error) {
	return f.groupMemberships[groupID], nil
}

func (f *fakeClient) ListOrgMemberships(_ context.Context, orgID string) ([]snyk.Membership, error) {
	return f.orgMemberships[orgID], nil
}

func (f *fakeClient) GetOrg(_ context.Context, orgID string) (snyk.Org, error) {
	return f.orgs[orgID], nil
}

func TestRunGroupScopeMarksGroupAdmin(t *testing.T) {
	t.Parallel()

	client := &fakeClient{
		groupOrgs: map[string][]snyk.Org{
			"group-1": {
				{ID: "org-1", Attributes: snyk.OrgAttributes{Name: "Example org"}},
			},
		},
		groupMemberships: map[string][]snyk.Membership{
			"group-1": {
				{UserID: "user-1", RoleName: "Group Admin", RoleType: "group_role"},
			},
		},
		orgMemberships: map[string][]snyk.Membership{
			"org-1": {
				{
					UserID:       "user-1",
					Username:     "user2",
					Email:        "user@test.com",
					AuthProvider: "github",
					RoleName:     "Admin role",
					RoleType:     "org_role",
				},
			},
		},
	}

	cfg := config.Audit{
		GroupIDs:       []string{"group-1"},
		SnykTenant:     "api.snyk.io",
		SnykAPIVersion: "2026-03-25",
		Format:         "json",
	}

	rep, err := Run(context.Background(), client, cfg)
	if err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	if len(rep.Records) != 1 {
		t.Fatalf("records = %d, want 1", len(rep.Records))
	}
	rec := rep.Records[0]
	if rec.GroupAdmin != "yes" {
		t.Fatalf("group_admin = %q, want yes", rec.GroupAdmin)
	}
	if rec.OrgRole != "Admin role" {
		t.Fatalf("org_role = %q", rec.OrgRole)
	}
	if rec.AuthProvider != "github" {
		t.Fatalf("auth_provider = %q", rec.AuthProvider)
	}
}

func TestRunOrgScope(t *testing.T) {
	t.Parallel()

	client := &fakeClient{
		orgs: map[string]snyk.Org{
			"org-1": {
				ID: "org-1",
				Attributes: snyk.OrgAttributes{
					Name: "Example org",
				},
				Relationships: &snyk.OrgRelationships{
					Group: &snyk.GroupRelationship{
						Data: &snyk.GroupData{ID: "group-1"},
					},
				},
			},
		},
		groupMemberships: map[string][]snyk.Membership{
			"group-1": {
				{UserID: "user-2", RoleName: "Group Admin"},
			},
		},
		orgMemberships: map[string][]snyk.Membership{
			"org-1": {
				{
					UserID:       "user-2",
					Username:     "member",
					Email:        "member@test.com",
					AuthProvider: "text",
					RoleName:     "Collaborator",
				},
			},
		},
	}

	cfg := config.Audit{
		OrgIDs:         []string{"org-1"},
		SnykTenant:     "api.snyk.io",
		SnykAPIVersion: "2026-03-25",
		Format:         "json",
	}

	rep, err := Run(context.Background(), client, cfg)
	if err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	if rep.Records[0].GroupAdmin != "yes" {
		t.Fatalf("group_admin = %q, want yes", rep.Records[0].GroupAdmin)
	}
}

func TestIsGroupAdminRole(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		roleName string
		roleType string
		want     bool
	}{
		{name: "exact", roleName: "Group Admin", want: true},
		{name: "case", roleName: "group admin", want: true},
		{name: "type", roleType: "group_admin", want: true},
		{name: "org admin", roleName: "Admin role", want: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := isGroupAdminRole(tt.roleName, tt.roleType, "group admin"); got != tt.want {
				t.Fatalf("isGroupAdminRole() = %v, want %v", got, tt.want)
			}
		})
	}
}
