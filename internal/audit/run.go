package audit

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/tsrobsworld/audit-user-permission/internal/config"
	"github.com/tsrobsworld/audit-user-permission/internal/report"
	"github.com/tsrobsworld/audit-user-permission/internal/snyk"
)

const (
	groupAdminYes = "yes"
	groupAdminNo  = "no"

	defaultGroupAdminRole = "group admin"
)

// Client lists Snyk org and group memberships for auditing.
type Client interface {
	ListGroupOrgs(ctx context.Context, groupID string) ([]snyk.Org, error)
	ListGroupMemberships(ctx context.Context, groupID string) ([]snyk.Membership, error)
	ListOrgMemberships(ctx context.Context, orgID string) ([]snyk.Membership, error)
	GetOrg(ctx context.Context, orgID string) (snyk.Org, error)
}

// Run collects membership records for the configured scope.
func Run(ctx context.Context, client Client, cfg config.Audit) (report.Report, error) {
	if client == nil {
		return report.Report{}, fmt.Errorf("audit: nil client")
	}

	adminRole := strings.TrimSpace(cfg.GroupAdminRole)
	if adminRole == "" {
		adminRole = defaultGroupAdminRole
	}

	var records []report.Record
	summary := report.Summary{}

	switch {
	case len(cfg.GroupIDs) > 0:
		for _, groupID := range cfg.GroupIDs {
			groupRecords, orgCount, err := auditGroup(ctx, client, groupID, adminRole)
			if err != nil {
				return report.Report{}, err
			}
			records = append(records, groupRecords...)
			summary.GroupsScanned++
			summary.OrgsScanned += orgCount
		}
	case len(cfg.OrgIDs) > 0:
		for _, orgID := range cfg.OrgIDs {
			orgRecords, err := auditOrg(ctx, client, orgID, adminRole)
			if err != nil {
				return report.Report{}, err
			}
			records = append(records, orgRecords...)
			summary.OrgsScanned++
		}
	}

	summary.Records = len(records)
	return report.Report{
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		Tenant:      cfg.SnykTenant,
		Records:     records,
		Summary:     summary,
	}, nil
}

func auditGroup(ctx context.Context, client Client, groupID, adminRole string) ([]report.Record, int, error) {
	admins, err := groupAdminUsers(ctx, client, groupID, adminRole)
	if err != nil {
		return nil, 0, err
	}

	orgs, err := client.ListGroupOrgs(ctx, groupID)
	if err != nil {
		return nil, 0, fmt.Errorf("audit group %s: list orgs: %w", groupID, err)
	}

	var records []report.Record
	for _, org := range orgs {
		orgRecords, err := orgMembershipRecords(ctx, client, groupID, org, admins)
		if err != nil {
			return nil, 0, err
		}
		records = append(records, orgRecords...)
	}
	return records, len(orgs), nil
}

func auditOrg(ctx context.Context, client Client, orgID, adminRole string) ([]report.Record, error) {
	org, err := client.GetOrg(ctx, orgID)
	if err != nil {
		return nil, fmt.Errorf("audit org %s: get org: %w", orgID, err)
	}

	groupID := strings.TrimSpace(org.Attributes.GroupID)
	if groupID == "" && org.Relationships != nil && org.Relationships.Group != nil && org.Relationships.Group.Data != nil {
		groupID = org.Relationships.Group.Data.ID
	}

	admins := map[string]struct{}{}
	if groupID != "" {
		admins, err = groupAdminUsers(ctx, client, groupID, adminRole)
		if err != nil {
			return nil, err
		}
	}

	return orgMembershipRecords(ctx, client, groupID, org, admins)
}

func orgMembershipRecords(
	ctx context.Context,
	client Client,
	groupID string,
	org snyk.Org,
	admins map[string]struct{},
) ([]report.Record, error) {
	memberships, err := client.ListOrgMemberships(ctx, org.ID)
	if err != nil {
		return nil, fmt.Errorf("audit org %s: list memberships: %w", org.ID, err)
	}

	orgName := firstNonEmpty(org.Attributes.Name, org.Attributes.Slug)
	records := make([]report.Record, 0, len(memberships))
	for _, m := range memberships {
		records = append(records, membershipToRecord(groupID, org.ID, orgName, m, admins))
	}
	return records, nil
}

func groupAdminUsers(ctx context.Context, client Client, groupID, adminRole string) (map[string]struct{}, error) {
	memberships, err := client.ListGroupMemberships(ctx, groupID)
	if err != nil {
		return nil, fmt.Errorf("audit group %s: list memberships: %w", groupID, err)
	}

	admins := make(map[string]struct{})
	for _, m := range memberships {
		if isGroupAdminRole(m.RoleName, m.RoleType, adminRole) {
			if m.UserID != "" {
				admins[m.UserID] = struct{}{}
			}
		}
	}
	return admins, nil
}

func membershipToRecord(
	groupID, orgID, orgName string,
	m snyk.Membership,
	admins map[string]struct{},
) report.Record {
	name := firstNonEmpty(orgName, m.OrgName)
	role := m.RoleName
	if role == "" {
		role = m.RoleType
	}

	groupAdmin := groupAdminNo
	if _, ok := admins[m.UserID]; ok {
		groupAdmin = groupAdminYes
	}

	return report.Record{
		GroupID:      groupID,
		OrgID:        firstNonEmpty(orgID, m.OrgID),
		OrgName:      name,
		Username:     m.Username,
		Email:        m.Email,
		AuthProvider: m.AuthProvider,
		OrgRole:      role,
		GroupAdmin:   groupAdmin,
	}
}

func isGroupAdminRole(roleName, roleType, configuredRole string) bool {
	name := strings.TrimSpace(strings.ToLower(roleName))
	target := strings.TrimSpace(strings.ToLower(configuredRole))
	if target != "" && name == target {
		return true
	}
	if strings.Contains(name, "group") && strings.Contains(name, "admin") {
		return true
	}
	return strings.EqualFold(strings.TrimSpace(roleType), "group_admin")
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
