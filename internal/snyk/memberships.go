package snyk

import (
	"context"
	"fmt"
	"strings"
)

// ListGroupMemberships returns all memberships in a Snyk group.
func (c *Client) ListGroupMemberships(ctx context.Context, groupID string) ([]Membership, error) {
	if c == nil {
		return nil, fmt.Errorf("snyk: nil client")
	}
	groupID = strings.TrimSpace(groupID)
	if groupID == "" {
		return nil, fmt.Errorf("snyk: group id is required")
	}

	path := fmt.Sprintf("/rest/groups/%s/memberships", groupID)
	rows, err := c.collectMembershipPages(ctx, path, versionQuery(c.APIVersion))
	if err != nil {
		return nil, err
	}
	return parseMemberships(rows, groupID, ""), nil
}

// ListOrgMemberships returns all memberships in a Snyk organization.
func (c *Client) ListOrgMemberships(ctx context.Context, orgID string) ([]Membership, error) {
	if c == nil {
		return nil, fmt.Errorf("snyk: nil client")
	}
	orgID = strings.TrimSpace(orgID)
	if orgID == "" {
		return nil, fmt.Errorf("snyk: org id is required")
	}

	path := fmt.Sprintf("/rest/orgs/%s/memberships", orgID)
	rows, err := c.collectMembershipPages(ctx, path, versionQuery(c.APIVersion))
	if err != nil {
		return nil, err
	}
	return parseMemberships(rows, "", orgID), nil
}

func parseMemberships(rows []membershipResource, groupID, defaultOrgID string) []Membership {
	out := make([]Membership, 0, len(rows))
	for _, row := range rows {
		m := Membership{GroupID: groupID}
		if row.Relationships.User != nil {
			user := row.Relationships.User.Data
			m.UserID = user.ID
			m.Username = firstNonEmpty(user.Attributes.Username, user.Attributes.Name)
			m.Email = user.Attributes.Email
			m.AuthProvider = user.Attributes.LoginMethod
		}
		if row.Relationships.Role != nil {
			role := row.Relationships.Role.Data
			m.RoleName = role.Attributes.Name
			m.RoleType = role.Type
		}
		if row.Relationships.Org != nil {
			org := row.Relationships.Org.Data
			m.OrgID = org.ID
			m.OrgName = org.Attributes.Name
		} else if defaultOrgID != "" {
			m.OrgID = defaultOrgID
		}
		out = append(out, m)
	}
	return out
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
