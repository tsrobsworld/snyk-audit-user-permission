package snyk

import (
	"context"
	"fmt"
	"strings"
)

// ListGroupOrgs returns all organizations in a Snyk group.
func (c *Client) ListGroupOrgs(ctx context.Context, groupID string) ([]Org, error) {
	if c == nil {
		return nil, fmt.Errorf("snyk: nil client")
	}
	groupID = strings.TrimSpace(groupID)
	if groupID == "" {
		return nil, fmt.Errorf("snyk: group id is required")
	}

	path := fmt.Sprintf("/rest/groups/%s/orgs", groupID)
	query := versionQuery(c.APIVersion)
	return c.collectOrgPages(ctx, path, query)
}

// GetOrg returns a single organization by id.
func (c *Client) GetOrg(ctx context.Context, orgID string) (Org, error) {
	if c == nil {
		return Org{}, fmt.Errorf("snyk: nil client")
	}
	orgID = strings.TrimSpace(orgID)
	if orgID == "" {
		return Org{}, fmt.Errorf("snyk: org id is required")
	}

	path := fmt.Sprintf("/rest/orgs/%s", orgID)
	var page orgDetailPage
	if err := c.getJSON(ctx, path, versionQuery(c.APIVersion), &page); err != nil {
		return Org{}, err
	}
	return page.Data, nil
}
