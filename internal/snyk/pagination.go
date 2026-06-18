package snyk

import (
	"context"
	"fmt"
	"net/url"
)

func (c *Client) collectOrgPages(ctx context.Context, firstPath string, firstQuery url.Values) ([]Org, error) {
	var all []Org
	path := firstPath
	query := cloneValues(firstQuery)

	for {
		var page orgListPage
		if err := c.getJSON(ctx, path, query, &page); err != nil {
			return nil, err
		}
		all = append(all, page.Data...)

		var done bool
		var err error
		path, query, done, err = c.nextPageRequest(firstQuery, page.Links.Next)
		if err != nil {
			return nil, err
		}
		if done {
			return all, nil
		}
	}
}

func (c *Client) collectMembershipPages(ctx context.Context, firstPath string, firstQuery url.Values) ([]membershipResource, error) {
	var all []membershipResource
	path := firstPath
	query := cloneValues(firstQuery)

	for {
		var page membershipListPage
		if err := c.getJSON(ctx, path, query, &page); err != nil {
			return nil, err
		}
		all = append(all, page.Data...)

		var done bool
		var err error
		path, query, done, err = c.nextPageRequest(firstQuery, page.Links.Next)
		if err != nil {
			return nil, err
		}
		if done {
			return all, nil
		}
	}
}

func (c *Client) nextPageRequest(
	baseQuery url.Values,
	next string,
) (path string, query url.Values, done bool, err error) {
	if next == "" {
		return "", nil, true, nil
	}
	resolved, err := c.resolveNext(next)
	if err != nil {
		return "", nil, false, err
	}
	nextURL, err := url.Parse(resolved)
	if err != nil {
		return "", nil, false, fmt.Errorf("snyk: parse next url: %w", err)
	}
	return nextURL.Path, mergeValues(baseQuery, nextURL.Query()), false, nil
}

func cloneValues(v url.Values) url.Values {
	out := make(url.Values, len(v))
	for key, vals := range v {
		copied := make([]string, len(vals))
		copy(copied, vals)
		out[key] = copied
	}
	return out
}

func mergeValues(base, page url.Values) url.Values {
	out := cloneValues(base)
	for key, vals := range page {
		out[key] = vals
	}
	return out
}
