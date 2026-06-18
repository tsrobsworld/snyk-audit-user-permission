package snyk

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/tsrobsworld/audit-user-permission/internal/httpx"
)

const (
	headerAuthorization = "Authorization"
	headerAccept        = "Accept"
	headerContentType   = "Content-Type"

	mediaTypeJSONAPI = "application/vnd.api+json"
)

// Authenticator supplies Authorization headers for Snyk REST requests.
type Authenticator interface {
	Authorize(ctx context.Context, req *http.Request) error
}

// Client calls the Snyk REST API for a single tenant.
type Client struct {
	Tenant     string
	APIVersion string
	HTTP       *httpx.Client
	auth       Authenticator
	baseURL    *url.URL
}

// NewClient builds a Snyk REST client using a classic API token.
func NewClient(tenant, token, apiVersion string, httpClient *httpx.Client) (*Client, error) {
	token = strings.TrimSpace(token)
	if token == "" {
		return nil, fmt.Errorf("snyk: token is required")
	}
	return NewClientWithAuth(tenant, apiVersion, httpClient, &apiToken{token: token})
}

// NewClientWithAuth builds a Snyk REST client with pluggable authentication.
func NewClientWithAuth(tenant, apiVersion string, httpClient *httpx.Client, auth Authenticator) (*Client, error) {
	tenant = strings.TrimSpace(tenant)
	if tenant == "" {
		return nil, fmt.Errorf("snyk: tenant is required")
	}
	if auth == nil {
		return nil, fmt.Errorf("snyk: authenticator is required")
	}
	if apiVersion == "" {
		return nil, fmt.Errorf("snyk: api version is required")
	}

	base, err := NormalizeAPIBase(tenant)
	if err != nil {
		return nil, err
	}

	if httpClient == nil {
		httpClient = httpx.NewClient(httpx.NewLimiter(60, 5))
	}

	return &Client{
		Tenant:     APIHost(base),
		APIVersion: apiVersion,
		HTTP:       httpClient,
		auth:       auth,
		baseURL:    base,
	}, nil
}

func (c *Client) newRequest(ctx context.Context, method, path string, query url.Values) (*http.Request, error) {
	u := *c.baseURL
	u.Path = strings.TrimSuffix(c.baseURL.Path, "/") + path
	if len(query) > 0 {
		u.RawQuery = query.Encode()
	}

	req, err := http.NewRequestWithContext(ctx, method, u.String(), nil)
	if err != nil {
		return nil, err
	}
	if err := c.auth.Authorize(ctx, req); err != nil {
		return nil, err
	}
	req.Header.Set(headerAccept, mediaTypeJSONAPI)
	req.Header.Set(headerContentType, mediaTypeJSONAPI)
	return req, nil
}

func (c *Client) resolveNext(next string) (string, error) {
	if next == "" {
		return "", nil
	}

	ref, err := url.Parse(next)
	if err != nil {
		return "", fmt.Errorf("snyk: parse next link: %w", err)
	}

	var u *url.URL
	if ref.IsAbs() {
		u = ref
	} else {
		u = c.baseURL.ResolveReference(ref)
	}

	u.Scheme = c.baseURL.Scheme
	u.Host = c.baseURL.Host
	normalizeRESTPath(u)
	return u.String(), nil
}

// Snyk pagination links sometimes omit the /rest prefix; normalize before following.
func normalizeRESTPath(u *url.URL) {
	if u == nil {
		return
	}
	path := u.Path
	if strings.HasPrefix(path, "/rest/") {
		return
	}
	if strings.HasPrefix(path, "/groups/") || strings.HasPrefix(path, "/orgs/") {
		u.Path = "/rest" + path
	}
}

func (c *Client) getJSON(ctx context.Context, path string, query url.Values, dest any) error {
	req, err := c.newRequest(ctx, http.MethodGet, path, query)
	if err != nil {
		return err
	}
	return c.doDecode(ctx, req, dest)
}

func (c *Client) doDecode(ctx context.Context, req *http.Request, dest any) error {
	resp, err := c.HTTP.Do(ctx, req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	body, readErr := io.ReadAll(resp.Body)
	if readErr != nil {
		return readErr
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return apiErrorFromResponse(req.Method, req.URL.String(), resp.StatusCode, string(body))
	}

	if dest == nil {
		return nil
	}
	if err := json.Unmarshal(body, dest); err != nil {
		return fmt.Errorf("snyk: decode response: %w", err)
	}
	return nil
}

func versionQuery(apiVersion string) url.Values {
	q := url.Values{}
	q.Set("version", apiVersion)
	return q
}
