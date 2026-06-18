package snyk

import (
	"net/url"
	"testing"
)

func TestResolveNextAddsRESTPrefix(t *testing.T) {
	t.Parallel()

	base, err := NormalizeAPIBase("api.snyk.io")
	if err != nil {
		t.Fatalf("NormalizeAPIBase: %v", err)
	}

	client := &Client{baseURL: base}
	got, err := client.resolveNext(
		"https://api.snyk.io/groups/abc/memberships?limit=10&version=2026-03-25",
	)
	if err != nil {
		t.Fatalf("resolveNext: %v", err)
	}

	parsed, err := url.Parse(got)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if parsed.Path != "/rest/groups/abc/memberships" {
		t.Fatalf("path = %q, want /rest/groups/abc/memberships", parsed.Path)
	}
}
