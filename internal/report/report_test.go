package report

import (
	"bytes"
	"strings"
	"testing"
)

func TestWriteCSV(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer
	records := []Record{
		{
			GroupID:      "group-1",
			OrgID:        "org-1",
			OrgName:      "Example org",
			Username:     "user2",
			Email:        "user@test.com",
			AuthProvider: "github",
			OrgRole:      "Admin role",
			GroupAdmin:   "yes",
		},
	}

	if err := WriteCSV(&buf, records); err != nil {
		t.Fatalf("WriteCSV() error = %v", err)
	}

	out := buf.String()
	if !strings.Contains(out, "group_id,org_id,org_name,username,email,auth_provider,org_role,group_admin") {
		t.Fatalf("missing header: %q", out)
	}
	if !strings.Contains(out, "user@test.com") {
		t.Fatalf("missing row data: %q", out)
	}
}

func TestWriteJSON(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer
	rep := Report{
		GeneratedAt: "2026-01-01T00:00:00Z",
		Tenant:      "api.snyk.io",
		Records:     []Record{{OrgID: "org-1", GroupAdmin: "no"}},
		Summary:     Summary{Records: 1},
	}

	if err := WriteJSON(&buf, rep); err != nil {
		t.Fatalf("WriteJSON() error = %v", err)
	}
	if !strings.Contains(buf.String(), `"org_id": "org-1"`) {
		t.Fatalf("unexpected json: %s", buf.String())
	}
}
