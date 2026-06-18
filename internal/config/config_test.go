package config

import (
	"testing"

	"github.com/spf13/cobra"
)

func TestAuditValidateMutuallyExclusiveScope(t *testing.T) {
	t.Parallel()

	cfg := Audit{
		GroupIDs:       []string{"group-1"},
		OrgIDs:         []string{"org-1"},
		SnykAPIVersion: DefaultSnykAPIVersion,
		Format:         "json",
		SnykAuth:       SnykAuth{APIToken: "token"},
		SnykTenant:     DefaultSnykTenant,
	}
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected error when both group and org ids are set")
	}
}

func TestLoadAuditUsesEnvGroupIDWhenNoOrgFlag(t *testing.T) {
	t.Setenv(EnvGroupID, "group-from-env")
	t.Setenv(EnvOrgID, "")

	cmd := newTestAuditCommand(t)
	cfg, err := LoadAudit(cmd)
	if err != nil {
		t.Fatalf("LoadAudit() error = %v", err)
	}
	if len(cfg.GroupIDs) != 1 || cfg.GroupIDs[0] != "group-from-env" {
		t.Fatalf("GroupIDs = %#v", cfg.GroupIDs)
	}
}

func TestLoadAuditIgnoresEnvGroupIDWhenOrgFlagSet(t *testing.T) {
	t.Setenv(EnvGroupID, "group-from-env")
	t.Setenv(EnvOrgID, "")

	cmd := newTestAuditCommand(t)
	if err := cmd.Flags().Set("org-id", "org-from-flag"); err != nil {
		t.Fatalf("Set org-id: %v", err)
	}

	cfg, err := LoadAudit(cmd)
	if err != nil {
		t.Fatalf("LoadAudit() error = %v", err)
	}
	if len(cfg.GroupIDs) != 0 {
		t.Fatalf("GroupIDs = %#v, want empty when --org-id is set", cfg.GroupIDs)
	}
	if len(cfg.OrgIDs) != 1 || cfg.OrgIDs[0] != "org-from-flag" {
		t.Fatalf("OrgIDs = %#v", cfg.OrgIDs)
	}
}

func newTestAuditCommand(t *testing.T) *cobra.Command {
	t.Helper()
	cmd := &cobra.Command{Use: "audit"}
	cmd.Flags().StringArray("group-id", nil, "")
	cmd.Flags().StringArray("org-id", nil, "")
	cmd.Flags().String("snyk-tenant", DefaultSnykTenant, "")
	cmd.Flags().String("snyk-api-version", DefaultSnykAPIVersion, "")
	cmd.Flags().String("format", "json", "")
	cmd.Flags().String("output", "", "")
	return cmd
}
