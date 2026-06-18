package config

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"
)

const (
	DefaultSnykAPIVersion = "2026-03-25"

	EnvGroupAdminRole = "SNYK_GROUP_ADMIN_ROLE"
	EnvGroupID        = "SNYK_GROUP_ID"
	EnvOrgID          = "SNYK_ORG_ID"
)

// Audit holds audit command configuration.
type Audit struct {
	SnykAuth       SnykAuth
	GroupIDs       []string
	OrgIDs         []string
	SnykTenant     string
	SnykAPIVersion string
	Format         string
	Output         string
	GroupAdminRole string
}

// LoadAudit reads audit flags and environment defaults.
func LoadAudit(cmd *cobra.Command) (Audit, error) {
	groupIDs, _ := cmd.Flags().GetStringArray("group-id")
	orgIDs, _ := cmd.Flags().GetStringArray("org-id")
	tenant, _ := cmd.Flags().GetString("snyk-tenant")
	apiVersion, _ := cmd.Flags().GetString("snyk-api-version")
	format, _ := cmd.Flags().GetString("format")
	output, _ := cmd.Flags().GetString("output")

	groupIDs = trimNonEmpty(groupIDs)
	orgIDs = trimNonEmpty(orgIDs)
	if len(groupIDs) == 0 && !cmd.Flags().Changed("org-id") {
		groupIDs = idsFromEnv(EnvGroupID)
	}
	if len(orgIDs) == 0 && !cmd.Flags().Changed("group-id") {
		orgIDs = idsFromEnv(EnvOrgID)
	}

	tenantChanged := cmd.Flags().Changed("snyk-tenant")
	resolvedTenant := ResolveSnykTenant(tenant, tenantChanged)

	snykAuth, err := LoadSnykAuth(resolvedTenant)
	if err != nil {
		return Audit{}, err
	}

	cfg := Audit{
		SnykAuth:       snykAuth,
		GroupIDs:       groupIDs,
		OrgIDs:         orgIDs,
		SnykTenant:     resolvedTenant,
		SnykAPIVersion: strings.TrimSpace(apiVersion),
		Format:         strings.TrimSpace(format),
		Output:         strings.TrimSpace(output),
		GroupAdminRole: strings.TrimSpace(os.Getenv(EnvGroupAdminRole)),
	}
	return cfg, nil
}

func idsFromEnv(envKey string) []string {
	raw := strings.TrimSpace(os.Getenv(envKey))
	if raw == "" {
		return nil
	}
	return trimNonEmpty(strings.Split(raw, ","))
}

// Validate checks audit configuration.
func (c Audit) Validate() error {
	if err := c.SnykAuth.Validate(c.SnykTenant); err != nil {
		return err
	}
	if len(c.GroupIDs) > 0 && len(c.OrgIDs) > 0 {
		return errors.New("use either --group-id or --org-id, not both")
	}
	if len(c.GroupIDs) == 0 && len(c.OrgIDs) == 0 {
		return errors.New("at least one --group-id or --org-id is required (or set SNYK_GROUP_ID / SNYK_ORG_ID)")
	}
	if c.SnykAPIVersion == "" {
		return errors.New("--snyk-api-version is required")
	}
	switch c.Format {
	case "json", "csv":
	default:
		return fmt.Errorf("unsupported --format %q (use json or csv)", c.Format)
	}
	return nil
}

func trimNonEmpty(values []string) []string {
	out := make([]string, 0, len(values))
	for _, v := range values {
		v = strings.TrimSpace(v)
		if v != "" {
			out = append(out, v)
		}
	}
	return out
}
