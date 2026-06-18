package cli

import (
	"context"
	"fmt"
	"log/slog"
	"os"

	"github.com/spf13/cobra"
	"github.com/tsrobsworld/audit-user-permission/internal/audit"
	"github.com/tsrobsworld/audit-user-permission/internal/config"
	"github.com/tsrobsworld/audit-user-permission/internal/httpx"
	"github.com/tsrobsworld/audit-user-permission/internal/report"
)

func newAuditCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "audit",
		Short: "Audit Snyk user memberships across groups or organizations",
		RunE:  runAudit,
	}

	cmd.Flags().StringArray("group-id", nil, "Snyk group UUID (repeatable); exclusive with --org-id")
	cmd.Flags().StringArray("org-id", nil, "Snyk org UUID (repeatable); exclusive with --group-id")
	cmd.Flags().String("snyk-tenant", config.DefaultSnykTenant, "Snyk API host, URL, or region code (SNYK-EU-01)")
	cmd.Flags().String("snyk-api-version", config.DefaultSnykAPIVersion, "Snyk REST API version")
	cmd.Flags().String("format", "json", "Output format: json or csv")
	cmd.Flags().StringP("output", "o", "", "Output file (default stdout)")

	return cmd
}

func runAudit(cmd *cobra.Command, _ []string) error {
	cfg, err := config.LoadAudit(cmd)
	if err != nil {
		return err
	}
	if err := cfg.Validate(); err != nil {
		return err
	}

	client, err := newSnykClient(cfg.SnykTenant, cfg.SnykAPIVersion, cfg.SnykAuth, httpx.NewClient(httpx.NewLimiter(60, 5)))
	if err != nil {
		return err
	}

	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}

	rep, err := audit.Run(ctx, client, cfg)
	if err != nil {
		return err
	}

	out := cmd.OutOrStdout()
	if cfg.Output != "" {
		f, err := os.Create(cfg.Output)
		if err != nil {
			return fmt.Errorf("open output: %w", err)
		}
		defer f.Close()
		out = f
	}

	switch cfg.Format {
	case "json":
		if err := report.WriteJSON(out, rep); err != nil {
			return err
		}
	case "csv":
		if err := report.WriteCSV(out, rep.Records); err != nil {
			return err
		}
	}

	slog.Info("audit complete",
		"records", rep.Summary.Records,
		"orgs_scanned", rep.Summary.OrgsScanned,
		"groups_scanned", rep.Summary.GroupsScanned,
	)
	return nil
}
