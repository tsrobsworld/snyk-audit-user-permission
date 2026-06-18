package report

import (
	"encoding/csv"
	"fmt"
	"io"
)

var csvHeader = []string{
	"group_id",
	"org_id",
	"org_name",
	"username",
	"email",
	"auth_provider",
	"org_role",
	"group_admin",
}

// WriteCSV writes a flat list of records to w.
func WriteCSV(w io.Writer, records []Record) error {
	writer := csv.NewWriter(w)
	if err := writer.Write(csvHeader); err != nil {
		return fmt.Errorf("report: write csv header: %w", err)
	}
	for _, rec := range records {
		if err := writer.Write([]string{
			rec.GroupID,
			rec.OrgID,
			rec.OrgName,
			rec.Username,
			rec.Email,
			rec.AuthProvider,
			rec.OrgRole,
			rec.GroupAdmin,
		}); err != nil {
			return fmt.Errorf("report: write csv row: %w", err)
		}
	}
	writer.Flush()
	if err := writer.Error(); err != nil {
		return fmt.Errorf("report: flush csv: %w", err)
	}
	return nil
}
