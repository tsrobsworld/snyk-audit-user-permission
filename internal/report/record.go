package report

// Record is one user membership row in the audit output.
type Record struct {
	GroupID      string `json:"group_id"`
	OrgID        string `json:"org_id"`
	OrgName      string `json:"org_name"`
	Username     string `json:"username"`
	Email        string `json:"email"`
	AuthProvider string `json:"auth_provider"`
	OrgRole      string `json:"org_role"`
	GroupAdmin   string `json:"group_admin"`
}

// Report is the JSON envelope written by default.
type Report struct {
	GeneratedAt string   `json:"generated_at"`
	Tenant      string   `json:"tenant"`
	Records     []Record `json:"records"`
	Summary     Summary  `json:"summary"`
}

// Summary holds aggregate counts for the audit run.
type Summary struct {
	GroupsScanned int `json:"groups_scanned"`
	OrgsScanned   int `json:"orgs_scanned"`
	Records       int `json:"records"`
}
