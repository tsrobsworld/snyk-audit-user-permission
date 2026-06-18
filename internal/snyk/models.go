package snyk

// Org is a Snyk organization from the REST API.
type Org struct {
	ID            string            `json:"id"`
	Type          string            `json:"type"`
	Attributes    OrgAttributes     `json:"attributes"`
	Relationships *OrgRelationships `json:"relationships,omitempty"`
}

// OrgAttributes holds org metadata.
type OrgAttributes struct {
	Name    string `json:"name"`
	Slug    string `json:"slug"`
	GroupID string `json:"group_id"`
}

// OrgRelationships links an org to its parent group.
type OrgRelationships struct {
	Group *GroupRelationship `json:"group,omitempty"`
}

// GroupRelationship references the parent Snyk group.
type GroupRelationship struct {
	Data *GroupData `json:"data,omitempty"`
}

// GroupData holds group id metadata.
type GroupData struct {
	ID   string `json:"id"`
	Type string `json:"type"`
}

// Membership is a parsed org or group membership row.
type Membership struct {
	UserID       string
	Username     string
	Email        string
	AuthProvider string
	RoleName     string
	RoleType     string
	OrgID        string
	OrgName      string
	GroupID      string
}

type pageLinks struct {
	Next string `json:"next"`
}

type orgListPage struct {
	Data  []Org     `json:"data"`
	Links pageLinks `json:"links"`
}

type orgDetailPage struct {
	Data Org `json:"data"`
}

type membershipResource struct {
	ID            string                  `json:"id"`
	Type          string                  `json:"type"`
	Relationships membershipRelationships `json:"relationships"`
}

type membershipRelationships struct {
	Org  *membershipOrgRel  `json:"org,omitempty"`
	Role *membershipRoleRel `json:"role,omitempty"`
	User *membershipUserRel `json:"user,omitempty"`
}

type membershipOrgRel struct {
	Data membershipOrgData `json:"data"`
}

type membershipOrgData struct {
	ID         string `json:"id"`
	Type       string `json:"type"`
	Attributes struct {
		Name string `json:"name"`
	} `json:"attributes"`
}

type membershipRoleRel struct {
	Data membershipRoleData `json:"data"`
}

type membershipRoleData struct {
	ID         string `json:"id"`
	Type       string `json:"type"`
	Attributes struct {
		Name string `json:"name"`
	} `json:"attributes"`
}

type membershipUserRel struct {
	Data membershipUserData `json:"data"`
}

type membershipUserData struct {
	ID         string `json:"id"`
	Type       string `json:"type"`
	Attributes struct {
		Email       string `json:"email"`
		LoginMethod string `json:"login_method"`
		Name        string `json:"name"`
		Username    string `json:"username"`
	} `json:"attributes"`
}

type membershipListPage struct {
	Data  []membershipResource `json:"data"`
	Links pageLinks            `json:"links"`
}
