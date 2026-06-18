# audit-user-permission

CLI to audit Snyk user memberships per organization: org role, group admin status, auth provider, email, and username.

**Module:** `github.com/tsrobsworld/audit-user-permission`  
**Binary:** `audit-user-permission`

## Prerequisites

- Go 1.25+
- Snyk credentials (first match wins):
  1. `SNYK_OAUTH_CLIENT_ID` + `SNYK_OAUTH_CLIENT_SECRET`
  2. `SNYK_OAUTH_TOKEN`
  3. `SNYK_TOKEN`

## Install

```bash
make build    # bin/audit-user-permission
make test
make lint
```

## Quick start

Scope is **either** group IDs **or** org IDs (not both). Flags override env defaults.

```bash
export SNYK_TOKEN=...

# Audit all orgs in one or more groups (JSON default)
audit-user-permission audit \
  --group-id "$SNYK_GROUP_ID" \
  --output report.json

# Audit specific orgs as CSV
audit-user-permission audit \
  --org-id "$SNYK_ORG_ID" \
  --format csv \
  --output report.csv
```

### Environment variables

| Variable | Purpose |
|----------|---------|
| `SNYK_TOKEN` | Classic API token |
| `SNYK_OAUTH_TOKEN` | Bearer token |
| `SNYK_OAUTH_CLIENT_ID` / `SNYK_OAUTH_CLIENT_SECRET` | OAuth client credentials |
| `SNYK_API` | Regional API host (e.g. `https://api.eu.snyk.io`) |
| `SNYK_GROUP_ID` | Comma-separated group UUIDs when `--group-id` omitted |
| `SNYK_ORG_ID` | Comma-separated org UUIDs when `--org-id` omitted |
| `SNYK_GROUP_ADMIN_ROLE` | Override group admin role name match (default: `group admin`) |

### Regional API

```bash
export SNYK_API=https://api.eu.snyk.io
audit-user-permission audit --group-id "$SNYK_GROUP_ID"
```

## Output

Each record (one row per user × org):

| Field | Description |
|-------|-------------|
| `group_id` | Parent Snyk group UUID |
| `org_id` | Snyk org UUID |
| `org_name` | Organization name |
| `username` | Snyk username |
| `email` | User email |
| `auth_provider` | Login method (e.g. `github`, `saml`) |
| `org_role` | Org membership role name |
| `group_admin` | `yes` or `no` |

## Commands

```bash
audit-user-permission audit --help
audit-user-permission version
```

## API endpoints used

- `GET /rest/groups/{group_id}/orgs`
- `GET /rest/groups/{group_id}/memberships`
- `GET /rest/orgs/{org_id}`
- `GET /rest/orgs/{org_id}/memberships`

Default API version: `2026-03-25` (`--snyk-api-version` to override).

## License

MIT
