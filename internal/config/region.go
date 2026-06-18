package config

import (
	"os"
	"strings"
)

const (
	EnvSnykAPI = "SNYK_API"

	DefaultSnykTenant = "api.snyk.io"
)

// ResolveSnykTenant returns the API base to use.
func ResolveSnykTenant(flagValue string, flagChanged bool) string {
	if flagChanged {
		if v := strings.TrimSpace(flagValue); v != "" {
			return v
		}
	}
	if v := strings.TrimSpace(os.Getenv(EnvSnykAPI)); v != "" {
		return v
	}
	if v := strings.TrimSpace(flagValue); v != "" {
		return v
	}
	return DefaultSnykTenant
}
