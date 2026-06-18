package config

import (
	"errors"
	"fmt"
	"os"
	"strings"
)

const (
	EnvSnykToken             = "SNYK_TOKEN"
	EnvSnykOAuthToken        = "SNYK_OAUTH_TOKEN"
	EnvSnykOAuthClientID     = "SNYK_OAUTH_CLIENT_ID"
	EnvSnykOAuthClientSecret = "SNYK_OAUTH_CLIENT_SECRET"
	EnvSnykOAuthTokenURL     = "SNYK_OAUTH_TOKEN_URL"
)

// SnykAuth holds resolved Snyk API credentials.
type SnykAuth struct {
	APIToken          string
	BearerToken       string
	OAuthClientID     string
	OAuthClientSecret string
	OAuthTokenURL     string
}

// LoadSnykAuth resolves credentials from the environment.
func LoadSnykAuth(tenant string) (SnykAuth, error) {
	auth := SnykAuth{
		APIToken:          strings.TrimSpace(os.Getenv(EnvSnykToken)),
		BearerToken:       strings.TrimSpace(os.Getenv(EnvSnykOAuthToken)),
		OAuthClientID:     strings.TrimSpace(os.Getenv(EnvSnykOAuthClientID)),
		OAuthClientSecret: strings.TrimSpace(os.Getenv(EnvSnykOAuthClientSecret)),
		OAuthTokenURL:     strings.TrimSpace(os.Getenv(EnvSnykOAuthTokenURL)),
	}
	_ = tenant
	return auth, nil
}

// Validate checks that at least one credential is present.
func (a SnykAuth) Validate(tenant string) error {
	if a.hasOAuthClient() || a.BearerToken != "" || a.APIToken != "" {
		if isGovTenant(tenant) && a.APIToken != "" && !a.hasOAuthClient() && a.BearerToken == "" {
			return errors.New(
				"snyk for Government does not support SNYK_TOKEN alone; " +
					"use SNYK_OAUTH_CLIENT_ID and SNYK_OAUTH_CLIENT_SECRET, or SNYK_OAUTH_TOKEN",
			)
		}
		if a.hasOAuthClient() && (a.OAuthClientID == "" || a.OAuthClientSecret == "") {
			return fmt.Errorf("both %s and %s are required for OAuth client credentials",
				EnvSnykOAuthClientID, EnvSnykOAuthClientSecret)
		}
		return nil
	}
	return fmt.Errorf(
		"snyk credentials required: set %s, or %s, or %s + %s",
		EnvSnykToken,
		EnvSnykOAuthToken,
		EnvSnykOAuthClientID,
		EnvSnykOAuthClientSecret,
	)
}

func (a SnykAuth) hasOAuthClient() bool {
	return a.OAuthClientID != "" || a.OAuthClientSecret != ""
}

func isGovTenant(tenant string) bool {
	t := strings.ToUpper(strings.TrimSpace(tenant))
	if t == "SNYK-GOV-01" {
		return true
	}
	return strings.Contains(strings.ToLower(tenant), "snykgov.io")
}
