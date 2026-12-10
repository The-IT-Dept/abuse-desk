// Package config loads runtime configuration from the environment.
//
// No secrets are ever read from or written to the repository; operational
// values (Entra client secret, Graph certificate path) come from the
// environment, typically sourced from an out-of-tree env file or a secret
// store.
package config

import (
	"encoding/hex"
	"fmt"
	"os"
	"strings"
)

// Config is the fully-resolved runtime configuration.
type Config struct {
	ListenAddr string
	BaseURL    string
	DBPath     string
	StorageDir string

	Mailbox string

	// Entra ID OIDC — staff portal sign-in (confidential client).
	TenantID     string
	PortalAppID  string
	PortalSecret string

	// Microsoft Graph app-only — mailbox ingestion (certificate auth).
	IngestAppID   string
	IngestCertPEM string

	// SessionKey signs/encrypts session cookies; 32+ bytes required to serve.
	SessionKey []byte

	// DevAuth enables an insecure local login shortcut. Never enable in prod.
	DevAuth bool
}

func env(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

// Load reads configuration from the environment, applying defaults.
func Load() *Config {
	c := &Config{
		ListenAddr:    env("ABUSE_LISTEN", ":8080"),
		BaseURL:       strings.TrimRight(env("ABUSE_BASE_URL", "http://localhost:8080"), "/"),
		DBPath:        env("ABUSE_DB", "abuse-desk.db"),
		StorageDir:    env("ABUSE_STORAGE", "data/raw"),
		Mailbox:       env("ABUSE_MAILBOX", ""),
		TenantID:      env("AZURE_TENANT_ID", ""),
		PortalAppID:   env("PORTAL_APP_ID", ""),
		PortalSecret:  env("PORTAL_CLIENT_SECRET", ""),
		IngestAppID:   env("INGEST_APP_ID", ""),
		IngestCertPEM: env("INGEST_CERT_PEM", ""),
		DevAuth:       strings.EqualFold(env("ABUSE_DEV_AUTH", ""), "true"),
	}
	if sk := env("ABUSE_SESSION_KEY", ""); sk != "" {
		if b, err := hex.DecodeString(sk); err == nil {
			c.SessionKey = b
		} else {
			c.SessionKey = []byte(sk)
		}
	}
	return c
}

// ValidateForServe checks the configuration required to run the portal.
func (c *Config) ValidateForServe() error {
	if len(c.SessionKey) < 32 && !c.DevAuth {
		return fmt.Errorf("ABUSE_SESSION_KEY must be >= 32 bytes (set ABUSE_DEV_AUTH=true for local dev only)")
	}
	if !c.DevAuth {
		for k, v := range map[string]string{
			"AZURE_TENANT_ID":      c.TenantID,
			"PORTAL_APP_ID":        c.PortalAppID,
			"PORTAL_CLIENT_SECRET": c.PortalSecret,
		} {
			if v == "" {
				return fmt.Errorf("%s is required to serve the portal (or set ABUSE_DEV_AUTH=true for local dev)", k)
			}
		}
	}
	return nil
}
