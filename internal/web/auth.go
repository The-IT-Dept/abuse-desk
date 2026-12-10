package web

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/The-IT-Dept/abuse-desk/internal/config"
	"github.com/The-IT-Dept/abuse-desk/internal/model"
	"golang.org/x/oauth2"
)

// authenticator wraps Entra ID OIDC.
type authenticator struct {
	provider *oidc.Provider
	verifier *oidc.IDTokenVerifier
	oauth    oauth2.Config
}

func newAuthenticator(ctx context.Context, cfg *config.Config) (*authenticator, error) {
	issuer := fmt.Sprintf("https://login.microsoftonline.com/%s/v2.0", cfg.TenantID)
	provider, err := oidc.NewProvider(ctx, issuer)
	if err != nil {
		return nil, fmt.Errorf("oidc discovery: %w", err)
	}
	return &authenticator{
		provider: provider,
		verifier: provider.Verifier(&oidc.Config{ClientID: cfg.PortalAppID}),
		oauth: oauth2.Config{
			ClientID:     cfg.PortalAppID,
			ClientSecret: cfg.PortalSecret,
			Endpoint:     provider.Endpoint(),
			RedirectURL:  cfg.BaseURL + "/auth/callback",
			Scopes:       []string{oidc.ScopeOpenID, "profile", "email"},
		},
	}, nil
}

// handleLogin starts the OIDC authorization-code flow (with PKCE).
func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	state := randToken(24)
	nonce := randToken(24)
	verifier := oauth2.GenerateVerifier()
	// Bind state+nonce+verifier to the browser in a signed, short-lived cookie.
	s.setCookie(w, flowCookie, s.sign(strings.Join([]string{state, nonce, verifier}, "|")), "/auth", 10*60)
	url := s.auth.oauth.AuthCodeURL(state, oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier))
	http.Redirect(w, r, url, http.StatusFound)
}

// handleCallback completes the flow: validates state, exchanges the code,
// verifies the ID token, provisions the user, and starts a session.
func (s *Server) handleCallback(w http.ResponseWriter, r *http.Request) {
	c, err := r.Cookie(flowCookie)
	if err != nil {
		http.Error(w, "missing auth flow", http.StatusBadRequest)
		return
	}
	payload, ok := s.unsign(c.Value)
	if !ok {
		http.Error(w, "invalid auth flow", http.StatusBadRequest)
		return
	}
	parts := strings.Split(payload, "|")
	if len(parts) != 3 {
		http.Error(w, "invalid auth flow", http.StatusBadRequest)
		return
	}
	state, nonce, verifier := parts[0], parts[1], parts[2]
	s.clearCookie(w, flowCookie, "/auth")

	if subtleConstTimeEq(r.URL.Query().Get("state"), state) != true {
		http.Error(w, "state mismatch", http.StatusBadRequest)
		return
	}

	oauth2Token, err := s.auth.oauth.Exchange(r.Context(), r.URL.Query().Get("code"), oauth2.VerifierOption(verifier))
	if err != nil {
		http.Error(w, "token exchange failed", http.StatusBadGateway)
		return
	}
	rawID, ok := oauth2Token.Extra("id_token").(string)
	if !ok {
		http.Error(w, "no id_token", http.StatusBadGateway)
		return
	}
	idToken, err := s.auth.verifier.Verify(r.Context(), rawID)
	if err != nil {
		http.Error(w, "id_token verification failed", http.StatusBadGateway)
		return
	}
	if idToken.Nonce != nonce {
		http.Error(w, "nonce mismatch", http.StatusBadRequest)
		return
	}
	var claims struct {
		Sub        string `json:"sub"`
		Email      string `json:"email"`
		UPN        string `json:"preferred_username"`
		Name       string `json:"name"`
	}
	if err := idToken.Claims(&claims); err != nil {
		http.Error(w, "claims error", http.StatusBadGateway)
		return
	}
	email := claims.Email
	if email == "" {
		email = claims.UPN
	}
	u, err := s.st.UpsertUser(r.Context(), claims.Sub, email, claims.Name)
	if err != nil {
		http.Error(w, "user provisioning failed", http.StatusInternalServerError)
		return
	}
	if err := s.startSession(w, r, u); err != nil {
		http.Error(w, "session error", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/", http.StatusFound)
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookie); err == nil {
		_ = s.st.DeleteSession(r.Context(), c.Value)
	}
	s.clearCookie(w, sessionCookie, "/")
	http.Redirect(w, r, "/auth/login", http.StatusFound)
}

// requireAuth is middleware that admits only authenticated staff.
func (s *Server) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.cfg.DevAuth {
			ctx := context.WithValue(r.Context(), userCtxKey,
				&model.User{ID: 0, Email: "dev@localhost", Name: "Dev User", Role: "admin"})
			next(w, r.WithContext(ctx))
			return
		}
		c, err := r.Cookie(sessionCookie)
		if err != nil {
			http.Redirect(w, r, "/auth/login", http.StatusFound)
			return
		}
		_, user, err := s.st.GetSession(r.Context(), c.Value)
		if err != nil || user == nil {
			s.clearCookie(w, sessionCookie, "/")
			http.Redirect(w, r, "/auth/login", http.StatusFound)
			return
		}
		next(w, r.WithContext(context.WithValue(r.Context(), userCtxKey, user)))
	}
}

func subtleConstTimeEq(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	var v byte
	for i := 0; i < len(a); i++ {
		v |= a[i] ^ b[i]
	}
	return v == 0
}
