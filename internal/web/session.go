package web

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"net/http"
	"strings"
	"time"

	"github.com/The-IT-Dept/abuse-desk/internal/model"
)

const (
	sessionCookie = "abuse_session"
	flowCookie    = "abuse_auth"
	sessionTTL    = 8 * time.Hour
)

type ctxKey int

const userCtxKey ctxKey = 1

func randToken(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// sign returns value + "." + base64(HMAC(value)). Used for the short-lived
// pre-auth flow cookie so it cannot be tampered with.
func (s *Server) sign(value string) string {
	mac := hmac.New(sha256.New, s.cfg.SessionKey)
	mac.Write([]byte(value))
	return value + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (s *Server) unsign(signed string) (string, bool) {
	i := strings.LastIndexByte(signed, '.')
	if i < 0 {
		return "", false
	}
	value, sig := signed[:i], signed[i+1:]
	mac := hmac.New(sha256.New, s.cfg.SessionKey)
	mac.Write([]byte(value))
	want := mac.Sum(nil)
	got, err := base64.RawURLEncoding.DecodeString(sig)
	if err != nil || subtle.ConstantTimeCompare(want, got) != 1 {
		return "", false
	}
	return value, true
}

func (s *Server) secureCookie() bool {
	return strings.HasPrefix(s.cfg.BaseURL, "https://")
}

func (s *Server) setCookie(w http.ResponseWriter, name, value, path string, ttl time.Duration) {
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     path,
		MaxAge:   int(ttl.Seconds()),
		HttpOnly: true,
		Secure:   s.secureCookie(),
		SameSite: http.SameSiteLaxMode,
	})
}

func (s *Server) clearCookie(w http.ResponseWriter, name, path string) {
	http.SetCookie(w, &http.Cookie{
		Name: name, Value: "", Path: path, MaxAge: -1,
		HttpOnly: true, Secure: s.secureCookie(), SameSite: http.SameSiteLaxMode,
	})
}

// startSession creates a server-side session for the user and sets the cookie.
func (s *Server) startSession(w http.ResponseWriter, r *http.Request, u *model.User) error {
	id := randToken(32)
	now := time.Now()
	if err := s.st.CreateSession(r.Context(), &model.Session{
		ID: id, UserID: u.ID, CreatedAt: now, ExpiresAt: now.Add(sessionTTL),
	}); err != nil {
		return err
	}
	s.setCookie(w, sessionCookie, id, "/", sessionTTL)
	return nil
}

func userFrom(ctx context.Context) *model.User {
	u, _ := ctx.Value(userCtxKey).(*model.User)
	return u
}
