// Package web serves the embedded staff portal: Entra ID sign-in, a ticket
// dashboard, and ticket detail. All assets are embedded, so the binary is
// fully self-contained.
package web

import (
	"context"
	"embed"
	"html/template"
	"net/http"

	"github.com/The-IT-Dept/abuse-desk/internal/config"
	"github.com/The-IT-Dept/abuse-desk/internal/model"
	"github.com/The-IT-Dept/abuse-desk/internal/store"
)

//go:embed templates/*.html static/*
var assets embed.FS

// Server is the portal HTTP server.
type Server struct {
	cfg  *config.Config
	st   store.Store
	tmpl *template.Template
	auth *authenticator
}

// New constructs the portal. When not in DevAuth mode it performs Entra OIDC
// discovery, so it may return an error if Azure is unreachable/misconfigured.
func New(cfg *config.Config, st store.Store) (*Server, error) {
	tmpl, err := template.ParseFS(assets, "templates/*.html")
	if err != nil {
		return nil, err
	}
	s := &Server{cfg: cfg, st: st, tmpl: tmpl}
	if !cfg.DevAuth {
		auth, err := newAuthenticator(context.Background(), cfg)
		if err != nil {
			return nil, err
		}
		s.auth = auth
	}
	return s, nil
}

// Handler returns the root handler with security headers applied.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.handleHealth)

	static, _ := fsSub(assets, "static")
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServer(http.FS(static))))

	if s.auth != nil {
		mux.HandleFunc("GET /auth/login", s.handleLogin)
		mux.HandleFunc("GET /auth/callback", s.handleCallback)
	}
	mux.HandleFunc("GET /auth/logout", s.handleLogout)

	mux.HandleFunc("GET /{$}", s.requireAuth(s.handleDashboard))
	mux.HandleFunc("GET /tickets", s.requireAuth(s.handleDashboard))
	mux.HandleFunc("GET /tickets/{id}", s.requireAuth(s.handleTicket))

	return securityHeaders(mux)
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	if _, err := s.st.CountTickets(r.Context(), ""); err != nil {
		http.Error(w, "unhealthy", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"status":"ok"}`))
}

type dashboardData struct {
	User    *model.User
	Open    int
	Total   int
	Tickets []model.Ticket
}

func (s *Server) handleDashboard(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	open, _ := s.st.CountTickets(ctx, model.TicketOpen)
	total, _ := s.st.CountTickets(ctx, "")
	tickets, err := s.st.ListTickets(ctx, store.TicketFilter{Limit: 200})
	if err != nil {
		http.Error(w, "query error", http.StatusInternalServerError)
		return
	}
	s.render(w, "tickets.html", dashboardData{User: userFrom(ctx), Open: open, Total: total, Tickets: tickets})
}

type ticketData struct {
	User     *model.User
	Ticket   *model.Ticket
	Events   []model.Event
	Contact  *model.Contact
	Identity string
}

func (s *Server) handleTicket(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := parseID(r.PathValue("id"))
	t, err := s.st.GetTicket(ctx, id)
	if err != nil {
		http.Error(w, "query error", http.StatusInternalServerError)
		return
	}
	if t == nil {
		http.NotFound(w, r)
		return
	}
	events, _ := s.st.ListEvents(ctx, id)
	identity := t.IP
	if identity == "" {
		identity = t.Domain
	}
	s.render(w, "ticket.html", ticketData{User: userFrom(ctx), Ticket: t, Events: events, Identity: identity})
}

func (s *Server) render(w http.ResponseWriter, name string, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.tmpl.ExecuteTemplate(w, name, data); err != nil {
		http.Error(w, "render error", http.StatusInternalServerError)
	}
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", "default-src 'self'; style-src 'self'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'; form-action 'self' https://login.microsoftonline.com")
		next.ServeHTTP(w, r)
	})
}
