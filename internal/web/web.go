// Package web serves the embedded staff portal. This foundation provides the
// health endpoint, security headers, and a status page; Entra ID sign-in and
// the ticket views are layered on top.
package web

import (
	"context"
	"fmt"
	"net/http"

	"github.com/The-IT-Dept/abuse-desk/internal/config"
	"github.com/The-IT-Dept/abuse-desk/internal/model"
	"github.com/The-IT-Dept/abuse-desk/internal/store"
)

// Server is the portal HTTP server.
type Server struct {
	cfg *config.Config
	st  store.Store
}

// New constructs a Server.
func New(cfg *config.Config, st store.Store) *Server {
	return &Server{cfg: cfg, st: st}
}

// Handler returns the root http.Handler with security headers applied.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.handleHealth)
	mux.HandleFunc("GET /{$}", s.handleIndex)
	return securityHeaders(mux)
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	if err := pingable(r.Context(), s.st); err != nil {
		http.Error(w, "unhealthy", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"status":"ok"}`))
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	open, _ := s.st.CountTickets(r.Context(), model.TicketOpen)
	total, _ := s.st.CountTickets(r.Context(), "")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprintf(w, `<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>abuse-desk</title></head>
<body style="font-family:system-ui;margin:2rem;max-width:40rem">
<h1>abuse-desk</h1>
<p>Standards-based abuse-report processing.</p>
<ul><li>Open tickets: <strong>%d</strong></li><li>Total tickets: <strong>%d</strong></li></ul>
<p>Staff portal sign-in is being wired up.</p>
</body></html>`, open, total)
}

// securityHeaders applies conservative defaults to every response.
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", "default-src 'self'; base-uri 'none'; frame-ancestors 'none'")
		next.ServeHTTP(w, r)
	})
}

func pingable(ctx context.Context, st store.Store) error {
	_, err := st.CountTickets(ctx, "")
	return err
}
