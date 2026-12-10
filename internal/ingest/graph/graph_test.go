package graph

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/The-IT-Dept/abuse-desk/internal/parse"
	"github.com/The-IT-Dept/abuse-desk/internal/parse/arf"
	"github.com/The-IT-Dept/abuse-desk/internal/pipeline"
	"github.com/The-IT-Dept/abuse-desk/internal/store"
	"github.com/The-IT-Dept/abuse-desk/internal/store/sqlite"
)

const arfSample = "From: fbl@report.example.net\r\n" +
	"To: abuse@provider.example\r\n" +
	"Subject: abuse report\r\n" +
	"MIME-Version: 1.0\r\n" +
	"Content-Type: multipart/report; report-type=feedback-report; boundary=\"b1\"\r\n\r\n" +
	"--b1\r\n" +
	"Content-Type: text/plain\r\n\r\nhuman readable part\r\n" +
	"--b1\r\n" +
	"Content-Type: message/feedback-report\r\n\r\n" +
	"Feedback-Type: abuse\r\nVersion: 1\r\nSource-IP: 203.0.113.9\r\nReported-Domain: bad.example\r\n\r\n" +
	"--b1\r\n" +
	"Content-Type: message/rfc822\r\n\r\nFrom: s@bad.example\r\nSubject: x\r\n\r\nbody\r\n" +
	"--b1--\r\n"

func mockGraph(t *testing.T) (*httptest.Server, *int) {
	t.Helper()
	moves := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		switch {
		case strings.HasSuffix(p, "/mailFolders") && r.URL.Query().Get("$filter") != "":
			w.Write([]byte(`{"value":[{"id":"PROCESSED"}]}`))
		case strings.Contains(p, "/mailFolders/inbox/messages"):
			w.Write([]byte(`{"value":[{"id":"MSG1","subject":"abuse report","internetMessageId":"<m1@x>","receivedDateTime":"2026-12-01T10:14:58Z","from":{"emailAddress":{"address":"fbl@report.example.net"}}}]}`))
		case strings.HasSuffix(p, "/$value"):
			w.Header().Set("Content-Type", "text/plain")
			w.Write([]byte(arfSample))
		case strings.HasSuffix(p, "/move"):
			moves++
			w.WriteHeader(http.StatusCreated)
			w.Write([]byte(`{"id":"MOVED"}`))
		default:
			t.Logf("unexpected request: %s %s", r.Method, p)
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &moves
}

func TestPollOnceIngestsAndMoves(t *testing.T) {
	ctx := context.Background()
	srv, moves := mockGraph(t)

	st, err := sqlite.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	reg := parse.NewRegistry()
	reg.Register(arf.New())
	proc := &pipeline.Processor{Store: st, Registry: reg, StorageDir: t.TempDir()}

	c := &Client{
		mailbox:  "abuse@test",
		base:     srv.URL,
		http:     srv.Client(),
		getToken: func(context.Context) (string, error) { return "test-token", nil },
	}

	n, err := c.PollOnce(ctx, proc, 25)
	if err != nil {
		t.Fatalf("poll: %v", err)
	}
	if n != 1 {
		t.Fatalf("processed: want 1, got %d", n)
	}
	if *moves != 1 {
		t.Errorf("expected 1 message moved to processed folder, got %d", *moves)
	}
	tickets, _ := st.ListTickets(ctx, store.TicketFilter{})
	if len(tickets) != 1 || tickets[0].IP != "203.0.113.9" {
		t.Fatalf("expected one ticket for 203.0.113.9, got %+v", tickets)
	}
}

func TestPollOnceAuthError(t *testing.T) {
	ctx := context.Background()
	c := &Client{
		mailbox:  "abuse@test",
		base:     "http://127.0.0.1:0",
		http:     http.DefaultClient,
		getToken: func(context.Context) (string, error) { return "", context.DeadlineExceeded },
	}
	if _, err := c.PollOnce(ctx, &pipeline.Processor{}, 25); err == nil {
		t.Fatal("expected error when token acquisition fails")
	}
}
