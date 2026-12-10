package sqlite

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/The-IT-Dept/abuse-desk/internal/model"
	"github.com/The-IT-Dept/abuse-desk/internal/store"
)

func newTestStore(t *testing.T) *Store {
	t.Helper()
	st, err := Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if err := st.Migrate(context.Background()); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

func TestCorrelateAndTimestampRoundTrip(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)

	t1 := time.Date(2026, 12, 1, 10, 14, 58, 0, time.UTC)
	ev := &model.Event{Class: model.ClassSpam, Type: "ABUSE", Feed: "arf", SourceIP: "192.0.2.44", OccurredAt: t1}
	if _, err := st.SaveEvent(ctx, ev); err != nil {
		t.Fatalf("save event: %v", err)
	}
	tid, err := st.CorrelateTicket(ctx, ev)
	if err != nil {
		t.Fatalf("correlate: %v", err)
	}

	tickets, err := st.ListTickets(ctx, store.TicketFilter{})
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(tickets) != 1 {
		t.Fatalf("want 1 ticket, got %d", len(tickets))
	}
	got := tickets[0]
	// The regression guard: timestamps must survive the write→read round trip.
	if !got.LastSeen.Equal(t1) {
		t.Errorf("last_seen round trip: want %s, got %s", t1, got.LastSeen)
	}
	if !got.FirstSeen.Equal(t1) {
		t.Errorf("first_seen round trip: want %s, got %s", t1, got.FirstSeen)
	}
	if got.EventCount != 1 {
		t.Errorf("event_count: want 1, got %d", got.EventCount)
	}

	// A later event about the same (ip,class) must fold into the same ticket
	// and advance last_seen.
	t2 := t1.Add(48 * time.Hour)
	ev2 := &model.Event{Class: model.ClassSpam, Type: "ABUSE", SourceIP: "192.0.2.44", OccurredAt: t2}
	st.SaveEvent(ctx, ev2)
	tid2, err := st.CorrelateTicket(ctx, ev2)
	if err != nil {
		t.Fatalf("correlate 2: %v", err)
	}
	if tid2 != tid {
		t.Errorf("expected same ticket, got %d and %d", tid, tid2)
	}
	tk, _ := st.GetTicket(ctx, tid)
	if tk.EventCount != 2 {
		t.Errorf("event_count after fold: want 2, got %d", tk.EventCount)
	}
	if !tk.LastSeen.Equal(t2) {
		t.Errorf("last_seen after fold: want %s, got %s", t2, tk.LastSeen)
	}

	// A different class opens a separate ticket.
	ev3 := &model.Event{Class: model.ClassScan, Type: "ABUSE", SourceIP: "192.0.2.44", OccurredAt: t2}
	st.SaveEvent(ctx, ev3)
	if _, err := st.CorrelateTicket(ctx, ev3); err != nil {
		t.Fatalf("correlate 3: %v", err)
	}
	if n, _ := st.CountTickets(ctx, model.TicketOpen); n != 2 {
		t.Errorf("want 2 open tickets, got %d", n)
	}
}

func TestContactResolutionByNetblock(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	// Seed a contact + netblock directly.
	if _, err := st.db.ExecContext(ctx, `INSERT INTO contacts(id,name,email,source,created_at) VALUES(1,'Cust','abuse@cust.example','netblock',?)`, tfmt(time.Now())); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.ExecContext(ctx, `INSERT INTO netblocks(cidr,contact_id) VALUES('192.0.2.0/24',1)`); err != nil {
		t.Fatal(err)
	}
	cid, err := st.ResolveContact(ctx, "192.0.2.44", "")
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if cid != 1 {
		t.Errorf("want contact 1 for in-range IP, got %d", cid)
	}
	if cid, _ := st.ResolveContact(ctx, "198.51.100.1", ""); cid != 0 {
		t.Errorf("want no contact for out-of-range IP, got %d", cid)
	}
}

func TestUserAndSessionLifecycle(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)

	u, err := st.UpsertUser(ctx, "sub-123", "staff@theitdept.au", "A Staffer")
	if err != nil {
		t.Fatalf("upsert user: %v", err)
	}
	if u.ID == 0 || u.Email != "staff@theitdept.au" {
		t.Fatalf("unexpected user: %+v", u)
	}

	sess := &model.Session{ID: "sess-abc", UserID: u.ID, CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour)}
	if err := st.CreateSession(ctx, sess); err != nil {
		t.Fatalf("create session: %v", err)
	}
	gotSess, gotUser, err := st.GetSession(ctx, "sess-abc")
	if err != nil || gotSess == nil || gotUser == nil {
		t.Fatalf("get session: sess=%v user=%v err=%v", gotSess, gotUser, err)
	}
	if gotUser.Subject != "sub-123" {
		t.Errorf("session user subject: want sub-123, got %s", gotUser.Subject)
	}

	// Expired sessions are treated as absent.
	exp := &model.Session{ID: "sess-old", UserID: u.ID, CreatedAt: time.Now().Add(-2 * time.Hour), ExpiresAt: time.Now().Add(-time.Hour)}
	st.CreateSession(ctx, exp)
	if s, _, _ := st.GetSession(ctx, "sess-old"); s != nil {
		t.Error("expired session should not be returned")
	}

	st.DeleteSession(ctx, "sess-abc")
	if s, _, _ := st.GetSession(ctx, "sess-abc"); s != nil {
		t.Error("deleted session should not be returned")
	}
}
