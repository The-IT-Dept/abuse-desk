// Package sqlite is the SQLite-backed implementation of store.Store, using the
// pure-Go modernc.org/sqlite driver (no CGO), so abuse-desk stays a single
// static binary.
package sqlite

import (
	"context"
	"database/sql"
	_ "embed"
	"encoding/json"
	"net/netip"
	"time"

	"github.com/The-IT-Dept/abuse-desk/internal/model"
	"github.com/The-IT-Dept/abuse-desk/internal/store"
	_ "modernc.org/sqlite"
)

//go:embed schema.sql
var schemaSQL string

// Fixed-width UTC timestamp layout: lexically ordered and Postgres-parseable.
const tsLayout = "2006-01-02 15:04:05.000000"

func tfmt(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(tsLayout)
}

func tparse(s string) time.Time {
	if s == "" {
		return time.Time{}
	}
	t, _ := time.Parse(tsLayout, s)
	return t
}

// Store is a SQLite-backed store.Store.
type Store struct {
	db *sql.DB
}

var _ store.Store = (*Store)(nil)

// Open opens (creating if needed) the database at path.
func Open(path string) (*Store, error) {
	dsn := "file:" + path + "?_pragma=busy_timeout(5000)&_pragma=foreign_keys(on)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	// modernc sqlite + a single writer keeps per-connection PRAGMAs and locking
	// trivially correct for this workload.
	db.SetMaxOpenConns(1)
	if err := db.Ping(); err != nil {
		return nil, err
	}
	return &Store{db: db}, nil
}

// Migrate creates the schema if absent.
func (s *Store) Migrate(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, schemaSQL)
	return err
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

// SaveReport inserts a report and returns its ID.
func (s *Store) SaveReport(ctx context.Context, r *model.Report) (int64, error) {
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO reports(received_at,mailbox,message_id,sender,subject,raw_path,parser,status,error)
		 VALUES(?,?,?,?,?,?,?,?,?)`,
		tfmt(r.ReceivedAt), r.Mailbox, r.MessageID, r.From, r.Subject, r.RawPath, r.Parser, string(r.Status), r.Error)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// UpdateReportStatus updates a report's status/parser/error.
func (s *Store) UpdateReportStatus(ctx context.Context, id int64, status model.ReportStatus, parser, errMsg string) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE reports SET status=?, parser=?, error=? WHERE id=?`,
		string(status), parser, errMsg, id)
	return err
}

// SaveEvent inserts an event and returns its ID.
func (s *Store) SaveEvent(ctx context.Context, e *model.Event) (int64, error) {
	fields := e.Fields
	if fields == nil {
		fields = map[string]string{}
	}
	fj, _ := json.Marshal(fields)
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO events(report_id,ticket_id,class,type,feed,source_ip,domain,uri,port,protocol,occurred_at,description,fields)
		 VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		e.ReportID, e.TicketID, string(e.Class), e.Type, e.Feed, e.SourceIP, e.Domain, e.URI, e.Port, e.Protocol,
		tfmt(e.OccurredAt), e.Description, string(fj))
	if err != nil {
		return 0, err
	}
	id, err := res.LastInsertId()
	if err == nil {
		e.ID = id
	}
	return id, err
}

// CorrelateTicket finds-or-creates the open ticket for an event.
func (s *Store) CorrelateTicket(ctx context.Context, e *model.Event) (int64, error) {
	now := time.Now().UTC()
	occurred := e.OccurredAt
	if occurred.IsZero() {
		occurred = now
	}

	var (
		id    int64
		query string
		arg   string
	)
	switch {
	case e.SourceIP != "":
		query = `SELECT id FROM tickets WHERE ip=? AND class=? AND status=? ORDER BY id LIMIT 1`
		arg = e.SourceIP
	case e.Domain != "":
		query = `SELECT id FROM tickets WHERE domain=? AND class=? AND status=? ORDER BY id LIMIT 1`
		arg = e.Domain
	default:
		query = `SELECT id FROM tickets WHERE ip='' AND domain='' AND class=? AND status=? ORDER BY id LIMIT 1`
	}

	var row *sql.Row
	if arg != "" {
		row = s.db.QueryRowContext(ctx, query, arg, string(e.Class), string(model.TicketOpen))
	} else {
		row = s.db.QueryRowContext(ctx, query, string(e.Class), string(model.TicketOpen))
	}
	switch err := row.Scan(&id); err {
	case nil:
		_, uerr := s.db.ExecContext(ctx,
			`UPDATE tickets SET event_count=event_count+1, last_seen=max(last_seen,?), updated_at=? WHERE id=?`,
			tfmt(occurred), tfmt(now), id)
		return id, uerr
	case sql.ErrNoRows:
		contactID, _ := s.ResolveContact(ctx, e.SourceIP, e.Domain)
		res, ierr := s.db.ExecContext(ctx,
			`INSERT INTO tickets(ip,domain,class,type,status,contact_id,event_count,first_seen,last_seen,created_at,updated_at)
			 VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
			e.SourceIP, e.Domain, string(e.Class), e.Type, string(model.TicketOpen), contactID, 1,
			tfmt(occurred), tfmt(occurred), tfmt(now), tfmt(now))
		if ierr != nil {
			return 0, ierr
		}
		return res.LastInsertId()
	default:
		return 0, err
	}
}

// LinkEventTicket associates an event with its ticket.
func (s *Store) LinkEventTicket(ctx context.Context, eventID, ticketID int64) error {
	_, err := s.db.ExecContext(ctx, `UPDATE events SET ticket_id=? WHERE id=?`, ticketID, eventID)
	return err
}

// AddEvidence stores evidence.
func (s *Store) AddEvidence(ctx context.Context, ev *model.Evidence) (int64, error) {
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO evidence(event_id,ticket_id,filename,media_type,content,created_at) VALUES(?,?,?,?,?,?)`,
		ev.EventID, ev.TicketID, ev.Filename, ev.MediaType, ev.Content, tfmt(time.Now()))
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// ResolveContact returns a contact ID for the IP (by netblock) or domain, else 0.
func (s *Store) ResolveContact(ctx context.Context, ip, domain string) (int64, error) {
	if ip != "" {
		if addr, err := netip.ParseAddr(ip); err == nil {
			rows, qerr := s.db.QueryContext(ctx, `SELECT cidr, contact_id FROM netblocks`)
			if qerr == nil {
				defer rows.Close()
				for rows.Next() {
					var cidr string
					var cid int64
					if rows.Scan(&cidr, &cid) == nil {
						if pfx, perr := netip.ParsePrefix(cidr); perr == nil && pfx.Contains(addr) {
							return cid, nil
						}
					}
				}
			}
		}
	}
	if domain != "" {
		var cid int64
		err := s.db.QueryRowContext(ctx, `SELECT contact_id FROM domains WHERE name=? LIMIT 1`, domain).Scan(&cid)
		if err == nil {
			return cid, nil
		}
	}
	return 0, nil
}

func scanTicket(sc interface{ Scan(...any) error }) (model.Ticket, error) {
	var t model.Ticket
	var class, status string
	var first, last, created, updated string
	err := sc.Scan(&t.ID, &t.IP, &t.Domain, &class, &t.Type, &status, &t.ContactID, &t.EventCount,
		&first, &last, &created, &updated)
	t.Class = model.EventClass(class)
	t.Status = model.TicketStatus(status)
	t.FirstSeen, t.LastSeen = tparse(first), tparse(last)
	t.CreatedAt, t.UpdatedAt = tparse(created), tparse(updated)
	return t, err
}

const ticketCols = `id,ip,domain,class,type,status,contact_id,event_count,first_seen,last_seen,created_at,updated_at`

// ListTickets returns tickets matching the filter, newest activity first.
func (s *Store) ListTickets(ctx context.Context, f store.TicketFilter) ([]model.Ticket, error) {
	q := `SELECT ` + ticketCols + ` FROM tickets WHERE 1=1`
	var args []any
	if f.Status != "" {
		q += ` AND status=?`
		args = append(args, string(f.Status))
	}
	if f.Class != "" {
		q += ` AND class=?`
		args = append(args, string(f.Class))
	}
	limit := f.Limit
	if limit <= 0 {
		limit = 100
	}
	q += ` ORDER BY last_seen DESC, id DESC LIMIT ? OFFSET ?`
	args = append(args, limit, f.Offset)

	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.Ticket
	for rows.Next() {
		t, serr := scanTicket(rows)
		if serr != nil {
			return nil, serr
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// GetTicket returns one ticket by ID.
func (s *Store) GetTicket(ctx context.Context, id int64) (*model.Ticket, error) {
	t, err := scanTicket(s.db.QueryRowContext(ctx, `SELECT `+ticketCols+` FROM tickets WHERE id=?`, id))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &t, nil
}

// ListEvents returns the events linked to a ticket.
func (s *Store) ListEvents(ctx context.Context, ticketID int64) ([]model.Event, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id,report_id,ticket_id,class,type,feed,source_ip,domain,uri,port,protocol,occurred_at,description,fields
		 FROM events WHERE ticket_id=? ORDER BY occurred_at DESC, id DESC`, ticketID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.Event
	for rows.Next() {
		var e model.Event
		var class, occurred, fields string
		if err := rows.Scan(&e.ID, &e.ReportID, &e.TicketID, &class, &e.Type, &e.Feed, &e.SourceIP, &e.Domain,
			&e.URI, &e.Port, &e.Protocol, &occurred, &e.Description, &fields); err != nil {
			return nil, err
		}
		e.Class = model.EventClass(class)
		e.OccurredAt = tparse(occurred)
		_ = json.Unmarshal([]byte(fields), &e.Fields)
		out = append(out, e)
	}
	return out, rows.Err()
}

// CountTickets counts tickets, optionally by status.
func (s *Store) CountTickets(ctx context.Context, status model.TicketStatus) (int, error) {
	var n int
	var err error
	if status == "" {
		err = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM tickets`).Scan(&n)
	} else {
		err = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM tickets WHERE status=?`, string(status)).Scan(&n)
	}
	return n, err
}

// UpsertUser creates or updates a user by OIDC subject and returns it.
func (s *Store) UpsertUser(ctx context.Context, subject, email, name string) (*model.User, error) {
	now := tfmt(time.Now())
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO users(subject,email,name,role,created_at,last_login) VALUES(?,?,?,?,?,?)
		 ON CONFLICT(subject) DO UPDATE SET email=excluded.email, name=excluded.name, last_login=excluded.last_login`,
		subject, email, name, "staff", now, now)
	if err != nil {
		return nil, err
	}
	var u model.User
	var created, last string
	err = s.db.QueryRowContext(ctx,
		`SELECT id,subject,email,name,role,created_at,last_login FROM users WHERE subject=?`, subject).
		Scan(&u.ID, &u.Subject, &u.Email, &u.Name, &u.Role, &created, &last)
	if err != nil {
		return nil, err
	}
	u.CreatedAt, u.LastLogin = tparse(created), tparse(last)
	return &u, nil
}

// CreateSession stores a session.
func (s *Store) CreateSession(ctx context.Context, sess *model.Session) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO sessions(id,user_id,created_at,expires_at) VALUES(?,?,?,?)`,
		sess.ID, sess.UserID, tfmt(sess.CreatedAt), tfmt(sess.ExpiresAt))
	return err
}

// GetSession returns the session and its user, or (nil,nil,nil) if missing/expired.
func (s *Store) GetSession(ctx context.Context, id string) (*model.Session, *model.User, error) {
	var sess model.Session
	var u model.User
	var created, expires, ucreated, ulast string
	err := s.db.QueryRowContext(ctx,
		`SELECT s.id,s.user_id,s.created_at,s.expires_at,u.id,u.subject,u.email,u.name,u.role,u.created_at,u.last_login
		 FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.id=?`, id).
		Scan(&sess.ID, &sess.UserID, &created, &expires, &u.ID, &u.Subject, &u.Email, &u.Name, &u.Role, &ucreated, &ulast)
	if err == sql.ErrNoRows {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	sess.CreatedAt, sess.ExpiresAt = tparse(created), tparse(expires)
	if time.Now().After(sess.ExpiresAt) {
		_ = s.DeleteSession(ctx, id)
		return nil, nil, nil
	}
	u.CreatedAt, u.LastLogin = tparse(ucreated), tparse(ulast)
	return &sess, &u, nil
}

// DeleteSession removes a session.
func (s *Store) DeleteSession(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE id=?`, id)
	return err
}
