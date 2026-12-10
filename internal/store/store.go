// Package store defines the persistence contract for abuse-desk. The SQLite
// implementation lives in store/sqlite; the interface keeps a Postgres (or
// other) backend a drop-in replacement.
package store

import (
	"context"

	"github.com/The-IT-Dept/abuse-desk/internal/model"
)

// TicketFilter narrows ListTickets.
type TicketFilter struct {
	Status model.TicketStatus // "" = any
	Class  model.EventClass   // "" = any
	Limit  int                // 0 = default
	Offset int
}

// Store is the full persistence surface used by the pipeline and portal.
type Store interface {
	Migrate(ctx context.Context) error
	Close() error

	SaveReport(ctx context.Context, r *model.Report) (int64, error)
	UpdateReportStatus(ctx context.Context, id int64, status model.ReportStatus, parser, errMsg string) error

	SaveEvent(ctx context.Context, e *model.Event) (int64, error)
	// CorrelateTicket finds an open ticket matching the event's identifier and
	// class, or creates one (resolving the contact). Returns the ticket ID.
	CorrelateTicket(ctx context.Context, e *model.Event) (int64, error)
	LinkEventTicket(ctx context.Context, eventID, ticketID int64) error
	AddEvidence(ctx context.Context, ev *model.Evidence) (int64, error)

	// ResolveContact returns the contact ID for an IP (by netblock) or domain,
	// or 0 if none is known.
	ResolveContact(ctx context.Context, ip, domain string) (int64, error)

	ListTickets(ctx context.Context, f TicketFilter) ([]model.Ticket, error)
	GetTicket(ctx context.Context, id int64) (*model.Ticket, error)
	ListEvents(ctx context.Context, ticketID int64) ([]model.Event, error)
	CountTickets(ctx context.Context, status model.TicketStatus) (int, error)

	UpsertUser(ctx context.Context, subject, email, name string) (*model.User, error)
	CreateSession(ctx context.Context, s *model.Session) error
	GetSession(ctx context.Context, id string) (*model.Session, *model.User, error)
	DeleteSession(ctx context.Context, id string) error
}
