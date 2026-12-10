// Package model holds the core domain types for abuse-report processing.
//
// The pipeline is: a raw inbound mail becomes a [Report]; a parser extracts
// one or more normalized [Event]s from it; events are correlated into
// [Ticket]s (one per responsible party + abuse class); [Evidence] is the
// material that proves an event.
package model

import "time"

// ReportStatus tracks an inbound message through the pipeline.
type ReportStatus string

const (
	ReportReceived ReportStatus = "received" // stored, not yet parsed
	ReportParsed   ReportStatus = "parsed"   // a parser produced events
	ReportUnparsed ReportStatus = "unparsed" // no parser recognized it
	ReportFailed   ReportStatus = "failed"   // parsing errored
)

// Report is a single inbound message received at the abuse mailbox.
type Report struct {
	ID         int64
	ReceivedAt time.Time
	Mailbox    string
	MessageID  string
	From       string
	Subject    string
	RawPath    string // path to the stored raw RFC822 message
	Parser     string // name of the parser that handled it, if any
	Status     ReportStatus
	Error      string
}

// EventClass is the normalized category of an abuse event. Parsers map their
// source-specific taxonomies onto this small, stable set.
type EventClass string

const (
	ClassSpam      EventClass = "spam"
	ClassPhishing  EventClass = "phishing"
	ClassMalware   EventClass = "malware"
	ClassBotnet    EventClass = "botnet"
	ClassScan      EventClass = "scan"
	ClassDDoS      EventClass = "ddos"
	ClassVuln      EventClass = "vulnerable"
	ClassCopyright EventClass = "copyright"
	ClassFraud     EventClass = "fraud"
	ClassDMARCFail EventClass = "dmarc-failure"
	ClassOther     EventClass = "other"
)

// Event is one normalized abuse observation extracted from a report.
type Event struct {
	ID          int64
	ReportID    int64
	TicketID    int64
	Class       EventClass
	Type        string // "ABUSE" or "INFO"
	Feed        string // originating feed/parser, e.g. "arf", "shadowserver"
	SourceIP    string
	Domain      string
	URI         string
	Port        int
	Protocol    string
	OccurredAt  time.Time
	Description string
	Fields      map[string]string // raw normalized fields, stored as JSON
}

// TicketStatus is the lifecycle state of a ticket.
type TicketStatus string

const (
	TicketOpen     TicketStatus = "open"
	TicketResolved TicketStatus = "resolved"
	TicketClosed   TicketStatus = "closed"
)

// Ticket correlates events about the same (identifier, class) to a contact.
type Ticket struct {
	ID         int64
	IP         string
	Domain     string
	Class      EventClass
	Type       string
	Status     TicketStatus
	ContactID  int64
	EventCount int
	FirstSeen  time.Time
	LastSeen   time.Time
	CreatedAt  time.Time
	UpdatedAt  time.Time
}

// Evidence is material supporting an event/ticket (e.g. the original message).
type Evidence struct {
	ID        int64
	EventID   int64
	TicketID  int64
	Filename  string
	MediaType string
	Content   []byte
	CreatedAt time.Time
}

// Contact is a responsible party for an IP range or domain.
type Contact struct {
	ID        int64
	Name      string
	Email     string
	Reference string
	Source    string // "netblock" | "domain" | "fallback" | "manual"
	CreatedAt time.Time
}

// User is a staff member who signs in to the portal (via Entra ID).
type User struct {
	ID        int64
	Subject   string // OIDC subject claim
	Email     string
	Name      string
	Role      string // "admin" | "staff"
	CreatedAt time.Time
	LastLogin time.Time
}

// Session is a server-side portal session.
type Session struct {
	ID        string
	UserID    int64
	CreatedAt time.Time
	ExpiresAt time.Time
}
