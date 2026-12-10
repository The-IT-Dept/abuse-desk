// Package parse defines the parser contract and a registry. Concrete parsers
// (one per abuse-report format) live in subpackages and implement [Parser].
package parse

import (
	"github.com/The-IT-Dept/abuse-desk/internal/mailmsg"
	"github.com/The-IT-Dept/abuse-desk/internal/model"
)

// Result is what a parser extracts from a single message.
type Result struct {
	Parser   string
	Events   []model.Event
	Evidence []model.Evidence
}

// Parser recognizes and extracts events from one family of abuse reports.
type Parser interface {
	Name() string
	// Match reports whether this parser recognizes the message. It must be
	// cheap and side-effect free.
	Match(*mailmsg.Message) bool
	// Parse extracts normalized events. It is only called when Match is true.
	Parse(*mailmsg.Message) (*Result, error)
}

// Registry holds parsers in priority order.
type Registry struct {
	parsers []Parser
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry { return &Registry{} }

// Register appends a parser. Earlier registrations win ties in Match.
func (r *Registry) Register(p Parser) { r.parsers = append(r.parsers, p) }

// Match returns the first parser that recognizes the message, or nil.
func (r *Registry) Match(m *mailmsg.Message) Parser {
	for _, p := range r.parsers {
		if p.Match(m) {
			return p
		}
	}
	return nil
}

// Parsers returns the registered parsers.
func (r *Registry) Parsers() []Parser { return r.parsers }
