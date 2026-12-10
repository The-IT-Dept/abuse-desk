// Package pipeline turns a raw inbound message into stored reports, events,
// tickets and evidence. It is the single choke point every ingestion source
// feeds into, so behaviour is identical regardless of where mail came from.
package pipeline

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"time"

	"github.com/The-IT-Dept/abuse-desk/internal/mailmsg"
	"github.com/The-IT-Dept/abuse-desk/internal/model"
	"github.com/The-IT-Dept/abuse-desk/internal/parse"
	"github.com/The-IT-Dept/abuse-desk/internal/store"
)

// Meta carries envelope/context for a raw message.
type Meta struct {
	Mailbox    string
	MessageID  string
	From       string
	Subject    string
	ReceivedAt time.Time
}

// Processor runs the ingest pipeline.
type Processor struct {
	Store      store.Store
	Registry   *parse.Registry
	StorageDir string
}

// Process stores the raw message, parses it, and persists any events/tickets.
// It returns the report ID. A message that no parser recognizes is recorded
// with status "unparsed" and is not an error.
func (p *Processor) Process(ctx context.Context, raw []byte, meta Meta) (int64, error) {
	if meta.ReceivedAt.IsZero() {
		meta.ReceivedAt = time.Now().UTC()
	}
	rawPath, _ := p.storeRaw(raw)

	// Backfill envelope fields from the message headers when not supplied.
	msg, parseErr := mailmsg.ParseBytes(raw)
	if parseErr == nil {
		if meta.MessageID == "" {
			meta.MessageID = msg.Header.Get("Message-Id")
		}
		if meta.From == "" {
			meta.From = msg.Header.Get("From")
		}
		if meta.Subject == "" {
			meta.Subject = msg.Header.Get("Subject")
		}
	}

	rep := &model.Report{
		ReceivedAt: meta.ReceivedAt,
		Mailbox:    meta.Mailbox,
		MessageID:  meta.MessageID,
		From:       meta.From,
		Subject:    meta.Subject,
		RawPath:    rawPath,
		Status:     model.ReportReceived,
	}
	reportID, err := p.Store.SaveReport(ctx, rep)
	if err != nil {
		return 0, err
	}

	if parseErr != nil {
		_ = p.Store.UpdateReportStatus(ctx, reportID, model.ReportFailed, "", parseErr.Error())
		return reportID, parseErr
	}

	parser := p.Registry.Match(msg)
	if parser == nil {
		_ = p.Store.UpdateReportStatus(ctx, reportID, model.ReportUnparsed, "", "")
		return reportID, nil
	}

	res, err := parser.Parse(msg)
	if err != nil {
		_ = p.Store.UpdateReportStatus(ctx, reportID, model.ReportFailed, parser.Name(), err.Error())
		return reportID, err
	}

	for i := range res.Events {
		ev := &res.Events[i]
		ev.ReportID = reportID
		if ev.OccurredAt.IsZero() {
			ev.OccurredAt = meta.ReceivedAt
		}
		eventID, serr := p.Store.SaveEvent(ctx, ev)
		if serr != nil {
			continue
		}
		ticketID, cerr := p.Store.CorrelateTicket(ctx, ev)
		if cerr == nil {
			_ = p.Store.LinkEventTicket(ctx, eventID, ticketID)
		}
		for j := range res.Evidence {
			evi := res.Evidence[j]
			evi.EventID = eventID
			evi.TicketID = ticketID
			_, _ = p.Store.AddEvidence(ctx, &evi)
		}
	}

	_ = p.Store.UpdateReportStatus(ctx, reportID, model.ReportParsed, parser.Name(), "")
	return reportID, nil
}

// storeRaw writes the raw message to StorageDir, named by content hash.
func (p *Processor) storeRaw(raw []byte) (string, error) {
	if p.StorageDir == "" {
		return "", nil
	}
	if err := os.MkdirAll(p.StorageDir, 0o750); err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	name := hex.EncodeToString(sum[:]) + ".eml"
	path := filepath.Join(p.StorageDir, name)
	if _, err := os.Stat(path); err == nil {
		return path, nil // already stored (dedup by content)
	}
	if err := os.WriteFile(path, raw, 0o640); err != nil {
		return "", err
	}
	return path, nil
}
