// Package arf parses Abuse Reporting Format messages (RFC 5965): a
// multipart/report; report-type="feedback-report" carrying a
// message/feedback-report machine-readable part and (usually) the original
// message as message/rfc822.
package arf

import (
	"bufio"
	"bytes"
	"fmt"
	"net/mail"
	"net/textproto"
	"strings"

	"github.com/The-IT-Dept/abuse-desk/internal/mailmsg"
	"github.com/The-IT-Dept/abuse-desk/internal/model"
	"github.com/The-IT-Dept/abuse-desk/internal/parse"
)

// Parser implements parse.Parser for ARF.
type Parser struct{}

// New returns an ARF parser.
func New() *Parser { return &Parser{} }

// Name implements parse.Parser.
func (*Parser) Name() string { return "arf" }

// Match implements parse.Parser.
func (*Parser) Match(m *mailmsg.Message) bool {
	if m == nil || m.Root == nil {
		return false
	}
	if m.Root.MediaType == "multipart/report" &&
		strings.Contains(strings.ToLower(m.Root.Params["report-type"]), "feedback-report") {
		return true
	}
	return m.Find("message/feedback-report") != nil
}

// Parse implements parse.Parser.
func (*Parser) Parse(m *mailmsg.Message) (*parse.Result, error) {
	fr := m.Find("message/feedback-report")
	if fr == nil {
		return nil, fmt.Errorf("arf: no message/feedback-report part")
	}
	// The feedback-report body is itself a header block (key: value lines).
	rd := textproto.NewReader(bufio.NewReader(bytes.NewReader(append(fr.Body, '\r', '\n'))))
	hdr, err := rd.ReadMIMEHeader()
	if len(hdr) == 0 && err != nil {
		return nil, fmt.Errorf("arf: parse feedback-report: %w", err)
	}

	ev := model.Event{
		Feed:   "arf",
		Type:   "ABUSE",
		Class:  classForFeedbackType(hdr.Get("Feedback-Type")),
		Fields: map[string]string{},
	}
	ev.SourceIP = firstNonEmpty(hdr.Get("Source-IP"), hdr.Get("Source-Ip"))
	ev.Domain = hdr.Get("Reported-Domain")
	ev.URI = hdr.Get("Reported-URI")
	if d := hdr.Get("Arrival-Date"); d != "" {
		if t, perr := mail.ParseDate(d); perr == nil {
			ev.OccurredAt = t
		}
	}
	for k := range hdr {
		ev.Fields[k] = hdr.Get(k)
	}
	ev.Description = m.FirstText()

	res := &parse.Result{Parser: "arf", Events: []model.Event{ev}}
	if orig := m.Find("message/rfc822"); orig != nil && len(orig.Body) > 0 {
		res.Evidence = append(res.Evidence, model.Evidence{
			Filename:  "original.eml",
			MediaType: "message/rfc822",
			Content:   orig.Body,
		})
	}
	return res, nil
}

// classForFeedbackType maps RFC 5965 Feedback-Type values to a normalized class.
func classForFeedbackType(ft string) model.EventClass {
	switch strings.ToLower(strings.TrimSpace(ft)) {
	case "abuse":
		return model.ClassSpam
	case "fraud":
		return model.ClassFraud
	case "virus":
		return model.ClassMalware
	case "auth-failure":
		return model.ClassDMARCFail
	default:
		return model.ClassOther
	}
}

func firstNonEmpty(vs ...string) string {
	for _, v := range vs {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
