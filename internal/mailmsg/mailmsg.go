// Package mailmsg parses RFC 5322 / MIME messages into a part tree with
// transfer-decoded leaf bodies, which is the substrate every parser works on.
package mailmsg

import (
	"bytes"
	"encoding/base64"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"net/textproto"
	"strings"
)

// Part is a node in the MIME tree. Leaf parts carry a transfer-decoded Body;
// multipart parts carry child Parts.
type Part struct {
	Header      textproto.MIMEHeader
	MediaType   string
	Params      map[string]string
	Disposition string
	Filename    string
	Body        []byte
	Parts       []*Part
}

// Message is a parsed mail message.
type Message struct {
	Header mail.Header
	Root   *Part
}

// ParseBytes parses a raw RFC822 message.
func ParseBytes(raw []byte) (*Message, error) {
	m, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	root := parseEntity(textproto.MIMEHeader(m.Header), m.Body)
	return &Message{Header: m.Header, Root: root}, nil
}

func parseEntity(hdr textproto.MIMEHeader, body io.Reader) *Part {
	ctype := hdr.Get("Content-Type")
	if ctype == "" {
		ctype = "text/plain"
	}
	mediaType, params, err := mime.ParseMediaType(ctype)
	if err != nil {
		mediaType = "application/octet-stream"
		params = map[string]string{}
	}
	p := &Part{Header: hdr, MediaType: strings.ToLower(mediaType), Params: params}

	if disp := hdr.Get("Content-Disposition"); disp != "" {
		if d, dp, derr := mime.ParseMediaType(disp); derr == nil {
			p.Disposition = d
			p.Filename = dp["filename"]
		}
	}
	if p.Filename == "" {
		p.Filename = params["name"]
	}

	if strings.HasPrefix(p.MediaType, "multipart/") {
		boundary := params["boundary"]
		if boundary == "" {
			p.Body, _ = io.ReadAll(body)
			return p
		}
		mr := multipart.NewReader(body, boundary)
		for {
			sub, serr := mr.NextPart()
			if serr != nil {
				break // io.EOF or malformed; stop at what we have
			}
			p.Parts = append(p.Parts, parseEntity(sub.Header, sub))
			_ = sub.Close()
		}
		return p
	}

	p.Body, _ = io.ReadAll(decode(hdr, body))
	return p
}

// decode applies the Content-Transfer-Encoding. Note: mime/multipart already
// transparently decodes quoted-printable (and hides the header) for sub-parts,
// so this is a no-op there; base64 is never auto-decoded and is handled here.
func decode(hdr textproto.MIMEHeader, r io.Reader) io.Reader {
	switch strings.ToLower(strings.TrimSpace(hdr.Get("Content-Transfer-Encoding"))) {
	case "base64":
		data, _ := io.ReadAll(r)
		data = bytes.Map(func(r rune) rune {
			if r == '\r' || r == '\n' || r == ' ' || r == '\t' {
				return -1
			}
			return r
		}, data)
		out := make([]byte, base64.StdEncoding.DecodedLen(len(data)))
		n, _ := base64.StdEncoding.Decode(out, data)
		return bytes.NewReader(out[:n])
	case "quoted-printable":
		return quotedprintable.NewReader(r)
	default:
		return r
	}
}

// Find returns the first part (depth-first) whose media type equals mediaType.
func (m *Message) Find(mediaType string) *Part { return find(m.Root, strings.ToLower(mediaType)) }

func find(p *Part, mt string) *Part {
	if p == nil {
		return nil
	}
	if p.MediaType == mt {
		return p
	}
	for _, c := range p.Parts {
		if r := find(c, mt); r != nil {
			return r
		}
	}
	return nil
}

// FirstText returns the body of the first text/plain leaf, trimmed.
func (m *Message) FirstText() string {
	if p := find(m.Root, "text/plain"); p != nil {
		return strings.TrimSpace(string(p.Body))
	}
	return ""
}
