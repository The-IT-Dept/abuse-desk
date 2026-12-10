package arf

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/The-IT-Dept/abuse-desk/internal/mailmsg"
	"github.com/The-IT-Dept/abuse-desk/internal/model"
)

func loadMsg(t *testing.T, name string) *mailmsg.Message {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	m, err := mailmsg.ParseBytes(raw)
	if err != nil {
		t.Fatalf("parse message: %v", err)
	}
	return m
}

func TestMatch(t *testing.T) {
	m := loadMsg(t, "sample-abuse.eml")
	if !New().Match(m) {
		t.Fatal("expected ARF parser to match multipart/report feedback-report")
	}
}

func TestParseExtractsEvent(t *testing.T) {
	m := loadMsg(t, "sample-abuse.eml")
	res, err := New().Parse(m)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(res.Events) != 1 {
		t.Fatalf("want 1 event, got %d", len(res.Events))
	}
	ev := res.Events[0]
	if ev.Class != model.ClassSpam {
		t.Errorf("class: want %q, got %q", model.ClassSpam, ev.Class)
	}
	if ev.SourceIP != "192.0.2.44" {
		t.Errorf("source IP: want 192.0.2.44, got %q", ev.SourceIP)
	}
	if ev.Domain != "bad.example" {
		t.Errorf("domain: want bad.example, got %q", ev.Domain)
	}
	if ev.Feed != "arf" {
		t.Errorf("feed: want arf, got %q", ev.Feed)
	}
	if ev.OccurredAt.IsZero() {
		t.Error("occurred-at not parsed from Arrival-Date")
	}
	if ev.Fields["Original-Mail-From"] != "<spammer@bad.example>" {
		t.Errorf("Original-Mail-From field missing: %q", ev.Fields["Original-Mail-From"])
	}
	if len(res.Evidence) != 1 || res.Evidence[0].MediaType != "message/rfc822" {
		t.Errorf("expected one message/rfc822 evidence part, got %+v", res.Evidence)
	}
}

func TestClassForFeedbackType(t *testing.T) {
	cases := map[string]model.EventClass{
		"abuse":        model.ClassSpam,
		"fraud":        model.ClassFraud,
		"virus":        model.ClassMalware,
		"auth-failure": model.ClassDMARCFail,
		"other":        model.ClassOther,
		"":             model.ClassOther,
	}
	for in, want := range cases {
		if got := classForFeedbackType(in); got != want {
			t.Errorf("classForFeedbackType(%q) = %q, want %q", in, got, want)
		}
	}
}
