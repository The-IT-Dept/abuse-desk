-- abuse-desk schema (SQLite backend). Timestamps are stored as fixed-width
-- TEXT ("2006-01-02 15:04:05.000000", UTC) so ordering is lexical and the
-- driver does not silently coerce them to time.Time on read; the application
-- owns all time formatting/parsing. A Postgres backend gets its own schema.

CREATE TABLE IF NOT EXISTS reports (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    received_at TEXT NOT NULL,
    mailbox     TEXT NOT NULL DEFAULT '',
    message_id  TEXT NOT NULL DEFAULT '',
    sender      TEXT NOT NULL DEFAULT '',
    subject     TEXT NOT NULL DEFAULT '',
    raw_path    TEXT NOT NULL DEFAULT '',
    parser      TEXT NOT NULL DEFAULT '',
    status      TEXT NOT NULL,
    error       TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_reports_message_id ON reports(message_id);
CREATE INDEX IF NOT EXISTS idx_reports_status ON reports(status);

CREATE TABLE IF NOT EXISTS contacts (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    name       TEXT NOT NULL DEFAULT '',
    email      TEXT NOT NULL DEFAULT '',
    reference  TEXT NOT NULL DEFAULT '',
    source     TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS netblocks (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    cidr       TEXT NOT NULL,
    contact_id INTEGER NOT NULL REFERENCES contacts(id)
);

CREATE TABLE IF NOT EXISTS domains (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    name       TEXT NOT NULL,
    contact_id INTEGER NOT NULL REFERENCES contacts(id)
);

CREATE TABLE IF NOT EXISTS tickets (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    ip          TEXT NOT NULL DEFAULT '',
    domain      TEXT NOT NULL DEFAULT '',
    class       TEXT NOT NULL,
    type        TEXT NOT NULL,
    status      TEXT NOT NULL,
    contact_id  INTEGER NOT NULL DEFAULT 0,
    event_count INTEGER NOT NULL DEFAULT 0,
    first_seen  TEXT,
    last_seen   TEXT,
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_tickets_ip ON tickets(ip, class, status);
CREATE INDEX IF NOT EXISTS idx_tickets_domain ON tickets(domain, class, status);
CREATE INDEX IF NOT EXISTS idx_tickets_status ON tickets(status);

CREATE TABLE IF NOT EXISTS events (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    report_id   INTEGER NOT NULL DEFAULT 0,
    ticket_id   INTEGER NOT NULL DEFAULT 0,
    class       TEXT NOT NULL,
    type        TEXT NOT NULL,
    feed        TEXT NOT NULL DEFAULT '',
    source_ip   TEXT NOT NULL DEFAULT '',
    domain      TEXT NOT NULL DEFAULT '',
    uri         TEXT NOT NULL DEFAULT '',
    port        INTEGER NOT NULL DEFAULT 0,
    protocol    TEXT NOT NULL DEFAULT '',
    occurred_at TEXT,
    description TEXT NOT NULL DEFAULT '',
    fields      TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_events_ticket ON events(ticket_id);
CREATE INDEX IF NOT EXISTS idx_events_report ON events(report_id);

CREATE TABLE IF NOT EXISTS evidence (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id   INTEGER NOT NULL DEFAULT 0,
    ticket_id  INTEGER NOT NULL DEFAULT 0,
    filename   TEXT NOT NULL DEFAULT '',
    media_type TEXT NOT NULL DEFAULT '',
    content    BLOB,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_evidence_ticket ON evidence(ticket_id);

CREATE TABLE IF NOT EXISTS users (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    subject    TEXT NOT NULL UNIQUE,
    email      TEXT NOT NULL DEFAULT '',
    name       TEXT NOT NULL DEFAULT '',
    role       TEXT NOT NULL DEFAULT 'staff',
    created_at TEXT NOT NULL,
    last_login TEXT
);

CREATE TABLE IF NOT EXISTS sessions (
    id         TEXT PRIMARY KEY,
    user_id    INTEGER NOT NULL REFERENCES users(id),
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at);
