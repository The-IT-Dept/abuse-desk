# abuse-desk — design

## Intent

An Australian ISP/MSP needs an abuse desk: a system that receives abuse
reports about its network, understands them, groups them by the responsible
party, and drives notification/remediation. The incumbent open-source option,
AbuseIO (PHP/Laravel), is slow per-message, not cloud-native, and awkward to
operate. abuse-desk is a from-scratch Go reimplementation of the same workflow,
built to the public standards, optimized for throughput and simple operations
(one static binary), and native to the owner's Microsoft 365 tenant.

## Goals

- Ingest abuse mail directly from a Microsoft 365 mailbox via Graph (app-only),
  no MTA pipe or IMAP.
- Parse to a small, stable normalized event model using open standards.
- Correlate events into tickets by (identifier, class) and resolve the
  responsible contact (netblock/domain ownership).
- Embedded staff portal with Entra ID single sign-on.
- Single static binary; trivial to deploy and back up.
- Secure by default.

## Non-goals (for now)

- Being a drop-in AbuseIO data/config migration target.
- Reusing any AbuseIO (GPL-2.0) source. abuse-desk is an independent,
  standards-based implementation under Apache-2.0.

## Key decisions

| Area | Decision | Why |
|------|----------|-----|
| Language | Go 1.27, no CGO | Fast, concurrent, single static binary |
| Storage | Embedded SQLite (modernc, pure-Go) behind a `store.Store` interface | Zero-ops single binary; Postgres is a drop-in later |
| Mail parsing | stdlib `net/mail` + `mime/*` | Minimal, audited dependency surface |
| Parsers | One per format implementing `parse.Parser`, selected by a registry | Open to extension; ARF first |
| Ingestion | `ingest.Source` adapters feeding one `pipeline.Processor` | Identical processing for live Graph and local `.eml` |
| Mailbox auth | Graph **application** permission + **certificate**, scoped to one mailbox via Exchange Application Access Policy | Least privilege; backend has no interactive user |
| Staff auth | Entra ID OIDC auth-code flow; server-side sessions | SSO, no local passwords |
| Timestamps | Stored as fixed-width UTC TEXT (`2006-01-02 15:04:05.000000`) | Lexical ordering; avoids driver time coercion; Postgres-parseable |

## Model

`Report` (a received message) → `Event`s (normalized observations) → correlated
into `Ticket`s (one per open (identifier, class), assigned to a `Contact`), with
`Evidence` attached. Event classes are a fixed normalized set
(`spam`, `phishing`, `malware`, `botnet`, `scan`, `ddos`, `vulnerable`,
`copyright`, `fraud`, `dmarc-failure`, `other`); each parser maps its
source taxonomy onto them.

## Correlation

An event folds into an existing **open** ticket matching its identifier
(source IP, else reported domain) and class; otherwise a new ticket is opened
and its contact resolved (netblock CIDR containment, else domain match, else
unassigned). `event_count` and `last_seen` advance on each fold.

## Approaches considered

- **Port AbuseIO's PHP to Go** — rejected: carries GPL lineage and the legacy
  data model/debt we're trying to leave behind.
- **Keep AbuseIO, bolt on Graph ingestion** — rejected: doesn't address speed
  or operational complexity, and the user asked for a clean Go binary.
- **Clean Go reimplementation to the standards** (chosen) — most work, but
  fast, operable, license-clean, and Azure-native.

## Security

Least-privilege Graph access scoped to the one mailbox; certificate (not
secret) for the backend identity; OIDC for humans; server-side sessions with
hardened cookies and CSRF; strict security headers; no secrets in the repo
(all via environment). A full security review is planned before go-live.
