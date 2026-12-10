# abuse-desk

Fast, standards-based abuse-report processing with an embedded staff portal and
Microsoft 365 (Graph) mailbox ingestion — a single static Go binary.

It receives abuse reports (by email), parses them to a normalized event model
using open standards, correlates events into tickets against the responsible
network/customer, and (soon) notifies them — the same job as the venerable
[AbuseIO](https://github.com/AbuseIO/AbuseIO), reimplemented from the published
standards in Go for speed and simple operations.

> **Status: early foundation, actively built.** Working today: the ingest
> pipeline (raw mail → report → events → correlated tickets → evidence), an ARF
> (RFC 5965) parser, SQLite storage, local `.eml` ingestion, and a hardened web
> server with a health endpoint and status page. In progress: Entra ID staff
> sign-in, the ticket portal UI, Microsoft Graph mailbox ingestion, and more
> parsers (X-ARF, DMARC/TLS-RPT aggregate, Shadowserver). See
> [docs/ROADMAP.md](docs/ROADMAP.md).

## Why a clean reimplementation

This is an independent implementation written to the public specifications
(RFC 5965 ARF, X-ARF, RFC 7489 DMARC aggregate reports, RFC 7970 IODEF,
Shadowserver's documented report formats). It is **not** derived from AbuseIO's
source, which is GPL-2.0; abuse-desk is Apache-2.0.

## Build & run

```sh
make build                      # -> ./abuse-desk (static, CGO-free)
./abuse-desk ingest path/to/report.eml   # or a directory of .eml files
./abuse-desk tickets            # list recent tickets
./abuse-desk serve              # start the portal (see configuration)
```

Requires Go 1.27+. No CGO, no external database — storage is embedded SQLite.

## Configuration

All configuration comes from the environment; **no secrets live in the repo**.
See [.env.example](.env.example) for the full list. For a quick local look at
the portal without Entra:

```sh
ABUSE_DEV_AUTH=true ./abuse-desk serve   # INSECURE: local development only
```

## Security posture

- Single static binary; pure-Go SQLite (no CGO attack surface).
- Mailbox ingestion uses Microsoft Graph **application** auth with a
  **certificate**, scoped to *only* the abuse mailbox via an Exchange
  Application Access Policy (see [docs/azure-setup.md](docs/azure-setup.md)).
- Staff sign-in uses Entra ID (OIDC authorization-code flow); sessions are
  server-side with `HttpOnly`/`Secure`/`SameSite` cookies and CSRF protection.
- Conservative security headers (CSP `default-src 'self'`, `frame-ancestors
  'none'`, `nosniff`) on every response.

## Layout

```
cmd/abuse-desk      entrypoint + CLI
internal/model      domain types
internal/mailmsg    RFC 5322 / MIME parsing
internal/parse      parser contract + registry; parse/arf = ARF (RFC 5965)
internal/correlate  (via store) events → tickets
internal/pipeline   raw mail → stored report/events/tickets/evidence
internal/ingest     ingestion sources (eml = local files; graph = M365, WIP)
internal/store      persistence interface; store/sqlite = SQLite backend
internal/web        embedded staff portal
```

## License

Apache-2.0 — see [LICENSE](LICENSE).
