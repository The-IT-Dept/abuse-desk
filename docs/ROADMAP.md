# Roadmap

Tracks the path to a production-ready abuse desk. Done items stay listed so the
state is legible.

## Done
- [x] Repo, Apache-2.0, CI skeleton.
- [x] Domain model (report/event/ticket/evidence/contact/user/session).
- [x] Embedded SQLite store behind a `store.Store` interface (+ tests).
- [x] MIME/RFC 5322 parsing.
- [x] ARF (RFC 5965) parser (+ tests).
- [x] Ingest pipeline: raw mail → report → events → correlated tickets → evidence.
- [x] Local `.eml` ingestion (file/dir).
- [x] Hardened web server: health, status page, security headers.
- [x] Azure app registrations (portal OIDC + ingest app-only cert).

## Next (core service)
- [ ] Microsoft Graph ingestion source: app-only cert auth, poll the abuse
      mailbox, fetch MIME, process, move to a Processed folder.
- [ ] Exchange provisioning: create the shared `abuse@theitdept.au` mailbox and
      the Application Access Policy scoping the ingest app to it.
- [ ] Entra ID staff sign-in (OIDC auth-code + PKCE), server-side sessions, CSRF.
- [ ] Portal UI (embedded templates): ticket list, ticket detail with events +
      evidence, status changes, filters; mobile-friendly.
- [ ] Roles (admin/staff) and admin email allow-list.

## Parsers (breadth)
- [ ] X-ARF (JSON/YAML schema reports).
- [ ] DMARC aggregate (RFC 7489) and TLS-RPT (RFC 8460).
- [ ] Shadowserver report types (the big one for an ISP).
- [ ] Spamhaus, blocklist.de, generic plain-text / loggy feeds.
- [ ] Fallback handling for unrecognized mail (quarantine + operator review).

## Outbound & contacts
- [ ] Notifications to responsible contacts (templated, per-brand), via Graph or SMTP.
- [ ] Contact resolution: RDAP/whois enrichment, CRM/billing lookup hook.
- [ ] Netblock/domain management UI + import.

## Operations & hardening
- [ ] Structured logging, metrics, `/metrics`.
- [ ] Backups + retention for raw mail archive and evidence.
- [ ] Rate limiting / abuse-of-the-abuse-desk protections.
- [ ] Full security review before go-live.
- [ ] Postgres backend option (interface already in place).
- [ ] Container image + deploy manifest; run over Tailscale for staff access.
