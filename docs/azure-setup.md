# Azure / Microsoft 365 setup

abuse-desk uses two Entra ID app registrations. Identifiers below are **not**
secrets; the client secret and certificate private key are, and live only in an
out-of-tree env file / secret store (never the repo).

## 1. Portal sign-in app (`abuse-desk-portal`)

Confidential client for staff OIDC sign-in. No powerful application
permissions — just delegated `openid profile email User.Read`.

- Redirect URIs: `https://<portal-host>/auth/callback` (+ `http://localhost:8080/auth/callback` for dev).
- Credential: client secret (supplied via `PORTAL_CLIENT_SECRET`).

## 2. Ingestion app (`abuse-desk-ingest`)

Backend, app-only. **Certificate** credential (no interactive user).

- Microsoft Graph **application** permission: `Mail.ReadWrite`.
- **Admin consent is deliberately withheld until step 3 scopes it.**

## 3. Scope the ingestion app to ONE mailbox (required before consent)

Graph `Mail.ReadWrite` (application) grants access to *every* mailbox by
default. Restrict it to the abuse mailbox with an Exchange **Application Access
Policy** so the app can never read anyone else's mail. This step and creating
the shared mailbox require Exchange Online PowerShell (`pwsh` +
`ExchangeOnlineManagement`), run by an Exchange administrator:

```powershell
Connect-ExchangeOnline -Organization <tenant>.onmicrosoft.com

# Free shared mailbox (no license needed)
New-Mailbox -Shared -Name "Abuse Desk" -DisplayName "Abuse Desk" `
  -PrimarySmtpAddress abuse@theitdept.au

# Optional: a mail-enabled security group holding just this mailbox
New-DistributionGroup -Name "abuse-desk-ingest-scope" -Type Security `
  -Members abuse@theitdept.au

# Restrict the ingest app to that scope
New-ApplicationAccessPolicy -AppId <INGEST_APP_ID> `
  -PolicyScopeGroupId abuse-desk-ingest-scope@theitdept.au `
  -AccessRight RestrictAccess `
  -Description "abuse-desk ingest: abuse mailbox only"

Test-ApplicationAccessPolicy -AppId <INGEST_APP_ID> -Identity abuse@theitdept.au
```

Then, and only then, grant admin consent for `Mail.ReadWrite` on the ingest
app.

## 4. Supply configuration to abuse-desk

Set the environment (see `.env.example`): `AZURE_TENANT_ID`, `PORTAL_APP_ID`,
`PORTAL_CLIENT_SECRET`, `INGEST_APP_ID`, `INGEST_CERT_PEM` (path to the PEM),
`ABUSE_MAILBOX=abuse@theitdept.au`.
