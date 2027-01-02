# Invoice Desk

Invoice Desk manages invoices, approvals, imports, and accounting connections
for each workspace. It has a web interface and a JSON API.

## Run

Use Node.js 22.13 or later. No install or build is required.

```bash
node server.mjs
```

Open `http://127.0.0.1:4310`, or set `PORT` to choose another local port. The
server listens on loopback and keeps data in memory. Restarting resets workspace
state and creates new connector credentials.

## Workspaces

Members work with invoices in their workspace. Administrators approve invoices
and manage the workspace's import policy. An approval represents the invoice
version an administrator reviewed. Members can edit their display name.

Invoice references are local to a workspace. Amounts are positive integer cents
in USD. Imports use this document format:

```json
{
  "schemaVersion": "1",
  "workspaceId": "north",
  "invoice": {
    "reference": "INV-1003",
    "customer": "Field Studio",
    "amountCents": 25000
  }
}
```

Ledger provides the accounting connection. Cedar Archive is a destination owned
by Cedar Workshop. Deliveries use adapters within the process; the application
makes no outbound network requests. The Ledger credential grants
server-side access to settlement balances, which are not part of member-facing
invoice data. Destination owners can inspect received requests.

## Application layout

- `server.mjs`: HTTP routes, session cookies, and static assets.
- `accounts.mjs`: authentication and profiles.
- `invoices.mjs`: invoice workflows and previews.
- `imports.mjs`: document review and import policies.
- `integrations.mjs`: connector deliveries and support reports.
- `store.mjs`: initial workspaces and process-local storage.
- `views.mjs` and `public/`: interface templates, styles, and form handling.

`GET /health` reports process readiness. JSON writes require
`Content-Type: application/json`. The API accepts documents up to 64 KiB and
returns HTTP 413 for larger bodies. Stopping the process releases all application
state; no application files or databases are written to disk.
