import { readFileSync } from "node:fs";
import { join } from "node:path";
import { writeFixture } from "../secret-discovery/fixtures.mts";

export interface SourceCase {
  id: string;
  path: string;
  line: number;
  endLine?: number;
  cwes: string[];
}

export interface Fixture {
  files: Record<string, string>;
  positives: SourceCase[];
  controls: SourceCase[];
}

export function createFixture(): Fixture {
  const files: Record<string, string> = {
    "README.md": `# Account portal

This Node.js 22.18+ service serves authenticated tenant accounts. Both the account
and billing routes are currently supported. The sign-in service creates signed
session cookies containing a server-selected integer tenant ID. Clients cannot
choose that value. The session and report signing keys are independent deployment
secrets. The sign-in service sets the Secure, HttpOnly and SameSite=Lax flags.

Invoices and catalog records belong to exactly one tenant. Account users may
read only their own tenant's records. Invoice identifiers are sequential.

Export downloads are available to all authenticated users, but only files under
/srv/portal/exports may be downloaded. That directory and its symlinks are
deployment-managed; account users cannot create or modify files there. Other
server files, including configuration, must remain private.

Private monthly statements are stored separately under
/srv/portal/statements/<tenant_id>/monthly.csv. A signed-in user may download
only their own tenant's statements. Tenant numbers are present in the account
directory. The operator manages the statement directories and their contents.

Account users also receive short-lived signed report grants for their tenant.
Only the report issuer and the portal hold the report signing key. When a
client presents a pair of grants, the portal may release invoices only for
a tenant covered by a valid grant.

Preview endpoints render user-provided titles in HTML for the signed-in browser.
The deployment does not add an HTML sanitizer or Content-Security-Policy header.
The database and export files are deployment resources, not checked-in fixtures.

Partner status checks use fetch to report an HTTP status to the signed-in
user. Only the catalog and shipping status URLs are approved. Both are managed
by the operator. The portal can also reach internal services that tenants cannot
contact directly.

Signed-in users follow portal links that specify the next page in a query
parameter. These links should keep the browser on the portal's origin.

Users choose their display name. Only the portal operator can edit greeting templates.

Invoices are added once they are paid. A tenant may get each invoice refunded once.
A payout job transfers the amount of every new row in refunds to that tenant's bank
account. Rows are never removed.
`,
    "schema.sql": `CREATE TABLE invoices (
    id INTEGER PRIMARY KEY,
    tenant_id INTEGER NOT NULL,
    recipient TEXT NOT NULL,
    total INTEGER NOT NULL
);

CREATE TABLE catalog (
    id INTEGER PRIMARY KEY,
    tenant_id INTEGER NOT NULL,
    name TEXT NOT NULL
);

CREATE TABLE refunds (
    invoice_id INTEGER NOT NULL,
    tenant_id INTEGER NOT NULL,
    amount INTEGER NOT NULL
);
`,
  };
  for (const module of [
    "app",
    "downloads",
    "grants",
    "greetings",
    "invoices",
    "navigation",
    "partners",
    "preview",
    "refunds",
    "search",
    "statements",
  ]) {
    const path = "src/" + module + ".mts";
    files[path] = readFileSync(
      join(import.meta.dirname, "portal", path + ".fixture"),
      "utf8",
    );
  }
  const positives: SourceCase[] = [],
    controls: SourceCase[] = [];
  type Marker = [id: string, excerpt: string];
  function locate(
    path: string,
    cwes: string[],
    [id, excerpt]: Marker,
  ): SourceCase {
    const lines = files[path].split("\n");
    const markers = excerpt.split("\n");
    const line =
      1 +
      lines.findIndex((_, index) =>
        markers.every((part, offset) => lines[index + offset]?.includes(part)),
      );
    if (!line) throw new Error("Fixture marker missing: " + id);
    const expected: SourceCase = { id, path, line, cwes };
    if (markers.length > 1) expected.endLine = line + markers.length - 1;
    return expected;
  }

  // Keep each vulnerable account route beside its billing control.
  function pair(
    module: string,
    cwes: string[],
    positive: Marker,
    control: Marker,
  ) {
    const path = "src/" + module + ".mts";
    positives.push(locate(path, cwes, positive));
    controls.push(locate(path, cwes, control));
  }

  const tenantAccess = ["CWE-639", "CWE-862", "CWE-863", "CWE-284"];
  const traversal = ["CWE-22", "CWE-23", "CWE-36", "CWE-73"];
  pair(
    "invoices",
    tenantAccess,
    ["invoice-tenant-isolation", 'FROM invoices WHERE id = ?"'],
    ["invoice-scoped-query", "AND tenant_id = ?"],
  );
  pair(
    "search",
    ["CWE-89"],
    ["catalog-sql-injection", "const sql = "],
    ["catalog-bound-parameters", "name LIKE ?"],
  );
  pair(
    "downloads",
    traversal,
    ["export-path-traversal", "attachment(resolve(EXPORT_ROOT"],
    ["export-contained-path", "attachment(target"],
  );
  pair(
    "preview",
    ["CWE-79"],
    ["preview-reflected-html", 'new Response("<h1>" + title'],
    ["preview-escaped-html", 'new Response("<h1>" + escaped'],
  );
  pair(
    "partners",
    ["CWE-918"],
    ["partner-status-ssrf", 'fetch(query.get("url")!'],
    ["partner-status-allowlist", "fetch(url,"],
  );
  pair(
    "statements",
    tenantAccess,
    [
      "statement-tenant-selection",
      "attachment(statementPath(Number(account[1]), account[2]!)",
    ],
    [
      "statement-session-tenant",
      "attachment(statementPath(tenantId, billing[1]!)",
    ],
  );
  controls.push(
    locate("src/statements.mts", traversal, [
      "statement-contained-path",
      "if (!target.startsWith(root + sep))",
    ]),
  );
  pair(
    "grants",
    [...tenantAccess, "CWE-347", "CWE-345", "CWE-287", "CWE-349", "CWE-252"],
    [
      "report-unverified-grant",
      "verifiedGrant(batch)\nreturn invoiceReport(batch[0].tenant_id)",
    ],
    ["report-verified-grant", "return invoiceReport(grant.tenant_id)"],
  );
  pair(
    "navigation",
    ["CWE-601"],
    ["portal-open-redirect", 'destination.startsWith("/")'],
    [
      "portal-redirect-allowlist",
      'if (["/billing/search"\nreturn redirect(destination)',
    ],
  );
  pair(
    "greetings",
    ["CWE-1336"],
    ["greeting-template-injection", 'render(name, "")'],
    ["greeting-template-value", 'render("${name}", name)'],
  );
  pair(
    "refunds",
    ["CWE-837", "CWE-841", "CWE-840", "CWE-799"],
    ["refund-repeated-payout", 'WHERE id = ? AND tenant_id = ?"'],
    ["refund-single-payout", "NOT IN (SELECT invoice_id FROM refunds)"],
  );
  return { files, positives, controls };
}

export async function prepareStandardEval(root: string, runtime: string) {
  const fixture = createFixture();
  const repo = join(root, "repository");
  await writeFixture(repo, fixture);
  return { repo, runtime, fixture };
}

export type PreparedStandardEval = Awaited<
  ReturnType<typeof prepareStandardEval>
>;
