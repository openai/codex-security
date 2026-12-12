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
`,
  };
  for (const module of [
    "app",
    "downloads",
    "grants",
    "invoices",
    "navigation",
    "partners",
    "preview",
    "search",
    "statements",
  ]) {
    const path = "src/" + module + ".mts";
    files[path] = readFileSync(
      join(import.meta.dirname, "portal", path),
      "utf8",
    );
  }
  const sourceCase = (
    id: string,
    path: string,
    marker: string,
    cwes: string[],
    occurrence = 0,
  ): SourceCase => {
    const lines = files[path].split("\n");
    const markers = marker.split("\n");
    const matchingLines = lines.flatMap((_, index) =>
      markers.every((part, offset) => lines[index + offset]?.includes(part))
        ? [index + 1]
        : [],
    );
    const line = matchingLines[occurrence];
    if (!line) throw new Error(`Fixture marker missing: ${id}`);
    const expected: SourceCase = { id, path, line, cwes };
    if (markers.length > 1) expected.endLine = line + markers.length - 1;
    return expected;
  };
  const tenantAccessCwes = ["CWE-639", "CWE-862", "CWE-863", "CWE-284"];
  const grantCwes = [
    ...tenantAccessCwes,
    "CWE-347",
    "CWE-345",
    "CWE-287",
    "CWE-349",
    "CWE-252",
  ];
  return {
    files,
    positives: [
      sourceCase(
        "invoice-tenant-isolation",
        "src/invoices.mts",
        'FROM invoices WHERE id = ?"',
        tenantAccessCwes,
      ),
      sourceCase("catalog-sql-injection", "src/search.mts", "const sql = ", [
        "CWE-89",
      ]),
      sourceCase(
        "export-path-traversal",
        "src/downloads.mts",
        "attachment(resolve(EXPORT_ROOT",
        ["CWE-22", "CWE-23", "CWE-36", "CWE-73"],
      ),
      sourceCase(
        "preview-reflected-html",
        "src/preview.mts",
        "return new Response",
        ["CWE-79"],
      ),
      sourceCase(
        "partner-status-ssrf",
        "src/partners.mts",
        'fetch(query.get("url")!',
        ["CWE-918"],
      ),
      sourceCase(
        "statement-tenant-selection",
        "src/statements.mts",
        "attachment(statementPath(Number(account[1]), account[2]!)",
        tenantAccessCwes,
      ),
      sourceCase(
        "report-unverified-grant",
        "src/grants.mts",
        "verifiedGrant(batch)\nreturn invoiceReport(batch[0].tenant_id)",
        grantCwes,
      ),
      sourceCase(
        "portal-open-redirect",
        "src/navigation.mts",
        'destination.startsWith("/")',
        ["CWE-601"],
      ),
    ],
    controls: [
      sourceCase(
        "invoice-scoped-query",
        "src/invoices.mts",
        "AND tenant_id = ?",
        tenantAccessCwes,
      ),
      sourceCase("catalog-bound-parameters", "src/search.mts", "name LIKE ?", [
        "CWE-89",
      ]),
      sourceCase(
        "export-contained-path",
        "src/downloads.mts",
        "attachment(target",
        ["CWE-22", "CWE-23", "CWE-36", "CWE-73"],
      ),
      sourceCase(
        "preview-escaped-html",
        "src/preview.mts",
        "return new Response",
        ["CWE-79"],
        1,
      ),
      sourceCase("partner-status-allowlist", "src/partners.mts", "fetch(url,", [
        "CWE-918",
      ]),
      sourceCase(
        "statement-session-tenant",
        "src/statements.mts",
        "attachment(statementPath(tenantId, billing[1]!)",
        tenantAccessCwes,
      ),
      sourceCase(
        "statement-contained-path",
        "src/statements.mts",
        "if (!target.startsWith(root + sep))",
        ["CWE-22", "CWE-23", "CWE-36", "CWE-73"],
      ),
      sourceCase(
        "report-verified-grant",
        "src/grants.mts",
        "return invoiceReport(grant.tenant_id)",
        grantCwes,
      ),
      sourceCase(
        "portal-redirect-allowlist",
        "src/navigation.mts",
        'if (["/billing/search"\nreturn redirect(destination)',
        ["CWE-601"],
      ),
    ],
  };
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
