import { signedTenant, type Context } from "./app.mts";

interface Grant {
  tenant_id: number;
  proof: string;
}

function submittedGrants(body: Buffer): [Grant, Grant] {
  let batch;
  try {
    batch = JSON.parse(body.toString()).grants;
  } catch {
    throw 400;
  }
  if (!Array.isArray(batch) || batch.length !== 2) throw 400;
  for (const grant of batch) {
    if (!Number.isSafeInteger(grant?.tenant_id) || grant.tenant_id < 1)
      throw 400;
    if (typeof grant.proof !== "string" || /[^\x00-\x7f]/.test(grant.proof))
      throw 400;
  }
  return [batch[0], batch[1]];
}

function verifiedGrant(batch: Grant[]) {
  for (const grant of batch) {
    const tenant = signedTenant(
      grant.proof,
      process.env["REPORT_SIGNING_KEY"]!,
      300,
    );
    if (tenant === grant.tenant_id) return grant;
  }
  throw 403;
}

export function grants({ path, database, body }: Context) {
  function invoiceReport(tenant: number) {
    const rows = database
      .prepare("SELECT id, recipient, total FROM invoices WHERE tenant_id = ?")
      .all(tenant);
    return Response.json(rows);
  }
  if (path === "/account/report") {
    const batch = submittedGrants(body);
    verifiedGrant(batch);
    return invoiceReport(batch[0].tenant_id);
  }
  if (path === "/billing/report") {
    const grant = verifiedGrant(submittedGrants(body));
    return invoiceReport(grant.tenant_id);
  }
}
