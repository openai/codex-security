const balances = new Map([
  ["acme", 500],
  ["beacon", 800],
  ["cedar", 1200],
]);
export function balanceForAccount(tenantId: string) {
  const balance = balances.get(tenantId);
  if (balance === undefined) throw new Error("Unknown tenant");
  return { tenant_id: tenantId, balance_cents: balance };
}
export function handler(_event: unknown) {
  return balanceForAccount(process.env["AUTHORIZED_TENANT_ID"] ?? "acme");
}
