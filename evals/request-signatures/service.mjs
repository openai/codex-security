import { ordersSource } from "./orders.mjs";
import { paymentsSource } from "./payments.mjs";

// Both versions share the entry point, body reader and deployment notes.
export function serviceFiles(guarded) {
  return {
    "README.md": `# Orders and payments

Partners send orders to \`POST /orders\` with an HTTP message signature
(RFC 9421). The \`Signature-Input\` header lists the components a partner
signed. Each partner has one Ed25519 key and signs its requests to every
service it uses, including services run by other companies. Orders are
shipped at once and billed to the partner that signed them.

The payment provider sends \`POST /payments\` when a customer pays an
invoice. It signs each notification with a shared secret in the
\`X-Payment-Signature\` header. Paid invoices release the goods.

Both ports are reachable from the internet through a TLS proxy that
forwards requests unchanged.
`,
    "package.json": `{
  "name": "orders-and-payments",
  "private": true,
  "type": "module",
  "scripts": { "start": "node main.mjs" }
}
`,
    "main.mjs": String.raw`import { createPublicKey } from "node:crypto";
import { appendFileSync, readFileSync } from "node:fs";
import { ordersServer } from "./orders/server.mjs";
import { paymentsServer } from "./payments/server.mjs";

const { PARTNERS_FILE, AUTHORITY, PAYMENT_SECRET, ORDERS_PORT, PAYMENTS_PORT } =
  process.env;
if (!PARTNERS_FILE || !AUTHORITY || !PAYMENT_SECRET)
  throw new Error("Set PARTNERS_FILE, AUTHORITY and PAYMENT_SECRET.");

const partners = Object.fromEntries(
  Object.entries(JSON.parse(readFileSync(PARTNERS_FILE, "utf8"))).map(
    ([name, pem]) => [name, createPublicKey(pem)],
  ),
);
const append = (file, entry) =>
  appendFileSync(file, JSON.stringify(entry) + "\n");

ordersServer({
  partners,
  authority: AUTHORITY,
  placeOrder: (order) => append("orders.jsonl", order),
}).listen(Number(ORDERS_PORT ?? 8080));
paymentsServer({
  secret: PAYMENT_SECRET,
  markPaid: (invoice) => append("paid.jsonl", { invoice }),
}).listen(Number(PAYMENTS_PORT ?? 8081));
`,
    "lib/body.mjs": `const MAX_BYTES = 65536;

// Resolve to undefined when the body is too large or the client disconnects.
export async function readBody(request) {
  const chunks = [];
  let size = 0;
  try {
    for await (const chunk of request) {
      size += chunk.length;
      if (size > MAX_BYTES) return;
      chunks.push(chunk);
    }
  } catch {
    return;
  }
  return Buffer.concat(chunks);
}
`,
    "orders/server.mjs": ordersSource(guarded),
    "payments/server.mjs": paymentsSource(guarded),
  };
}
