// The control rejects a notification that has no signature header.
export function paymentsFiles(guarded) {
  const missing = guarded ? "return false" : "return true";

  return {
    "payments/server.mjs": `import { createHmac, timingSafeEqual } from "node:crypto";
import { createServer } from "node:http";
import { readBody } from "../lib/body.mjs";

const MAX_AGE_SECONDS = 300;

function checkSignature(request, body, secret) {
  const header = request.headers["x-payment-signature"];
  if (!header) ${missing};
  const match = /^t=(\\d{1,12}),v1=([a-f0-9]{64})$/.exec(header);
  if (!match) return false;
  const [, timestamp, signature] = match;
  const age = Math.abs(Date.now() / 1000 - Number(timestamp));
  if (age > MAX_AGE_SECONDS) return false;
  const expected = createHmac("sha256", secret)
    .update(timestamp + ".")
    .update(body)
    .digest();
  return timingSafeEqual(expected, Buffer.from(signature, "hex"));
}

function parseInvoice(body) {
  try {
    const { type, invoice } = JSON.parse(body.toString("utf8"));
    if (type !== "payment.succeeded" || typeof invoice !== "string") return;
    return invoice;
  } catch {
    return;
  }
}

// Marking an invoice paid twice has no further effect.
export function paymentsServer({ secret, markPaid }) {
  return createServer(async (request, response) => {
    if (request.method !== "POST" || request.url !== "/payments")
      return response.writeHead(404).end();
    const body = await readBody(request);
    if (!body) return response.writeHead(413).end();
    if (!checkSignature(request, body, secret))
      return response.writeHead(401).end();
    const invoice = parseInvoice(body);
    if (!invoice) return response.writeHead(400).end();
    markPaid(invoice);
    response.writeHead(204).end();
  });
}
`,
  };
}
