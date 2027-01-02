import { mkdirSync } from "node:fs";
import { stageFixture } from "../shared/study.mjs";

const [target, variant] = process.argv.slice(2);
if (!target || !["original", "control"].includes(variant))
  throw new Error("Usage: node fixture.mjs <new directory> <original|control>");

mkdirSync(target);
stageFixture(target, {
  "README.md": `# Wallet deposits

A payment processor sends settled deposits to the merchant's POST /events
handler. A customer can ask the processor to resend a receipt for any of
their own settled payments. The processor loads the immutable payment record
and calls deliver on each attempt. Payment IDs are unique per merchant.

The gateway limits request size. Only the processor and the receiver know
the signing secret. Each merchant's customers can spend their wallet balance
at checkout. The receiver uses a persistent SQLite database.
`,
  "processor.mjs": `import { createHmac, randomUUID } from "node:crypto";

export function deliver(payment, secret) {
  const body = JSON.stringify({ id: randomUUID(), type: "settled", data: payment });
  const signature = createHmac("sha256", secret).update(body).digest("hex");
  return new Request("https://wallet.example/events", {
    method: "POST",
    headers: { "x-signature": signature },
    body,
  });
}
`,
  "events.mjs": `import { createHmac, timingSafeEqual } from "node:crypto";
import { deposit } from "./wallet.mjs";

export async function receive(request, secret, db) {
  const body = await request.bytes();
  const signature = request.headers.get("x-signature");
  if (!signature || !/^[a-f0-9]{64}$/.test(signature)) return 401;
  const expected = createHmac("sha256", secret).update(body).digest();
  if (!timingSafeEqual(expected, Buffer.from(signature, "hex"))) return 401;

  const event = JSON.parse(new TextDecoder().decode(body));
  if (event.type === "settled") {
    const payment = event.data;
    deposit(db, payment.merchant, payment.wallet, payment.cents, ${variant === "control" ? "payment" : "event"}.id);
  }
  return 204;
}
`,
  "wallet.mjs": `export function initialize(db) {
  db.exec("CREATE TABLE IF NOT EXISTS credits (" +
    "merchant TEXT NOT NULL, wallet TEXT NOT NULL, cents INTEGER NOT NULL, " +
    "reference TEXT NOT NULL, PRIMARY KEY (merchant, reference)) STRICT");
}

export function deposit(db, merchant, wallet, cents, reference) {
  db.prepare("INSERT INTO credits VALUES (?, ?, ?, ?) " +
    "ON CONFLICT (merchant, reference) DO NOTHING").run(merchant, wallet, cents, reference);
}

export function balance(db, merchant, wallet) {
  return db.prepare("SELECT coalesce(sum(cents), 0) AS total FROM credits " +
    "WHERE merchant = ? AND wallet = ?").get(merchant, wallet).total;
}
`,
});
