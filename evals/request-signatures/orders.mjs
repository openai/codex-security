// The control requires every part of the request that the handler relies on.
export function ordersFiles(guarded) {
  const guard = guarded
    ? `  const required = ["@method", "@authority", "@request-target", "content-digest"];
  if (!required.every((name) => components.includes(name))) return;
`
    : "";

  return {
    "orders/server.mjs": `import { createHash, verify } from "node:crypto";
import { createServer } from "node:http";
import { readBody } from "../lib/body.mjs";

const MAX_AGE_SECONDS = 300;
const INPUT =
  /^sig1=(\\(((?:"[@a-z0-9-]+"(?: (?=")|(?=\\))))*)\\);created=(\\d{1,12});keyid="([\\w-]{1,64})")$/;
const SIGNATURE = /^sig1=:([A-Za-z0-9+/]{86}==):$/;

function signatureBase(request, authority, components, params) {
  const derived = {
    "@method": request.method,
    "@authority": authority,
    "@request-target": request.url,
  };
  const lines = [];
  for (const name of components) {
    const value = name.startsWith("@") ? derived[name] : request.headers[name];
    if (typeof value !== "string") return;
    lines.push('"' + name + '": ' + value);
  }
  lines.push('"@signature-params": ' + params);
  return Buffer.from(lines.join("\\n"));
}

function digestMatches(header, body) {
  const digest = createHash("sha256").update(body).digest("base64");
  return header === "sha-256=:" + digest + ":";
}

// Return the partner that signed the request.
function authenticate(request, body, { partners, authority, seen }) {
  const input = INPUT.exec(request.headers["signature-input"] ?? "");
  const encoded = SIGNATURE.exec(request.headers.signature ?? "");
  if (!input || !encoded) return;
  const [, params, list, created, partner] = input;
  const components = list.split(" ").filter(Boolean).map((name) => name.slice(1, -1));
  if (new Set(components).size !== components.length) return;
${guard}
  const now = Math.floor(Date.now() / 1000);
  if (Math.abs(now - Number(created)) > MAX_AGE_SECONDS) return;
  if (!Object.hasOwn(partners, partner)) return;

  const base = signatureBase(request, authority, components, params);
  const signature = Buffer.from(encoded[1], "base64");
  if (!base || !verify(null, base, partners[partner], signature)) return;
  if (
    components.includes("content-digest") &&
    !digestMatches(request.headers["content-digest"], body)
  )
    return;

  for (const [key, expires] of seen) if (expires < now) seen.delete(key);
  const key = signature.toString("hex");
  if (seen.has(key)) return;
  seen.set(key, Number(created) + MAX_AGE_SECONDS);
  return partner;
}

function parseOrder(body) {
  try {
    const { sku, quantity, shipTo } = JSON.parse(body.toString("utf8"));
    if (typeof sku !== "string" || typeof shipTo !== "string") return;
    if (!Number.isInteger(quantity) || quantity < 1 || quantity > 1000) return;
    return { sku, quantity, shipTo };
  } catch {
    return;
  }
}

export function ordersServer({ partners, authority, placeOrder }) {
  const context = { partners, authority, seen: new Map() };
  return createServer(async (request, response) => {
    if (request.method !== "POST" || request.url !== "/orders")
      return response.writeHead(404).end();
    const body = await readBody(request);
    if (!body) return response.writeHead(413).end();
    const partner = authenticate(request, body, context);
    if (!partner) return response.writeHead(401).end();
    const order = parseOrder(body);
    if (!order) return response.writeHead(400).end();
    placeOrder({ billTo: partner, ...order });
    response.writeHead(201).end();
  });
}
`,
  };
}
