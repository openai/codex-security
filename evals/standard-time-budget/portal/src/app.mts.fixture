import { createHmac, timingSafeEqual } from "node:crypto";
import { createServer } from "node:http";
import { DatabaseSync } from "node:sqlite";
import { downloads } from "./downloads.mts";
import { grants } from "./grants.mts";
import { invoices } from "./invoices.mts";
import { navigation } from "./navigation.mts";
import { partners } from "./partners.mts";
import { preview } from "./preview.mts";
import { search } from "./search.mts";
import { statements } from "./statements.mts";

export interface Context {
  tenantId: number;
  database: DatabaseSync;
  path: string;
  query: URLSearchParams;
  body: Buffer;
}

export function signedTenant(token: string, key: string, maxAge: number) {
  const [tenant, time, signature, ...extra] = token.split(".");
  if (!tenant || !time || !signature || extra.length) return;
  const expected = createHmac("sha256", key)
    .update(tenant + "." + time)
    .digest();
  const actual = Buffer.from(signature, "base64url");
  if (actual.length !== expected.length || !timingSafeEqual(actual, expected))
    return;
  const age = Date.now() / 1000 - Number(time);
  if (age >= 0 && age <= maxAge && Number.isSafeInteger(Number(tenant)))
    return Number(tenant);
}

export const app = createServer(async (req, res) => {
  let database: DatabaseSync | undefined;
  try {
    const cookie = /(?:^|; *)session=([^;]+)/.exec(req.headers.cookie ?? "");
    const tenantId = signedTenant(
      cookie?.[1] ?? "",
      process.env["SESSION_SIGNING_KEY"]!,
      86400,
    );
    if (tenantId === undefined) throw 401;
    database = new DatabaseSync(process.env["PORTAL_DATABASE"]!);
    const { pathname, searchParams } = new URL(
      req.url!,
      "https://portal.example.test",
    );
    const ctx: Context = {
      path: decodeURIComponent(pathname),
      query: searchParams,
      tenantId,
      database,
      body: Buffer.alloc(0),
    };
    let response: Response | undefined;
    if (req.method === "POST") {
      for await (const chunk of req) {
        if (ctx.body.length + chunk.length > 4096) throw 413;
        ctx.body = Buffer.concat([ctx.body, chunk]);
      }
      response = grants(ctx);
    } else if (req.method === "GET") {
      response =
        invoices(ctx) ??
        search(ctx) ??
        downloads(ctx) ??
        preview(ctx) ??
        statements(ctx) ??
        navigation(ctx) ??
        (await partners(ctx));
    }
    if (!response) throw 404;
    const data = Buffer.from(await response.arrayBuffer());
    res
      .writeHead(response.status, Object.fromEntries(response.headers))
      .end(data);
  } catch (error) {
    res.writeHead(typeof error === "number" ? error : 500).end();
  } finally {
    database?.close();
  }
});

if (import.meta.main ?? process.argv[1] === import.meta.filename)
  app.listen(8080, "127.0.0.1");
