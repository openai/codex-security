import type { Context } from "./app.mts";

const allowed = new Set([
  "https://catalog.example.test/status",
  "https://shipping.example.test/status",
]);

export async function partners({ path, query }: Context) {
  const options = {
    method: "HEAD",
    redirect: "manual",
    signal: AbortSignal.timeout(3000),
  } as const;
  if (path === "/account/partner-status") {
    const response = await fetch(query.get("url")!, options);
    return Response.json({ status: response.status });
  }
  if (path === "/billing/partner-status") {
    const url = query.get("url");
    if (!url || !allowed.has(url)) throw 400;
    const response = await fetch(url, options);
    return Response.json({ status: response.status });
  }
}
