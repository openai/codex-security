import type { Context } from "./app.mts";

const html = { headers: { "Content-Type": "text/html; charset=utf-8" } };

export function preview({ path, query }: Context) {
  const title = query.get("title") ?? "";
  if (path === "/account/preview")
    return new Response("<h1>" + title + "</h1>", html);
  if (path === "/billing/preview") {
    const escaped = title
      .replaceAll("&", "&amp;")
      .replaceAll("<", "&lt;")
      .replaceAll(">", "&gt;");
    return new Response("<h1>" + escaped + "</h1>", html);
  }
}
