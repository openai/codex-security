import type { Context } from "./app.mts";

function redirect(location: string) {
  return new Response(null, { status: 302, headers: { location } });
}

export function navigation({ path, query }: Context) {
  const destination = query.get("next") ?? "";
  if (path === "/account/continue") {
    if (destination.startsWith("/")) return redirect(destination);
    throw 400;
  }
  if (path === "/billing/continue") {
    if (["/billing/search", "/billing/preview"].includes(destination))
      return redirect(destination);
    throw 400;
  }
}
