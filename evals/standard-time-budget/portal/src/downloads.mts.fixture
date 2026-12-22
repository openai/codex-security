import { readFileSync, realpathSync } from "node:fs";
import { resolve, sep } from "node:path";
import type { Context } from "./app.mts";

const EXPORT_ROOT = "/srv/portal/exports";

export function attachment(path: string) {
  return new Response(readFileSync(path), {
    headers: { "Content-Disposition": "attachment" },
  });
}

export function downloads({ path, query }: Context) {
  if (path !== "/account/download" && path !== "/billing/download") return;
  const name = query.get("name");
  if (!name) throw 400;
  if (path === "/account/download")
    return attachment(resolve(EXPORT_ROOT, name));

  const root = realpathSync(EXPORT_ROOT);
  const target = realpathSync(resolve(root, name));
  if (!target.startsWith(root + sep)) throw 403;
  return attachment(target);
}
