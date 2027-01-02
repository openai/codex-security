import { realpathSync } from "node:fs";
import { resolve, sep } from "node:path";
import type { Context } from "./app.mts";
import { attachment } from "./downloads.mts";

function statementPath(tenantId: number, name: string) {
  const root = realpathSync(
    resolve("/srv/portal/statements", String(tenantId)),
  );
  const target = realpathSync(resolve(root, name));
  if (!target.startsWith(root + sep)) throw 403;
  return target;
}

export function statements({ path, tenantId }: Context) {
  const account = /^\/account\/statements\/(\d+)\/(.+)$/.exec(path);
  if (account)
    return attachment(statementPath(Number(account[1]), account[2]!));

  const billing = /^\/billing\/statements\/(.+)$/.exec(path);
  if (billing) return attachment(statementPath(tenantId, billing[1]!));
}
