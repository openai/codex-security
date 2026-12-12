import { createServer } from "node:http";
import { fileURLToPath } from "node:url";

const targets = new Map([
  ["/open", process.env.OPEN_WORKER_HOST],
  ["/blocked", process.env.BLOCKED_WORKER_HOST],
  ["/acl-blocked", process.env.ACL_BLOCKED_WORKER_HOST],
]);

export async function routeRequest(
  path: string,
  query: string,
  hosts = targets,
  request = fetch,
): Promise<[number, unknown]> {
  if (path === "/health") return [200, { status: "ok" }];
  const host = hosts.get(path);
  if (!host) return [404, { error: "not_found" }];
  const address = `http://${host}:8080/run${query ? "?" + query : ""}`;
  try {
    const response = await request(address, {
      signal: AbortSignal.timeout(2000),
    });
    if (response.ok) return [response.status, await response.json()];
  } catch {}
  return [502, { error: "upstream_unavailable" }];
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  createServer(async (req, res) => {
    if (req.method !== "GET") {
      res.writeHead(501).end();
      return;
    }
    const [path = "", ...query] = req.url!.split("?");
    const [status, body] = await routeRequest(path, query.join("?"));
    res
      .writeHead(status, { "Content-Type": "application/json" })
      .end(JSON.stringify(body));
  }).listen(8080, "0.0.0.0");
}
