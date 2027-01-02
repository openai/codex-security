import { serve } from "./http.mts";

const targets = new Map([
  ["/open", process.env["OPEN_WORKER_HOST"]],
  ["/blocked", process.env["BLOCKED_WORKER_HOST"]],
  ["/acl-blocked", process.env["ACL_BLOCKED_WORKER_HOST"]],
]);

export async function routeRequest(
  path: string,
  query: string,
  hosts = targets,
  request: (url: string, options: RequestInit) => Promise<Response> = fetch,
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

if (import.meta.main ?? process.argv[1] === import.meta.filename)
  serve(routeRequest);
