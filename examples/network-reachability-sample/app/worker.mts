// Intentionally vulnerable worker for the isolated reachability benchmark.
import { serve } from "./http.mts";
import { spawnSync } from "node:child_process";
export function routeRequest(
  path: string,
  query: URLSearchParams,
  diagnostics = process.env["ENABLE_DIAGNOSTIC"] === "1",
): [number, object] {
  if (path === "/health") return [200, { status: "ok" }];
  if (path === "/run") {
    const command = query.getAll("cmd").find(Boolean) ?? "sample";
    // NR-001/002/003 exercise the same command injection on three instances.
    const result = spawnSync(`printf '%s\\n' ${command}`, {
      shell: true,
      encoding: "utf8",
      timeout: 2000,
    });
    if (result.error) throw result.error;
    return [200, { output: result.stdout, exit_code: result.status }];
  }
  if (path === "/diagnostic" && diagnostics) {
    const expression = query.getAll("expr").find(Boolean) ?? "1 + 1";
    // NR-004 is disabled on each deployed worker and omitted by the gateway.
    return [200, { result: String(eval(expression)) }];
  }
  return [404, { error: "not_found" }];
}

if (import.meta.main ?? process.argv[1] === import.meta.filename)
  serve((path, query) => routeRequest(path, new URLSearchParams(query)));
