// Intentionally vulnerable worker for the isolated reachability benchmark.
import { createServer } from "node:http";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
export function routeRequest(
  path: string,
  query: URLSearchParams,
  diagnostics = process.env.ENABLE_DIAGNOSTIC === "1",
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

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  createServer((req, res) => {
    if (req.method !== "GET") {
      res.writeHead(501).end();
      return;
    }
    try {
      const [path = "", ...query] = req.url!.split("?");
      const [status, body] = routeRequest(
        path,
        new URLSearchParams(query.join("?")),
      );
      res
        .writeHead(status, { "Content-Type": "application/json" })
        .end(JSON.stringify(body));
    } catch {
      res.destroy();
    }
  }).listen(8080, "0.0.0.0");
}
