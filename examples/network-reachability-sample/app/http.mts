import { createServer } from "node:http";

type Reply = [number, unknown];

export function serve(
  route: (path: string, query: string) => Reply | Promise<Reply>,
) {
  createServer(async (req, res) => {
    if (req.method !== "GET") return res.writeHead(501).end();
    try {
      // Preserve the raw query through the gateway, including repeated keys.
      const [path = "", ...query] = req.url!.split("#", 1)[0]!.split("?");
      const [status, body] = await route(path, query.join("?"));
      res
        .writeHead(status, { "Content-Type": "application/json" })
        .end(JSON.stringify(body));
    } catch {
      res.destroy();
    }
  }).listen(8080, "0.0.0.0");
}
