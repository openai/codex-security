import { definedEnvironment } from "../../src/codex-sdk-environment.js";

export function loopbackCodexEnvironment(home: string) {
  const { PATH, SystemRoot, ComSpec, TEMP, TMP, TMPDIR } = process.env;
  return {
    ...definedEnvironment({ PATH, SystemRoot, ComSpec, TEMP, TMP, TMPDIR }),
    HOME: home,
    USERPROFILE: home,
    CODEX_HOME: home,
    // Keep background marketplace and model discovery traffic local too.
    GIT_ALLOW_PROTOCOL: "file",
    HTTPS_PROXY: "http://127.0.0.1:1",
    HTTP_PROXY: "http://127.0.0.1:1",
    NO_PROXY: "127.0.0.1",
  };
}

export function responseStream(
  index: number,
  items: unknown[] | string,
  usage: Record<string, unknown> = {
    input_tokens: 2,
    output_tokens: 1,
    total_tokens: 3,
  },
) {
  const response = { id: "response-" + index, usage };
  if (typeof items === "string")
    items = [
      {
        type: "message",
        role: "assistant",
        id: "answer-" + index,
        content: [{ type: "output_text", text: items }],
      },
    ];
  const events = [
    { type: "response.created", response },
    ...items.map((item) => ({ type: "response.output_item.done", item })),
    { type: "response.completed", response },
  ];
  return new Response(
    events.map((e) => "data: " + JSON.stringify(e) + "\n\n").join(""),
    { headers: { "Content-Type": "text/event-stream" } },
  );
}

export interface ModelRequest {
  metadata: { thread_id: string; codex_security_worker_role?: string };
  body: string;
}

export function loopbackModel(
  reply: (
    request: ModelRequest,
    headers: Headers,
  ) => Response | Promise<Response>,
  routes: Record<string, (request: Request) => Promise<Response>> = {},
) {
  return Bun.serve({
    hostname: "127.0.0.1",
    // Concurrent fixtures can hold a request until a second native process starts.
    idleTimeout: process.platform === "win32" ? 180 : 60,
    port: 0,
    routes,
    async fetch(request) {
      const path = new URL(request.url).pathname;
      if (path === "/v1/models") return Response.json({ models: [] });
      if (path !== "/v1/responses") return new Response(null, { status: 404 });
      // Native Codex immediately falls back to HTTP on 426.
      if (request.headers.get("upgrade") === "websocket")
        return new Response(null, { status: 426 });
      if (request.method !== "POST") return new Response(null, { status: 405 });
      const metadata = JSON.parse(
        request.headers.get("x-codex-turn-metadata")!,
      );
      const body =
        request.headers.get("content-encoding") === "zstd"
          ? (await Bun.zstdDecompress(await request.arrayBuffer())).toString()
          : await request.text();
      return reply({ metadata, body }, request.headers);
    },
  });
}
