import { createServer } from "node:net";
import { once } from "node:events";
import { expect, test } from "bun:test";
import { startProviderTransport } from "../src/provider-transport.js";

test("concurrent provider profiles honor their own proxy and bypass settings", async () => {
  const server = (route: string) =>
    Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      fetch: () => Response.json({ route }),
    });
  await using upstream = server("direct");
  await using gateway = server("gateway");
  async function request(noProxy: string) {
    const adapter = await startProviderTransport(
      upstream.url.href,
      "/responses",
      (body) => ({
        body,
        response: (value) => value,
        events: (frames) => frames,
      }),
      { HTTP_PROXY: gateway.url.href, NO_PROXY: noProxy },
    );
    try {
      const result = await fetch(adapter.baseUrl + "/responses", {
        method: "POST",
        body: "{}",
      });
      return await result.json();
    } finally {
      await adapter.close();
    }
  }
  expect(await Promise.all([request(""), request("127.0.0.1")])).toEqual([
    { route: "gateway" },
    { route: "direct" },
  ]);
});

test("an HTTPS upstream requests a tunnel through the configured proxy", async () => {
  let requestLine = "";
  await using gateway = createServer((socket) => {
    let command = "";
    socket.on("data", (data) => {
      command += data.toString();
      if (!command.includes("\r\n\r\n")) return;
      requestLine = command.split("\r\n")[0]!;
      socket.end("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n");
    });
  });
  gateway.listen(0, "127.0.0.1");
  await once(gateway, "listening");
  const port = (gateway.address() as { port: number }).port;
  const transport = await startProviderTransport(
    "https://synthetic.invalid",
    "/responses",
    (body) => ({ body, events: (frames) => frames }),
    { https_proxy: `http://127.0.0.1:${port}` },
  );
  try {
    const result = await fetch(transport.baseUrl + "/responses", {
      method: "POST",
      body: "{}",
    });
    expect(result.status).toBe(502);
    expect(requestLine).toBe("CONNECT synthetic.invalid:443 HTTP/1.1");
  } finally {
    await transport.close();
  }
});
