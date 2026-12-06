import { execFileSync } from "node:child_process";
import { join } from "node:path";
import { createServer } from "node:net";
import { once } from "node:events";
import { expect, test } from "bun:test";
import { startProviderTransport } from "../src/provider-transport.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";

test.skipIf(!Bun.which("openssl"))(
  "streams via the selected CA bundle with a parseable heartbeat",
  async () => {
    await using fixture = await scopedTemporaryDirectory("provider-ca-");
    const cert = join(fixture.path, "server.pem");
    const key = join(fixture.path, "key.pem");
    execFileSync(
      "openssl",
      [
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-days",
        "1",
        "-keyout",
        key,
        "-out",
        cert,
        "-subj",
        "/CN=fixture",
        "-addext",
        "subjectAltName=IP:127.0.0.1",
      ],
      { stdio: "ignore" },
    );
    await using upstream = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      tls: { cert: Bun.file(cert), key: Bun.file(key) },
      fetch: () =>
        new Response('data: {"type":"response.completed"}\n\n', {
          headers: { "content-type": "text/event-stream" },
        }),
    });
    async function request(environment: NodeJS.ProcessEnv) {
      await using transport = await startProviderTransport(
        upstream.url.href,
        "/responses",
        (body) => ({
          body,
          async *events(frames) {
            yield null;
            yield* frames;
          },
        }),
        environment,
      );
      const response = await fetch(transport.baseUrl + "/responses", {
        method: "POST",
        body: "{}",
      });
      return response.status === 200 ? await response.text() : response.status;
    }
    const streaming =
      'data: {"type":"response.in_progress"}\n\ndata: {"type":"response.completed"}\n\n';
    expect(
      await request({
        CODEX_CA_CERTIFICATE: cert,
        SSL_CERT_FILE: cert + ".missing",
      }),
    ).toBe(streaming);
    expect(
      await request({ CODEX_CA_CERTIFICATE: "", SSL_CERT_FILE: cert }),
    ).toBe(streaming);
    expect(await request({})).toBe(502);
  },
);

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
    await using adapter = await startProviderTransport(
      upstream.url.href,
      "/responses",
      (body) => ({
        body,
        response: (value) => value,
        events: (frames) => frames,
      }),
      { HTTP_PROXY: gateway.url.href, NO_PROXY: noProxy },
    );
    const result = await fetch(adapter.baseUrl + "/responses", {
      method: "POST",
      body: "{}",
    });
    return await result.json();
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
  await using transport = await startProviderTransport(
    "https://synthetic.invalid",
    "/responses",
    (body) => ({ body, events: (frames) => frames }),
    { https_proxy: `http://127.0.0.1:${port}` },
  );
  const result = await fetch(transport.baseUrl + "/responses", {
    method: "POST",
    body: "{}",
  });
  expect(result.status).toBe(502);
  expect(requestLine).toBe("CONNECT synthetic.invalid:443 HTTP/1.1");
});
