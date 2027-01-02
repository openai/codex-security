import { once } from "node:events";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { join } from "node:path";
import { expect, test } from "bun:test";
import { nodeCommand, runCommand } from "./support/shell.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";
import { buildNodeModule } from "./support/test-subprocess.js";

test("the CLI sends its own HTTPS requests through the environment proxy", async () => {
  await using directory = await scopedTemporaryDirectory("env-proxy-");
  await Bun.write(
    join(directory.path, "package-lock.json"),
    JSON.stringify({
      lockfileVersion: 3,
      packages: { "node_modules/lodash": { version: "4.17.20" } },
    }),
  );
  const tunnels = new Set<string>();
  await using proxy = createServer().on("connect", (request, socket) => {
    tunnels.add(request.url!);
    socket.end("HTTP/1.1 502 Bad Gateway\r\n\r\n");
  });
  proxy.listen(0, "127.0.0.1");
  await once(proxy, "listening");

  const { status, stderr } = await runCommand(
    nodeCommand().command,
    [await buildNodeModule("src/cli.ts"), "dependency", "alerts", "."],
    {
      cwd: directory.path,
      env: {
        PATH: process.env["PATH"],
        SystemRoot: process.env["SystemRoot"],
        CODEX_SECURITY_STATE_DIR: join(directory.path, "state"),
        // The proxy may omit its scheme.
        https_proxy: `127.0.0.1:${(proxy.address() as AddressInfo).port}`,
      },
    },
  );

  expect(status).toBe(2);
  expect(stderr).toContain("Could not load OSV advisories");
  expect([...tunnels]).toEqual([
    "osv-vulnerabilities.storage.googleapis.com:443",
  ]);
});

test.each([undefined, "--use-env-proxy"])(
  "leaves native proxy settings alone with NODE_OPTIONS=%p",
  async (NODE_OPTIONS) => {
    const { status, stderr } = await runCommand(
      nodeCommand().command,
      [await buildNodeModule("src/cli.ts"), "--version"],
      {
        env: {
          PATH: process.env["PATH"],
          SystemRoot: process.env["SystemRoot"],
          NODE_OPTIONS,
          ALL_PROXY: "socks4://user:secret@127.0.0.1:1",
        },
      },
    );
    expect(status, stderr).toBe(0);
    expect(stderr.includes("Ignoring the proxy")).toBe(!NODE_OPTIONS);
    expect(stderr).not.toContain("secret");
  },
);
