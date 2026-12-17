import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { test } from "node:test";
import { buildServer } from "./build-server.ts";
import { startRpcServer } from "./support/rpc-server.ts";
import { temporaryDirectory } from "./support/temporary-directories.ts";

test("scan startup failures reach the MCP caller", async (t) => {
  const root = await temporaryDirectory("workbench-start-errors-", true);
  t.after(() => rm(root, { recursive: true, force: true }));
  const bundle = join(root, "mcp", "server.cjs");
  await buildServer(bundle);
  const server = startRpcServer({
    command: process.execPath,
    args: [bundle, "--stdio"],
    env: {
      ...process.env,
      CODEX_SECURITY_PLUGIN_ROOT: root,
      CODEX_SECURITY_STATE_DIR: root,
      CODEX_SECURITY_SCAN_ROOT: undefined,
    },
  });
  t.after(() => server.stop());
  await server.initialize("scan-start-errors");
  let id = 1;
  async function start(beforeExit = "") {
    await writeFile(
      join(root, "mcp/helpers.mjs"),
      `import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import {resolve} from "node:path";
const {args,payload} = JSON.parse(readFileSync(0,"utf8"));
if(payload){
assert.equal(process.argv[2],"start-scan");
assert.equal(payload.scanRoot,resolve("scans"));
} else {
assert.equal(args[0],"start-scan");
assert.equal(args[args.indexOf("--scan-root")+1],resolve("scans"));
}
${beforeExit}
process.exitCode = 23;
`,
    );
    const { result } = await server.callTool(++id, {
      name: "start_codex_security_scan",
      arguments: { sessionId: randomUUID() },
    });
    assert.equal(result.isError, true);
    assert.equal(result.content[0].type, "text");
    return result.content[0].text;
  }
  assert.equal(
    await start(
      'process.stderr.write("Could not open the scan database.\\nFixture diagnostic.")',
    ),
    "Could not open the scan database.\nFixture diagnostic.",
  );
  assert.equal(
    await start(),
    "Codex Security workbench start-scan exited with code 23.",
  );
  if (process.platform !== "win32") {
    assert.equal(
      await start("process.kill(process.pid, 'SIGTERM')"),
      "Codex Security workbench start-scan was terminated by signal SIGTERM.",
    );
  }
});
