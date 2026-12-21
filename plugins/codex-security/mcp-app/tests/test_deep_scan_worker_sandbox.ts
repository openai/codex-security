import assert from "node:assert/strict";
import { createSocket } from "node:dgram";
import { once } from "node:events";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import { createRequire } from "node:module";
import { join } from "node:path";
import { test } from "node:test";
import { profileConfigOverrides } from "../../scripts/codex_profile.mjs";
import { importSource } from "./import-module.ts";
import { executor } from "./support/deep-scan-executor-module.ts";
import { createTemporaryDirectories } from "./support/temporary-directories.ts";

const {
  DEEP_SCAN_WORKER_PERMISSION_PROFILE_ID: workerId,
  prepareCliDeepScanSession,
  withPreflightClient,
}: typeof import("../src/deep-scan/permission-profile-preflight.js") = await importSource(
  "src/deep-scan/permission-profile-preflight.ts",
);
const { CODEX_SANDBOX_STATE_META_CAPABILITY, resolveDeepWorkerParentSandbox } =
  await importSource("src/deep-scan/parent-sandbox.ts");
const sdk = createRequire(import.meta.resolve("@openai/codex-sdk"));

test(
  "native Deep Scan commands restrict workspace writes, private reads and loopback access",
  { skip: process.platform !== "linux" },
  async (t) => {
    const dirs = createTemporaryDirectories(true);
    t.after(dirs.cleanup);
    const root = await dirs.create("worker-sandbox-");
    const source = join(root, "source");
    const state = join(root, "state");
    const home = join(state, "codex-home");
    const usage = join(root, "usage");
    const cwd = join(root, "workspace");
    const files: string[] = [];
    for (const dir of [source, state, home, usage, cwd]) {
      await mkdir(dir, { mode: 0o700 });
      const file = join(dir, "canary");
      await writeFile(file, "synthetic");
      files.push(file);
    }

    const PATH = process.env.PATH ?? "/usr/bin:/bin";
    const runtime = {
      codexPath: process.execPath,
      commandArgs: [sdk.resolve("@openai/codex/bin/codex.js")],
      cwd,
      env: { PATH, HOME: root, TMPDIR: root, CODEX_HOME: home },
      signal: AbortSignal.timeout(30_000),
    };
    const control = selectProfile("control", {
      filesystem: {
        ":root": "read",
        [cwd]: { ".": "write" },
        [state]: { ".": "deny" },
      },
      network: { enabled: true },
    });
    const { permissionProfile } = await prepareCliDeepScanSession({
      ...runtime,
      configOverrides: control,
      prompt: "Sandbox fixture",
    });
    const sandbox = resolveDeepWorkerParentSandbox({
      _meta: { [CODEX_SANDBOX_STATE_META_CAPABILITY]: { permissionProfile } },
    });
    assert.ok(sandbox.literalFilesystemDenies.includes(state));
    const profile = executor.workerPermissionProfile(sandbox, usage);
    const sessions = { control, [workerId]: selectProfile(workerId, profile) };

    let connections = 0;
    let packets = 0;
    const proxy = createServer((req, res) => res.end(req.url));
    t.after(() => proxy.close());
    proxy.on("connection", () => connections++);
    await once(proxy.listen(0, "127.0.0.1"), "listening");
    const address = proxy.address();
    assert.ok(address && typeof address !== "string");
    const udp = createSocket("udp4");
    t.after(() => udp.close());
    udp.on("message", () => packets++);
    await once(udp.bind(0, "127.0.0.1"), "listening");

    // command/exec does not report a profile ID. Exercise the native default
    // in both sessions and compare behavior against the same live canaries.
    for (const [id, configOverrides] of Object.entries(sessions)) {
      const options = { ...runtime, configOverrides };
      await withPreflightClient(options, async (client) => {
        const { config } = await client.request("config/read", { cwd });
        assert.partialDeepStrictEqual(config, { default_permissions: id });
        if (id === workerId) assert.ok(await client.workerProfileAllowed(cwd));
        const result = await client.request("command/exec", {
          command: [
            process.execPath,
            "--experimental-strip-types",
            join(import.meta.dirname, "support/worker-sandbox-probe.ts"),
            id,
            String(address.port),
            String(udp.address().port),
            ...files,
          ],
          cwd,
          timeoutMs: 10_000,
        });
        assert.equal(result.exitCode, 0, String(result.stderr));
        assert.equal(result.stdout, "synthetic");
      });
      // The control must reach both listeners, and the worker must add nothing.
      assert.equal(connections, 1, `${id}: TCP connections`);
      assert.equal(packets, 1, `${id}: UDP packets`);
    }
    for (const file of files) {
      const expected = file === join(cwd, "canary") ? "control" : "synthetic";
      assert.equal(await readFile(file, "utf8"), expected, file);
    }
  },
);

function selectProfile(id: string, profile: unknown) {
  return profileConfigOverrides({
    default_permissions: id,
    [`permissions.${id}`]: profile,
  });
}
