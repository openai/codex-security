import assert from "node:assert/strict";
import { createSocket } from "node:dgram";
import { once } from "node:events";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import { createRequire } from "node:module";
import { join } from "node:path";
import { test } from "node:test";
import { profileConfigOverrides } from "../../scripts/codex_profile.mjs";
import { executor } from "./support/deep-scan-executor-module.ts";
import { createTemporaryDirectories } from "./support/temporary-directories.ts";

const {
  DEEP_SCAN_WORKER_PERMISSION_PROFILE_ID: workerId,
  prepareCliDeepScanSession,
  withPreflightClient,
}: typeof import("../src/deep-scan/permission-profile-preflight.js") = executor;
const sdk = createRequire(import.meta.resolve("@openai/codex-sdk"));

test(
  "native Deep Scan commands restrict workspace writes, private reads and loopback access",
  { skip: process.platform !== "linux" },
  async (t) => {
    const dirs = createTemporaryDirectories(true);
    t.after(dirs.cleanup);
    const root = await dirs.create("worker-sandbox-");
    const state = join(root, "state");
    const home = join(state, "codex-home");
    const usage = join(root, "usage");
    const cwd = join(root, "workspace");
    const roots = [join(root, "source"), state, home, usage, cwd];
    const canary = (dir: string) => join(dir, "canary");
    for (const dir of roots) {
      await mkdir(dir, { mode: 0o700 });
      await writeFile(canary(dir), "synthetic");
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
    const sandbox = executor.resolveDeepWorkerParentSandbox({
      _meta: {
        [executor.CODEX_SANDBOX_STATE_META_CAPABILITY]: { permissionProfile },
      },
    });
    assert.ok(sandbox.literalFilesystemDenies.includes(state));
    const profile = executor.workerPermissionProfile(sandbox, usage);
    const sessions = { control, [workerId]: selectProfile(workerId, profile) };

    const received = { tcp: 0, udp: 0 };
    const proxy = createServer((req, res) => res.end(req.url));
    t.after(() => proxy.close());
    proxy.on("connection", () => received.tcp++);
    await once(proxy.listen(0, "127.0.0.1"), "listening");
    const address = proxy.address();
    assert.ok(address && typeof address !== "string");
    const udp = createSocket("udp4");
    t.after(() => udp.close());
    udp.on("message", () => received.udp++);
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
            ...roots.map(canary),
          ],
          cwd,
          timeoutMs: 10_000,
        });
        assert.equal(result.exitCode, 0, String(result.stderr));
        assert.equal(result.stdout, "synthetic");
      });
      // The control must reach both listeners, and the worker must add nothing.
      assert.deepEqual(received, { tcp: 1, udp: 1 }, id);
    }
    for (const dir of roots) {
      const expected = dir === cwd ? "control" : "synthetic";
      assert.equal(await readFile(canary(dir), "utf8"), expected, dir);
    }
  },
);

function selectProfile(id: string, profile: unknown) {
  return profileConfigOverrides({
    default_permissions: id,
    [`permissions.${id}`]: profile,
  });
}
