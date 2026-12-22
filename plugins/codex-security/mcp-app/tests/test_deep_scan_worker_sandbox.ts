import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createSocket } from "node:dgram";
import { once } from "node:events";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import { createRequire } from "node:module";
import { join } from "node:path";
import { test } from "node:test";
import { profileConfigOverrides } from "../../scripts/codex_profile.mjs";
import { importSource } from "./import-module.ts";
import { workerPermissionProfile } from "./support/deep-scan-executor-module.ts";
import { testDirectories } from "./support/temporary-directories.ts";

const {
  DEEP_SCAN_WORKER_PERMISSION_PROFILE_ID: workerId,
  prepareCliDeepScanSession,
  withPreflightClient,
}: typeof import("../src/deep-scan/permission-profile-preflight.js") = await importSource(
  "src/deep-scan/permission-profile-preflight.ts",
);
const {
  CODEX_SANDBOX_STATE_META_CAPABILITY,
  resolveDeepWorkerParentSandbox,
}: typeof import("../src/deep-scan/parent-sandbox.js") = await importSource(
  "src/deep-scan/parent-sandbox.ts",
);
const sdk = createRequire(import.meta.resolve("@openai/codex-sdk"));
const sandboxSetupErrors = [
  "error building bubblewrap command: app-server socket directory must be a user-owned directory with mode 0700",
  "bwrap: setting up uid map: Permission denied",
  "bwrap: loopback: Failed RTM_NEWADDR: Operation not permitted",
];

test(
  "native Deep Scan commands restrict workspace writes, private reads and loopback access",
  { skip: process.platform !== "linux" },
  async (t) => {
    const dirs = testDirectories(t);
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

    // Codex won't install its helper binaries when CODEX_HOME is under TMPDIR.
    const TMPDIR = await dirs.create("worker-tmp-");
    const PATH = process.env.PATH ?? "/usr/bin:/bin";
    const runtime = {
      codexPath: process.execPath,
      commandArgs: [sdk.resolve("@openai/codex/bin/codex.js")],
      cwd,
      env: { PATH, HOME: root, TMPDIR, CODEX_HOME: home },
      signal: AbortSignal.timeout(30_000),
    };
    // Some Linux hosts cannot nest Bubblewrap. Check the default sandbox
    // independently so a failure of either profile below still fails the test.
    const probe = spawnSync(
      process.execPath,
      [...runtime.commandArgs, "sandbox", "--", process.execPath, "--version"],
      { cwd, env: runtime.env, encoding: "utf8", timeout: 10_000 },
    );
    assert.ifError(probe.error);
    if (
      probe.status === 1 &&
      sandboxSetupErrors.some((message) => probe.stderr.includes(message))
    )
      return t.skip(probe.stderr.trim());
    assert.equal(probe.status, 0, probe.stderr);

    const control = {
      filesystem: {
        ":root": "read",
        [cwd]: { ".": "write" },
        [state]: { ".": "deny" },
      },
      network: { enabled: true },
    };
    const { permissionProfile } = await prepareCliDeepScanSession({
      ...runtime,
      configOverrides: selectProfile("control", control),
      prompt: "Sandbox fixture",
    });
    const sandbox = resolveDeepWorkerParentSandbox({
      _meta: {
        [CODEX_SANDBOX_STATE_META_CAPABILITY]: { permissionProfile },
      },
    });
    assert.ok(sandbox.literalFilesystemDenies?.includes(state));
    const profile = workerPermissionProfile(sandbox, usage);
    const profiles = { control, [workerId]: profile };

    const received = { tcp: 0, udp: [] as string[] };
    const proxy = createServer((req, res) => res.end(req.url));
    t.after(() => proxy.close());
    proxy.on("connection", () => received.tcp++);
    await once(proxy.listen(0, "127.0.0.1"), "listening");
    const address = proxy.address();
    assert.ok(address && typeof address !== "string");
    const udp = createSocket("udp4");
    t.after(() => udp.close());
    udp.on("message", (data) => received.udp.push(data.toString()));
    await once(udp.bind(0, "127.0.0.1"), "listening");

    // command/exec does not report a profile ID. Exercise the native default
    // in both sessions and compare behavior against the same live canaries.
    for (const [id, expected] of Object.entries(profiles)) {
      const options = {
        ...runtime,
        configOverrides: selectProfile(id, expected),
      };
      await withPreflightClient(options, async (client) => {
        const { config } = await client.request("config/read", { cwd });
        assert.partialDeepStrictEqual(config, {
          default_permissions: id,
          permissions: { [id]: expected },
        });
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
      if (id === "control" && !received.udp.length)
        await once(udp, "message", { signal: runtime.signal });
      assert.deepEqual(received, { tcp: 1, udp: ["control"] }, id);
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
