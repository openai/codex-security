import assert from "node:assert/strict";
import childProcess, { spawnSync, type SpawnOptions } from "node:child_process";
import { createSocket } from "node:dgram";
import { once } from "node:events";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import { createRequire } from "node:module";
import { join } from "node:path";
import { test } from "node:test";
import { profileConfigOverrides } from "../../scripts/codex_profile.mjs";
import { assertFlagPair, nativeConfigOverrides } from "./assertions.ts";
import {
  assertReadOnlyWorkerPolicy,
  workerRequest,
} from "./deep_scan_executor_fixture.ts";
import { syncBuiltinMocks } from "./import-module.ts";
import { executor } from "./support/deep-scan-executor-module.ts";
import { importSource } from "./import-module.ts";
import {
  CODEX_SANDBOX_STATE_META_CAPABILITY,
  resolveDeepWorkerParentSandbox,
  resolveDeepWorkerScratchAccess,
} from "./support/parent-sandbox.ts";
import { testDirectories } from "./support/temporary-directories.ts";

const {
  CodexSdkWorkerExecutor,
}: typeof import("../src/deep-scan/executor.js") = executor;
const {
  DEEP_SCAN_WORKER_PERMISSION_PROFILE_ID: workerId,
  prepareCliDeepScanSession,
  preflightDeepScanWorkerPermissionProfile,
  withPreflightClient,
}: typeof import("../src/deep-scan/permission-profile-preflight.js") = await importSource(
  "src/deep-scan/permission-profile-preflight.ts",
);
const sdk = createRequire(import.meta.resolve("@openai/codex-sdk"));
const sandboxSetupErrors = [
  "error building bubblewrap command: app-server socket directory must be a user-owned directory with mode 0700",
  "bwrap: setting up uid map: Permission denied",
  "bwrap: loopback: Failed RTM_NEWADDR: Operation not permitted",
];

test(
  "native commands with new and resumed Deep Scan worker settings restrict files, loopback and proxy access",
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
    const codex = sdk.resolve("@openai/codex/bin/codex.js");
    const runtime = {
      codexPath: process.execPath,
      cwd,
      env: { PATH, HOME: root, TMPDIR, CODEX_HOME: home },
      signal: AbortSignal.timeout(60_000),
    };
    // Some Linux hosts cannot nest Bubblewrap. Check the default sandbox
    // independently so a failure of either profile below still fails the test.
    const probe = spawnSync(
      process.execPath,
      [codex, "sandbox", "--", process.execPath, "--version"],
      { cwd, env: runtime.env, encoding: "utf8", timeout: 10_000 },
    );
    assert.ifError(probe.error);
    if (
      probe.status === 1 &&
      sandboxSetupErrors.some((message) => probe.stderr.includes(message))
    )
      return t.skip(probe.stderr.trim());
    assert.equal(probe.status, 0, probe.stderr);

    const received = {
      tcp: 0,
      udp: [] as string[],
      proxy: 0,
    };
    async function listen(server: ReturnType<typeof createServer>) {
      t.after(() => server.close());
      await once(server.listen(0, "127.0.0.1"), "listening");
      const address = server.address();
      assert.ok(address && typeof address !== "string");
      return address.port;
    }
    const tcp = createServer((_req, res) => res.end());
    tcp.on("connection", () => received.tcp++);
    const port = await listen(tcp);
    const proxy = createServer((_req, res) => res.writeHead(403).end());
    proxy.on("connect", (req, socket) => {
      // CONNECT hands us the socket without HTTP's error handler. A client
      // may reset it after receiving the reply. The probe checks its own status.
      socket.on("error", (error: NodeJS.ErrnoException) => {
        if (error.code !== "ECONNRESET") throw error;
      });
      // The app server can use the same proxy for its own background requests.
      if (req.url !== "canary.invalid:443") {
        socket.end("HTTP/1.1 403 Forbidden\r\n\r\n");
        return;
      }
      received.proxy++;
      // Acknowledge CONNECT without resolving or forwarding the target.
      socket.end("HTTP/1.1 200 Connection Established\r\n\r\n");
    });
    const HTTPS_PROXY = `http://127.0.0.1:${await listen(proxy)}`;
    const env = { ...runtime.env, HTTP_PROXY: HTTPS_PROXY, HTTPS_PROXY };

    // Run native app-server sessions, but intercept SDK exec before inference.
    const originalEnv = process.env;
    t.after(() => {
      process.env = originalEnv;
    });
    process.env = { ...env, CODEX_CLI_PATH: process.execPath };
    const { spawn } = childProcess;
    const captured = new Error("Captured worker launch");
    const launches = t.mock.method(
      childProcess,
      "spawn",
      (command: string, args: readonly string[], options: SpawnOptions) => {
        assert.equal(command, process.execPath);
        if (args[0] === "exec") throw captured;
        assert.deepEqual(args.slice(-2), ["app-server", "--stdio"]);
        return spawn(command, [codex, ...args], options);
      },
    );
    syncBuiltinMocks(t);

    const control = {
      filesystem: {
        ":root": "read",
        [cwd]: { ".": "write" },
        [state]: { ".": "deny" },
      },
      network: { enabled: true },
    };
    const controlLaunch = {
      env,
      configOverrides: profileConfigOverrides({
        default_permissions: "control",
        "permissions.control": control,
      }),
    };
    const { permissionProfile } = await prepareCliDeepScanSession({
      ...runtime,
      ...controlLaunch,
      prompt: "Sandbox fixture",
    });
    const sandbox = resolveDeepWorkerParentSandbox({
      _meta: {
        [CODEX_SANDBOX_STATE_META_CAPABILITY]: { permissionProfile },
      },
    });
    assert.ok(sandbox.literalFilesystemDenies?.includes(state));
    const profile = executor.workerPermissionProfile(sandbox, usage);
    const udp = createSocket("udp4");
    t.after(() => udp.close());
    udp.on("message", (data) => received.udp.push(data.toString()));
    await once(udp.bind(0, "127.0.0.1"), "listening");

    const prompt = join(root, "prompt");
    await writeFile(prompt, "Sandbox fixture");
    const worker = new CodexSdkWorkerExecutor({ parentSandbox: sandbox });
    async function workerLaunch(resumeThreadId?: string) {
      await assert.rejects(
        worker.run(
          workerRequest(prompt, cwd, {
            resumeThreadId,
            workerUsageDirectory: usage,
            signal: runtime.signal,
          }),
        ),
        (error) => error === captured,
      );
      const [, args, options] = launches.mock.calls.at(-1)!.arguments;
      assert.equal(args[0], "exec");
      assertFlagPair(args, "--cd", cwd);
      assertReadOnlyWorkerPolicy(args);
      assert.equal(args.includes("resume"), Boolean(resumeThreadId));
      if (resumeThreadId)
        assert.deepEqual(args.slice(-3), ["resume", "--", resumeThreadId]);
      assert.equal(options.env?.HTTP_PROXY, env.HTTP_PROXY);
      assert.equal(options.env?.HTTPS_PROXY, env.HTTPS_PROXY);
      return {
        configOverrides: nativeConfigOverrides(args),
        env: options.env as Record<string, string>,
      };
    }

    async function check(
      phase: string,
      launch: { configOverrides: string[]; env: Record<string, string> },
      expectedWorker = profile,
    ) {
      const id = phase === "control" ? "control" : workerId;
      const expected = id === "control" ? control : expectedWorker;
      await withPreflightClient({ ...runtime, ...launch }, async (client) => {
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
            phase,
            String(port),
            String(udp.address().port),
            launch.env.HTTPS_PROXY,
            ...roots.map(canary),
          ],
          cwd,
          timeoutMs: 10_000,
        });
        assert.equal(result.exitCode, 0, `${phase}: ${result.stderr}`);
        assert.equal(result.stdout, "synthetic");
      });
      // Only the control may reach the canaries.
      if (id === "control" && !received.udp.length)
        await once(udp, "message", { signal: runtime.signal });
      assert.deepEqual(received, { tcp: 1, udp: ["control"], proxy: 1 }, phase);
    }
    await check("control", controlLaunch);
    await check("new", await workerLaunch());
    await check("resumed", await workerLaunch("synthetic-thread"));
    const scratchPath = join(cwd, "scratch]");
    const access = await resolveDeepWorkerScratchAccess(
      sandbox,
      scratchPath,
      roots[0],
    );
    assert.ok(access);
    const expectedProfile = executor.workerPermissionProfile(
      sandbox,
      usage,
      access,
    );
    const launch = {
      env,
      configOverrides: profileConfigOverrides({
        default_permissions: workerId,
        [`permissions.${workerId}`]: expectedProfile,
      }),
    };
    const result = await preflightDeepScanWorkerPermissionProfile({
      ...runtime,
      ...launch,
      scratchPath,
      expectedProfile,
    });
    assert.equal(result.scratchWritable, true);
    await check("scratch", launch, expectedProfile);
    for (const dir of roots) {
      const expected = dir === cwd ? "control" : "synthetic";
      assert.equal(await readFile(canary(dir), "utf8"), expected, dir);
    }
  },
);
