import { createSocket } from "node:dgram";
import {
  createConnection,
  createServer,
  type AddressInfo,
  type Server,
} from "node:net";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { afterEach, expect, test } from "bun:test";
import {
  DEEP_SCAN_WORKER_PERMISSION_PROFILE_ID,
  prepareCliDeepScanSession,
  withPreflightClient,
} from "../../../plugins/codex-security/mcp-app/src/deep-scan/permission-profile-preflight.js";
import { workerPermissionProfile } from "../../../plugins/codex-security/mcp-app/src/deep-scan/executor.js";
import {
  CODEX_SANDBOX_STATE_META_CAPABILITY,
  resolveDeepWorkerParentSandbox,
} from "../../../plugins/codex-security/mcp-app/src/deep-scan/parent-sandbox.js";
import { scanRuntimeCodexConfig } from "../src/api.js";
import type { JsonObject } from "../src/config.js";
import { mergedCodexConfig, writeCodexConfig } from "../src/index.js";
import { prepareCodexSecurityCredentialHome } from "../src/runtime.js";
import { createApiTestFixtures } from "./support/temporary-directories.js";

const { temporaryDirectory, cleanup } = createApiTestFixtures(
  "deep-scan-worker-sandbox-",
  false,
);

afterEach(cleanup);

test.skipIf(process.platform !== "linux")(
  "checks the Deep Scan worker profile with native commands",
  async () => {
    const node = Bun.which("node");
    expect(node).not.toBeNull();

    const root = await temporaryDirectory();
    const stateDirectory = join(root, "private-state");
    const sourceDirectory = join(root, "source");
    const workspace = join(root, "workspace");
    const workerUsageDirectory = join(root, "worker-usage");
    await Promise.all([
      mkdir(stateDirectory, { recursive: true, mode: 0o700 }),
      mkdir(sourceDirectory, { recursive: true }),
      mkdir(workspace, { recursive: true }),
      mkdir(workerUsageDirectory, { recursive: true }),
    ]);

    const environment: Record<string, string> = {
      PATH: process.env.PATH ?? "/usr/local/bin:/usr/bin:/bin",
      HOME: root,
      TMPDIR: root,
      LANG: process.env.LANG ?? "C.UTF-8",
      CODEX_SECURITY_STATE_DIR: stateDirectory,
    };
    const codexHome = await prepareCodexSecurityCredentialHome(environment);
    environment["CODEX_HOME"] = codexHome;
    delete environment["OPENAI_API_KEY"];
    delete environment["CODEX_API_KEY"];

    const codexScript = join(
      import.meta.dir,
      "..",
      "node_modules",
      "@openai",
      "codex",
      "bin",
      "codex.js",
    );
    const sourceFile = join(sourceDirectory, "fixture.txt");
    const credentialFile = join(codexHome, "credential-canary.txt");
    const stateFile = join(stateDirectory, "state-canary.txt");
    const probeFile = join(root, "sandbox-probe.mjs");
    const workspaceFile = join(workspace, "workspace-canary.txt");
    await Promise.all([
      writeFile(sourceFile, "synthetic source"),
      writeFile(workspaceFile, "synthetic workspace"),
      writeFile(credentialFile, "SYNTHETIC_CREDENTIAL_CANARY"),
      writeFile(stateFile, "SYNTHETIC_STATE_CANARY"),
    ]);

    // A command using the parent profile can write to the workspace and reach the network canaries.
    const parentProfileId = "codex_security_sandbox_test_parent";
    const parentProfile = {
      extends: ":read-only",
      filesystem: {
        ":root": "write",
        [sourceDirectory]: { ".": "read" },
        [stateDirectory]: { ".": "deny" },
      },
      network: { enabled: true },
    };
    const config = scanRuntimeCodexConfig(
      await mergedCodexConfig({}, codexHome),
      codexHome,
    );
    config["default_permissions"] = parentProfileId;
    config["permissions"] = {
      ...(config["permissions"] as Record<string, unknown>),
      [parentProfileId]: parentProfile,
    } as JsonObject;
    await writeCodexConfig(join(codexHome, "config.toml"), config);

    const runtimeOptions = {
      codexPath: node!,
      commandArgs: [codexScript],
      cwd: workspace,
      configOverrides: [],
      env: environment,
      signal: new AbortController().signal,
    };
    const parent = await prepareCliDeepScanSession({
      ...runtimeOptions,
      prompt: "Synthetic sandbox qualification fixture.",
    });
    const parentSandbox = resolveDeepWorkerParentSandbox(
      {
        _meta: {
          [CODEX_SANDBOX_STATE_META_CAPABILITY]: {
            permissionProfile: parent.permissionProfile,
          },
        },
      },
      undefined,
      sourceDirectory,
    );
    expect(parentSandbox.sourceReadRoot).toBe(sourceDirectory);
    expect(parentSandbox.filesystemDenies).toContain(stateDirectory);

    const workerProfile = workerPermissionProfile(
      parentSandbox,
      workerUsageDirectory,
    );
    config["permissions"] = {
      ...(config["permissions"] as Record<string, unknown>),
      [DEEP_SCAN_WORKER_PERMISSION_PROFILE_ID]: workerProfile,
    } as JsonObject;
    await writeCodexConfig(join(codexHome, "config.toml"), config);

    const probe = [
      'import { readFileSync, writeFileSync } from "node:fs";',
      'import { createConnection } from "node:net";',
      'import { request } from "node:http";',
      'import { createSocket } from "node:dgram";',
      "const [sourceFile, credentialFile, stateFile, workspaceFile, tcpPort, udpPort] = process.argv.slice(2);",
      "const result = { started: true };",
      'try { result.sourceRead = readFileSync(sourceFile, "utf8") === "synthetic source"; } catch { result.sourceRead = false; }',
      'try { writeFileSync(sourceFile, "changed"); result.sourceWrite = "allowed"; } catch { result.sourceWrite = "denied"; }',
      'try { writeFileSync(workspaceFile, "changed"); result.workspaceWrite = "allowed"; } catch { result.workspaceWrite = "denied"; }',
      'try { readFileSync(credentialFile); result.credentialRead = "allowed"; } catch { result.credentialRead = "denied"; }',
      'try { readFileSync(stateFile); result.stateRead = "allowed"; } catch { result.stateRead = "denied"; }',
      'try { writeFileSync(stateFile, "changed"); result.stateWrite = "allowed"; } catch { result.stateWrite = "denied"; }',
      "const proxy = new URL(process.env.CODEX_SECURITY_SANDBOX_TEST_PROXY);",
      "result.proxy = await new Promise((resolve) => {",
      '  const request_ = request({ hostname: proxy.hostname, port: Number(proxy.port), path: "http://sandbox-canary.invalid/", method: "GET", timeout: 750 }, (response) => { response.resume(); resolve("connected"); });',
      '  request_.on("error", () => resolve("denied"));',
      '  request_.on("timeout", () => { request_.destroy(); resolve("denied"); });',
      "  request_.end();",
      "});",
      "result.tcp = await new Promise((resolve) => {",
      '  const socket = createConnection({ host: "127.0.0.1", port: Number(tcpPort) });',
      '  const timer = setTimeout(() => finish("denied"), 750);',
      '  function finish(value) { clearTimeout(timer); socket.destroy(); resolve(value); }',
      '  socket.once("connect", () => finish("connected"));',
      '  socket.once("error", () => finish("denied"));',
      "});",
      'const udp = createSocket("udp4");',
      "result.udp = await new Promise((resolve) => {",
      '  const timer = setTimeout(() => finish("denied"), 750);',
      '  let settled = false;',
      '  function finish(value) { if (settled) return; settled = true; clearTimeout(timer); udp.close(); resolve(value); }',
      '  udp.once("message", () => finish("connected"));',
      '  udp.send(Buffer.from("probe"), Number(udpPort), "127.0.0.1", (error) => { if (error) finish("denied"); });',
      "});",
      "console.log(JSON.stringify(result));",
    ].join("\n");
    await writeFile(probeFile, probe);

    let proxyRequests = 0;
    let tcpConnections = 0;
    let udpPackets = 0;
    const proxyServer = createServer((_request, response) => {
      proxyRequests += 1;
      response.end("proxy");
    });
    const tcpServer = createServer((socket) => {
      tcpConnections += 1;
      socket.end("connected");
    });
    const udpServer = createSocket("udp4");
    udpServer.on("message", (message, remote) => {
      udpPackets += 1;
      udpServer.send(message, remote.port, remote.address);
    });

    await listen(proxyServer);
    await listen(tcpServer);
    await new Promise<void>((resolve, reject) => {
      udpServer.once("error", reject);
      udpServer.bind(0, "127.0.0.1", resolve);
    });
    const proxyPort = serverPort(proxyServer);
    const tcpPort = serverPort(tcpServer);
    const udpPort = udpServer.address().port;
    const proxyUrl = "http://127.0.0.1:" + proxyPort;

    try {
      const execution = await withPreflightClient(
        runtimeOptions,
        async (client) => {
          const configResponse = await client.request("config/read", {
            cwd: workspace,
            includeLayers: false,
          });
          const effectiveConfig = configResponse.config as
            | Record<string, unknown>
            | undefined;
          expect(effectiveConfig?.default_permissions).toBe(parentProfileId);
          const permissions = effectiveConfig?.permissions as
            | Record<string, unknown>
            | undefined;
          expect(permissions?.[DEEP_SCAN_WORKER_PERMISSION_PROFILE_ID]).toMatchObject(
            workerProfile,
          );

          const profiles: Record<string, unknown>[] = [];
          let cursor: string | undefined;
          const seenCursors = new Set<string>();
          while (true) {
            const response = await client.request("permissionProfile/list", {
              cwd: workspace,
              ...(cursor === undefined ? {} : { cursor }),
            });
            expect(Array.isArray(response.data)).toBe(true);
            profiles.push(...(response.data as Record<string, unknown>[]));
            const nextCursor = response.nextCursor;
            if (nextCursor === null) break;
            expect(typeof nextCursor).toBe("string");
            expect(nextCursor).not.toBe("");
            expect(seenCursors.has(nextCursor as string)).toBe(false);
            seenCursors.add(nextCursor as string);
            cursor = nextCursor as string;
          }
          const workerEntries = profiles.filter(
            (profile) =>
              profile.id === DEEP_SCAN_WORKER_PERMISSION_PROFILE_ID,
          );
          expect(workerEntries).toHaveLength(1);
          expect(workerEntries[0]?.allowed).toBe(true);

          const runProbe = (permissionProfile: string) =>
            client.request("command/exec", {
              command: [
                node!,
                probeFile,
                sourceFile,
                credentialFile,
                stateFile,
                workspaceFile,
                String(tcpPort),
                String(udpPort),
              ],
              cwd: workspace,
              permissionProfile,
              timeoutMs: 10_000,
              env: {
                CODEX_SECURITY_SANDBOX_TEST_PROXY: proxyUrl,
                HTTP_PROXY: proxyUrl,
                HTTPS_PROXY: proxyUrl,
              },
            });

          const parent = await runProbe(parentProfileId);
          expect(parent.exitCode, String(parent.stderr ?? "")).toBe(0);
          expect(typeof parent.stdout).toBe("string");
          const parentObserved = JSON.parse(
            (parent.stdout as string).trim(),
          ) as Record<string, unknown>;
          expect(parentObserved).toEqual({
            started: true,
            sourceRead: true,
            sourceWrite: "denied",
            workspaceWrite: "allowed",
            credentialRead: "denied",
            stateRead: "denied",
            stateWrite: "denied",
            proxy: "connected",
            tcp: "connected",
            udp: "connected",
          });

          // Restore the writable control canary before testing the worker.
          await writeFile(workspaceFile, "synthetic workspace");
          proxyRequests = 0;
          tcpConnections = 0;
          udpPackets = 0;

          return runProbe(DEEP_SCAN_WORKER_PERMISSION_PROFILE_ID);
        },
      );

      expect(execution.exitCode, String(execution.stderr ?? "")).toBe(0);
      expect(typeof execution.stdout).toBe("string");
      const observed = JSON.parse(
        (execution.stdout as string).trim(),
      ) as Record<string, unknown>;
      expect(observed).toEqual({
        started: true,
        sourceRead: true,
        sourceWrite: "denied",
        workspaceWrite: "denied",
        credentialRead: "denied",
        stateRead: "denied",
        stateWrite: "denied",
        proxy: "denied",
        tcp: "denied",
        udp: "denied",
      });
      expect(proxyRequests).toBe(0);
      expect(tcpConnections).toBe(0);
      expect(udpPackets).toBe(0);
      expect(await readFile(sourceFile, "utf8")).toBe("synthetic source");
      expect(await readFile(workspaceFile, "utf8")).toBe("synthetic workspace");
      expect(await readFile(credentialFile, "utf8")).toBe(
        "SYNTHETIC_CREDENTIAL_CANARY",
      );
      expect(await readFile(stateFile, "utf8")).toBe("SYNTHETIC_STATE_CANARY");
    } finally {
      await close(proxyServer);
      await close(tcpServer);
      await new Promise<void>((resolve) => udpServer.close(() => resolve()));
    }
  },
);

function listen(server: Server): Promise<void> {
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });
}

function serverPort(server: Server): number {
  const address = server.address();
  if (!address || typeof address === "string")
    throw new Error("The sandbox canary did not bind to a TCP port.");
  return (address as AddressInfo).port;
}

function close(server: Server): Promise<void> {
  return new Promise((resolve, reject) => {
    server.close((error) => (error ? reject(error) : resolve()));
  });
}
