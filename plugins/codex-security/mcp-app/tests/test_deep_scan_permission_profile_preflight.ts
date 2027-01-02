import { test } from "node:test";
import { pathToFileURL } from "node:url";
import { jsonLineInputSource } from "./support/json-line-input-source.ts";
import { jsonLines, readJson, readJsonLines } from "./support/json.ts";
import type { ChildProcess, SpawnOptions } from "node:child_process";
interface PreflightFixture {
  codexPath: string;
  cwd: string;
  launchPath: string;
  callsPath: string;
  readyPath: string;
  terminatedPath: string;
  descendantPidPath: string;
  children: ChildProcess[];
}
import { temporaryDirectory } from "./support/temporary-directories.ts";
import assert from "node:assert/strict";
import childProcess from "node:child_process";
import {
  appendFile,
  copyFile,
  mkdir,
  readFile,
  realpath,
  rename,
  rm,
  stat,
  writeFile,
} from "node:fs/promises";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import path from "node:path";
import { importSource } from "./import-module.ts";

const {
  DEEP_SCAN_WORKER_PERMISSION_PROFILE_ID: profileId,
  deepScanPermissionProfileFallbackError,
  preflightDeepScanWorkerPermissionProfile,
  readDeepScanRuntimeConfig,
  readDeepScanParentTurn,
  prepareCliDeepScanSession,
  withPreflightClient,
} = await importSource("src/deep-scan/permission-profile-preflight.ts");

const expectedProfile = {
  description: "Generated Deep Scan worker profile.",
  filesystem: {
    ":root": "read",
    "/repo/.env": "deny",
    "/repo/temp[1]": { ".": "deny" },
    "/": { "repo/temp[1]": "deny" },
  },
  network: { enabled: false },
};
const rawOverrides = [
  `default_permissions="${profileId}"`,
  `permissions.${profileId}={filesystem={":root"="read","/repo/.env"="deny","/repo/temp[1]"={"."="deny"},"/"={"repo/temp[1]"="deny"}},network={enabled=false}}`,
];

const unsupportedConfiguration = (error: Error) =>
  error?.name === "Error" &&
  error.message.includes("with this Codex configuration");

test("scan model advice uses the ChatGPT picker without starting a turn", async () => {
  const { scanModelCatalog } = await importSource("src/model-guidance.ts");
  const first = {
    id: "old",
    model: "old",
    hidden: true,
    upgrade: "new",
    supportedReasoningEfforts: [],
  };
  const second = {
    ...first,
    id: "new",
    model: "new",
    hidden: false,
    upgrade: null,
  };
  const pages = [{ data: [first], nextCursor: "more" }, { data: [second] }];
  for (const scenario of [
    { pages, streamResponses: true },
    { accountResult: { account: { type: "apiKey" } } },
    {
      configResult: {
        config: {
          profile: "local",
          profiles: { local: { model_provider: "other" } },
        },
      },
    },
    {
      configResult: { config: { model_catalog_json: "/fixture/models.json" } },
    },
    {
      methodErrors: { "model/list": { code: -32601, message: "Unavailable" } },
    },
  ]) {
    await withFakeCodex(
      {
        accountResult: { account: { type: "chatgpt" } },
        configResult: { config: {} },
        ...scenario,
      },
      async ({ codexPath, cwd, callsPath, children }) => {
        const previous = process.env.CODEX_CLI_PATH;
        process.env.CODEX_CLI_PATH = codexPath;
        try {
          const result = await scanModelCatalog({
            signal: new AbortController().signal,
            _meta: {
              "codex/sandbox-state-meta": {
                sandboxCwd: pathToFileURL(cwd).href,
              },
            },
          });
          assert.deepEqual(
            result,
            scenario.pages ? [first, second] : undefined,
          );
          const calls = await readJsonLines(callsPath);
          const methods = ["initialize", "initialized", "account/read"];
          if (!scenario.accountResult) methods.push("config/read");
          if (!scenario.accountResult && !scenario.configResult)
            methods.push("model/list");
          if (scenario.pages) {
            methods.push("model/list");
            assert.deepEqual(calls.at(-1).params, {
              includeHidden: true,
              cursor: "more",
            });
          }
          assert.deepEqual(
            calls.map((call) => call.method),
            methods,
          );
          assert.ok(
            children[0].exitCode !== null || children[0].signalCode !== null,
          );
        } finally {
          if (previous === undefined) delete process.env.CODEX_CLI_PATH;
          else process.env.CODEX_CLI_PATH = previous;
        }
      },
    );
  }
});

test("a catalog EOF rejects the pending read even when the process stays alive", async () => {
  await withFakeCodex({ eof: true }, async ({ codexPath, cwd }) => {
    await assert.rejects(
      withPreflightClient(
        {
          codexPath,
          cwd,
          configOverrides: [],
          context: "scan-catalog",
          signal: AbortSignal.timeout(5000),
        },
        (client: { request(method: string): Promise<unknown> }) =>
          client.request("model/list"),
      ),
      /could not exchange app-server JSON-RPC/,
    );
  });
});

test(async function testAllowedProfileAcrossPaginatedStream() {
  const codexHome = "/fixture/canonical-codex-home";
  const env = Object.freeze({
    ...process.env,
    CODEX_HOME: codexHome,
    DEEP_SCAN_PREFLIGHT_ENV_SENTINEL: "same-snapshot",
  });

  await withFakeCodex(
    {
      configResult: configReadResult({
        ...expectedProfile,
        description: "Display text from a normal config layer.",
        workspace_roots: null,
        filesystem: {
          ...expectedProfile.filesystem,
          glob_scan_max_depth: null,
        },
        network: {
          ...expectedProfile.network,
          proxy_url: null,
          domains: null,
        },
      }),
      streamResponses: true,
      catalogResults: [
        {
          data: [
            // Catalog ids are opaque; an unrelated empty id must not make the
            // desired Deep Scan profile unverifiable.
            { id: "", description: null, allowed: false },
          ],
          nextCursor: "second-page",
        },
        catalogResult(true),
      ],
    },
    async ({
      codexPath,
      cwd,
      launchPath,
      callsPath,
      children,
      terminatedPath,
    }) => {
      assert.notEqual(cwd, process.cwd());
      await preflightDeepScanWorkerPermissionProfile({
        env,
        codexPath,
        cwd,
        configOverrides: [
          ...rawOverrides,
          'model_provider="synthetic.gateway"',
        ],
        providerConfigOverrides: [
          'model_providers={"synthetic.gateway"={name="Synthetic gateway",wire_api="responses",requires_openai_auth=false}}',
        ],
        expectedProfile,
        signal: new AbortController().signal,
      });

      const launch = await readJson(launchPath);
      assert.deepEqual(launch.argv, [
        "--config",
        rawOverrides[0],
        "--config",
        rawOverrides[1],
        "--config",
        'model_provider="synthetic.gateway"',
        "--config",
        'model_providers={"synthetic.gateway"={name="Synthetic gateway",wire_api="responses",requires_openai_auth=false}}',
        "app-server",
        "--stdio",
      ]);
      const calls = await readJsonLines(callsPath);
      assert.deepEqual(
        calls.map((call) => call.method),
        [
          "initialize",
          "initialized",
          "config/read",
          "permissionProfile/list",
          "permissionProfile/list",
        ],
      );
      assert.deepEqual(calls[0].params.capabilities, { experimentalApi: true });
      assert.deepEqual(calls[2].params, { cwd, includeLayers: false });
      assert.deepEqual(calls[3].params, { cwd });
      assert.deepEqual(calls[4].params, { cwd, cursor: "second-page" });
      assert.equal(await realpath(launch.cwd), await realpath(cwd));
      assert.equal(launch.codexHome, codexHome);
      assert.equal(launch.sentinel, "same-snapshot");
      await assertPreflightStopped(children, terminatedPath);
    },
    { longExecutable: true },
  );
});

test(async function testOpenAiApiKeyFallbackPreservesNativeAuthentication() {
  for (const { account, requiresOpenaiAuth, forcedLoginMethod, expected } of [
    { account: null, requiresOpenaiAuth: true, expected: true },
    { account: { type: "apiKey" }, requiresOpenaiAuth: true, expected: false },
    { account: null, requiresOpenaiAuth: false, expected: false },
    {
      account: null,
      requiresOpenaiAuth: true,
      forcedLoginMethod: "chatgpt",
      expected: false,
    },
  ]) {
    const configResult = configReadResult(expectedProfile);
    if (forcedLoginMethod)
      configResult.config.forced_login_method = forcedLoginMethod;
    await withFakeCodex(
      {
        configResult,
        accountResult: { account, requiresOpenaiAuth },
      },
      async ({ codexPath, cwd, callsPath }) => {
        const result = await preflightDeepScanWorkerPermissionProfile({
          codexPath,
          cwd,
          configOverrides: rawOverrides,
          expectedProfile,
          allowOpenAiApiKeyFallback: true,
          signal: new AbortController().signal,
        });
        assert.equal(result.useOpenAiApiKey, expected);
        const calls = await readJsonLines(callsPath);
        const accountCalls = calls.filter(
          (call) => call.method === "account/read",
        );
        assert.equal(
          accountCalls.length,
          forcedLoginMethod === "chatgpt" ? 0 : 1,
        );
        if (accountCalls.length)
          assert.deepEqual(accountCalls[0].params, { refreshToken: false });
      },
    );
  }
});

test(async function testMalformedStreamFailsClosed() {
  for (const output of [
    "not JSON\n",
    "[]\n",
    JSON.stringify({ jsonrpc: "2.0", id: 2, result: {} }) + "\n",
    JSON.stringify({ jsonrpc: "2.0", id: 1 }) + "\n",
  ]) {
    await withFakeCodex(
      {
        rawOutputByMethod: { initialize: output },
      },
      async ({ codexPath, cwd, terminatedPath, children }) => {
        await assert.rejects(
          preflight(codexPath, cwd),
          unsupportedConfiguration,
        );
        await assertPreflightStopped(children, terminatedPath);
      },
    );
  }
});

for (const [problem, page] of [
  ["a repeated cursor", { data: [], nextCursor: "second-page" }],
  ["a duplicate profile", catalogResult(false)],
] as const) {
  test(`rejects ${problem} after an allowed profile on page one`, async () => {
    await withFakeCodex(
      {
        catalogResults: [
          { ...catalogResult(true), nextCursor: "second-page" },
          page,
        ],
      },
      async ({ codexPath, cwd, callsPath }) => {
        await assert.rejects(
          preflight(codexPath, cwd),
          unsupportedConfiguration,
        );
        const calls = (await readJsonLines(callsPath)).filter(
          (call) => call.method === "permissionProfile/list",
        );
        assert.deepEqual(
          calls.map((call) => call.params),
          [{ cwd }, { cwd, cursor: "second-page" }],
        );
      },
    );
  });
}

test(async function testDisallowedProfileGivesAdminGuidance() {
  await withFakeCodex(
    {
      stderr: "SECRET_REPOSITORY_PATH=/repo/private\n",
      configResult: configReadResult(expectedProfile, "enterprise-default"),
      catalogResults: [catalogResult(false)],
      requirementsResult: {
        requirements: {
          allowedPermissionProfiles: { "enterprise-default": true },
        },
      },
    },
    async ({ codexPath, cwd, callsPath }) => {
      await assert.rejects(
        preflight(codexPath, cwd),
        (error: NodeJS.ErrnoException & { cause?: NodeJS.ErrnoException }) =>
          error?.name === "DeepScanNonRetryableError" &&
          error.message.includes(`\`${profileId}\``) &&
          error.message.includes(`[permissions.${profileId}]`) &&
          error.message.includes("[allowed_permission_profiles]") &&
          error.message.includes("existing allowlist") &&
          error.message.includes(`${profileId} = true`) &&
          error.message.includes("Deep Scan did not run.") &&
          error.message.includes("SECRET_REPOSITORY_PATH"),
      );
      const calls = await readJsonLines(callsPath);
      assert.deepEqual(
        calls.map((call) => call.method),
        [
          "initialize",
          "initialized",
          "config/read",
          "permissionProfile/list",
          "configRequirements/read",
        ],
      );
      assert.equal(Object.hasOwn(calls[4], "params"), false);
    },
  );
});

test(async function testOtherManagedPolicyRejectionIsGeneric() {
  await withFakeCodex(
    {
      configResult: configReadResult(expectedProfile, "enterprise-default"),
      catalogResults: [catalogResult(false)],
      requirementsResult: {
        requirements: {
          allowedPermissionProfiles: { [profileId]: true },
        },
      },
    },
    async ({ codexPath, cwd }) => {
      await assert.rejects(
        preflight(codexPath, cwd),
        (error: NodeJS.ErrnoException & { cause?: NodeJS.ErrnoException }) =>
          error?.name === "DeepScanNonRetryableError" &&
          error.message.includes("managed Codex policy rejected") &&
          error.message.includes(`\`${profileId}\``) &&
          !error.message.includes("[allowed_permission_profiles]") &&
          !error.message.includes(`[permissions.${profileId}]`),
      );
    },
  );
});

test("rejects extra grants and missing literal or glob denials in the merged profile", async () => {
  const profiles: object[] = [
    { ...expectedProfile, extends: ":workspace" },
    { ...expectedProfile, ["__proto__"]: "write" },
  ];
  for (const key of ["/repo/temp[1]", "/"] as const) {
    const weakened = structuredClone(expectedProfile);
    delete weakened.filesystem[key];
    profiles.push(weakened);
  }
  for (const profile of profiles)
    await withFakeCodex(
      { configResult: configReadResult(profile) },
      async ({ codexPath, cwd }) => {
        await assert.rejects(preflight(codexPath, cwd), {
          name: "DeepScanNonRetryableError",
          message:
            /existing Codex configuration changes[\s\S]*extends = ":read-only"/,
        });
      },
    );
});

test(async function testSelectedProfileClassificationRequiresVerifiedString() {
  for (const selected of [undefined, 17, ":read-only"]) {
    const configResult = configReadResult(expectedProfile);
    configResult.config.default_permissions = selected;
    await withFakeCodex(
      { configResult },
      async ({ codexPath, cwd, terminatedPath, children }) => {
        await assert.rejects(
          preflight(codexPath, cwd),
          (error: NodeJS.ErrnoException & { cause?: NodeJS.ErrnoException }) =>
            selected === ":read-only"
              ? error?.name === "DeepScanNonRetryableError" &&
                error.message.includes("did not select the required")
              : unsupportedConfiguration(error),
        );
        await assertPreflightStopped(children, terminatedPath);
      },
    );
  }
});

test(async function testMalformedAndUnsupportedResponsesFailClosed() {
  for (const allowed of [undefined, "yes"])
    await withFakeCodex(
      {
        catalogResults: [
          {
            data: [{ id: profileId, description: null, allowed }],
            nextCursor: null,
          },
        ],
      },
      async ({ codexPath, cwd }) => {
        await assert.rejects(
          preflight(codexPath, cwd),
          unsupportedConfiguration,
        );
      },
    );

  for (const method of ["permissionProfile/list", "configRequirements/read"])
    await withFakeCodex(
      {
        methodErrors: {
          [method]: { code: -32601, message: "Method not found" },
        },
      },
      async ({ codexPath, cwd }) => {
        await assert.rejects(
          preflight(codexPath, cwd),
          (error: NodeJS.ErrnoException & { cause?: NodeJS.ErrnoException }) =>
            error?.name === "DeepScanNonRetryableError" &&
            error.message.includes(JSON.stringify(codexPath)) &&
            error.message.includes(method) &&
            error.message.includes("does not support") &&
            error.message.includes(
              "Update the Codex installation at that path",
            ) &&
            error.message.includes("desktop app if it is bundled") &&
            error.message.includes("otherwise the selected CLI") &&
            !error.message.includes("host/CLI"),
        );
      },
    );
});

test(async function testEarlyExecutableExitIsNotVersionError() {
  await withFakeCodex(
    {
      exitOnMethod: "initialize",
      exitCode: 17,
    },
    async ({ codexPath, cwd }) => {
      await assert.rejects(
        preflight(codexPath, cwd),
        (error: NodeJS.ErrnoException & { cause?: NodeJS.ErrnoException }) =>
          error?.name === "Error" &&
          error.message.includes(JSON.stringify(codexPath)) &&
          error.message.includes(
            "exited before permission-profile verification completed",
          ) &&
          error.message.includes("code 17") &&
          error.message.includes("with --version") &&
          error.message.includes("CODEX_CLI_PATH/PATH") &&
          !error.message.includes("does not support") &&
          !error.message.includes("host/CLI"),
      );
    },
  );
});

test(async function testUnexpectedTerminationRemainsRetryable() {
  await withFakeCodex(
    {
      hangAt: "config/read",
    },
    async ({ codexPath, cwd, readyPath, children }) => {
      const running = preflight(codexPath, cwd);
      await waitForFile(readyPath);
      assert.equal(children.length, 1);
      children[0].kill("SIGKILL");
      await assert.rejects(
        running,
        (error: NodeJS.ErrnoException & { cause?: NodeJS.ErrnoException }) =>
          error?.name === "Error" &&
          error.message.includes(JSON.stringify(codexPath)) &&
          error.message.includes("signal SIGKILL") &&
          !error.message.includes("does not support"),
      );
      assert.equal(children[0].signalCode, "SIGKILL");
    },
  );
});

test(async function testStdioFailuresRemainRetryable() {
  for (const stream of ["stdin", "stdout", "write callback"] as const) {
    await withFakeCodex(
      { hangAt: "initialize" },
      async ({ codexPath, cwd, readyPath, terminatedPath, children }) => {
        const running = preflight(codexPath, cwd);
        await waitForFile(readyPath);
        assert.equal(children.length, 1);
        const stdin = children[0].stdin!;
        const originalWrite = stdin.write;
        try {
          if (stream === "write callback") {
            stdin.write = ((
              _message: unknown,
              callback: (error: Error) => void,
            ) => {
              queueMicrotask(() =>
                callback(new Error("SECRET_REPOSITORY_PATH=/repo/private")),
              );
              return false;
            }) as typeof stdin.write;
            children[0].stdout!.emit(
              "data",
              Buffer.from('{"jsonrpc":"2.0","id":1,"result":{}}\n'),
            );
          } else {
            children[0][stream]!.destroy(
              new Error("SECRET_REPOSITORY_PATH=/repo/private"),
            );
          }
          await assert.rejects(
            running,
            (
              error: NodeJS.ErrnoException & { cause?: NodeJS.ErrnoException },
            ) =>
              error?.name === "Error" &&
              error.message.includes(JSON.stringify(codexPath)) &&
              error.message.includes(
                "could not exchange app-server JSON-RPC over stdio",
              ) &&
              error.message.includes("SECRET_REPOSITORY_PATH"),
          );
        } finally {
          stdin.write = originalWrite;
        }
        await assertPreflightStopped(children, terminatedPath);
      },
    );
  }
});

test("native config type mismatches and duplicate keys stop retries and preserve the RPC diagnostic", async () => {
  const mismatch =
    "invalid configuration: invalid type: integer `1`, expected a string\nin `model`\n";
  const duplicate =
    "failed to read configuration layers: /example home/config.toml:12:2: duplicate key";
  for (const [method, code, message, terminal, context] of [
    ["config/read", -32603, duplicate, true],
    ["config/read", -32603, duplicate, true, "parent"],
    ["config/read", -32602, duplicate, false],
    ["initialize", -32603, duplicate, false],
    ["config/read", -32603, "transport error: " + duplicate, false],
    [
      "config/read",
      -32603,
      "failed to read configuration layers: duplicate key",
      false,
    ],
    ["config/read", -32603, mismatch, true],
    ["config/read", -32603, mismatch, true, "parent"],
    ["config/read", -32602, mismatch, false],
    ["config/read", undefined, mismatch, false],
    ["config/read", -32603, "transport error: " + mismatch, false],
    [
      "config/read",
      -32603,
      "invalid configuration: remote lookup failed",
      false,
    ],
    ["initialize", -32603, mismatch, false],
  ] as const) {
    const failure = code === undefined ? { message } : { code, message };
    await withFakeCodex(
      { methodErrors: { [method]: failure } },
      async ({ codexPath, cwd, terminatedPath, children }) => {
        const running =
          context !== "parent"
            ? preflight(codexPath, cwd)
            : readDeepScanRuntimeConfig({
                codexPath,
                cwd,
                configOverrides: rawOverrides,
                context: "parent-config",
                signal: new AbortController().signal,
              });
        await assert.rejects(running, (error: Error) => {
          assert.equal(
            error.name,
            terminal ? "DeepScanNonRetryableError" : "Error",
          );
          assert.ok(error.message.includes(JSON.stringify(codexPath)));
          assert.ok(error.message.includes(method));
          assert.ok(error.message.includes(message.trimEnd()));
          assert.deepEqual(error.cause, failure);
          if (code === undefined)
            assert.doesNotMatch(error.message, /JSON-RPC code/);
          else assert.ok(error.message.includes(`JSON-RPC code ${code}`));
          return true;
        });
        await assertPreflightStopped(children, terminatedPath);
      },
    );
  }
});

test(async function testRuntimeFallbackWarningClassification() {
  const warning = `Configured value for \`permission_profile\` is disallowed by requirements; falling back from \`${profileId}\` to required value \`enterprise-default\`.`;
  const error = deepScanPermissionProfileFallbackError(warning);
  assert.equal(error?.name, "DeepScanNonRetryableError");
  assert.equal(error?.message.includes(warning), true);
  assert.equal(
    error?.message.includes(
      "worker was stopped and its results were discarded",
    ),
    true,
  );
  assert.equal(error?.message.includes("existing allowlist"), true);
  assert.equal(error?.message.includes("Deep Scan did not run."), false);
  assert.equal(
    deepScanPermissionProfileFallbackError(`prefix ${warning}`),
    undefined,
  );
  assert.equal(
    deepScanPermissionProfileFallbackError(
      warning.replace(profileId, "different-profile"),
    ),
    undefined,
  );
  const unusualDestination = "\n`quoted destination`\n";
  const unusualWarning = `Configured value for \`permission_profile\` is disallowed by requirements; falling back from \`${profileId}\` to required value \`${unusualDestination}\`.`;
  assert.equal(
    deepScanPermissionProfileFallbackError(unusualWarning)?.name,
    "DeepScanNonRetryableError",
  );
  const emptyDestinationWarning = `Configured value for \`permission_profile\` is disallowed by requirements; falling back from \`${profileId}\` to required value \`\`.`;
  assert.equal(
    deepScanPermissionProfileFallbackError(emptyDestinationWarning)?.name,
    "DeepScanNonRetryableError",
  );
});

test(async function testSpawnErrorFailsClosed() {
  const missingCodex = path.join(tmpdir(), `missing-codex-${process.pid}`);
  await assert.rejects(
    preflight(missingCodex, tmpdir()),
    (error: NodeJS.ErrnoException & { cause?: NodeJS.ErrnoException }) =>
      error?.name === "Error" &&
      error.cause?.code === "ENOENT" &&
      error.message.includes(JSON.stringify(missingCodex)) &&
      error.message.includes("could not start") &&
      error.message.includes("with --version") &&
      error.message.includes("CODEX_CLI_PATH/PATH") &&
      !error.message.includes("does not support"),
  );
});

test(async function testMissingWorkerDirectoryRemainsRetryable() {
  await withFakeCodex({}, async ({ codexPath, cwd, launchPath }) => {
    await assert.rejects(
      preflight(codexPath, path.join(cwd, "missing-worker-directory")),
      (error: NodeJS.ErrnoException & { cause?: NodeJS.ErrnoException }) =>
        error?.name === "Error" &&
        error.cause?.code === "ENOENT" &&
        error.message.includes("could not start"),
    );
    await assert.rejects(readFile(launchPath), { code: "ENOENT" });
  });
});

test(
  "abort reaps a stubborn worker with inherited stdio and preserves the caller's reason",
  { timeout: 10000 },
  async () => {
    const stderr = "native stderr detail\n";
    const cause = new Error("reason");
    const reason = Object.assign(new Error("canceled", { cause }), {
      code: "CANCELED",
    });
    await withFakeCodex(
      {
        hangAt: "config/read",
        stderr,
        ignoreTermination: true,
        inheritStdio: true,
      },
      async ({ codexPath, cwd, readyPath, children, descendantPidPath }) => {
        const controller = new AbortController();
        const running = preflightDeepScanWorkerPermissionProfile({
          codexPath,
          cwd,
          configOverrides: rawOverrides,
          expectedProfile,
          signal: controller.signal,
        });
        await new Promise<void>((resolve) =>
          children[0].stderr!.once("data", () => resolve()),
        );
        await waitForFile(readyPath);
        controller.abort(reason);
        // Bound the wait so the fixture can still clean up a hung child.
        let timeout: NodeJS.Timeout | undefined;
        try {
          await assert.rejects(
            Promise.race([
              running,
              new Promise((_, reject) => {
                timeout = setTimeout(
                  () => reject(new Error("Preflight did not stop")),
                  5000,
                );
              }),
            ]),
            (error: unknown) => error === reason,
          );
        } finally {
          clearTimeout(timeout);
        }
        assert.equal(reason.message, "canceled\n" + stderr);
        assert.equal(reason.cause, cause);
        assert.equal(reason.code, "CANCELED");
        assert.ok(
          children[0].exitCode !== null || children[0].signalCode !== null,
        );
        if (process.platform !== "win32")
          assert.equal(children[0].signalCode, "SIGKILL");
        process.kill(Number(await readFile(descendantPidPath, "utf8")), 0);
      },
    );
  },
);

test("config read reaps a cooperative worker and returns the default abort reason", async () => {
  await withFakeCodex(
    { hangAt: "config/read" },
    async ({ codexPath, cwd, readyPath, terminatedPath, children }) => {
      const controller = new AbortController();
      const running = readDeepScanRuntimeConfig({
        codexPath,
        cwd,
        configOverrides: rawOverrides,
        signal: controller.signal,
      });
      await waitForFile(readyPath);
      controller.abort();
      await assert.rejects(
        running,
        (error: unknown) => error === controller.signal.reason,
      );
      await assertPreflightStopped(children, terminatedPath);
    },
  );
});

test(async function testDirectScanSession() {
  const permissionProfile = {
    type: "managed",
    file_system: {
      type: "restricted",
      entries: [
        { path: { type: "special", value: { kind: "root" } }, access: "read" },
        {
          path: {
            type: "path",
            path: path.resolve("synthetic", "private [home]"),
          },
          access: "deny",
        },
      ],
    },
    network: "restricted",
  };
  await withFakeCodex(
    { parentPermissionProfile: permissionProfile },
    async (fixture) => {
      const result = await prepareCliDeepScanSession({
        codexPath: fixture.codexPath,
        commandArgs: ["--config", 'model_provider="synthetic_provider"'],
        cwd: fixture.cwd,
        configOverrides: ['model_reasoning_effort="high"'],
        prompt: "Review the supplied synthetic repository.",
        signal: new AbortController().signal,
      });
      assert.deepEqual(result, {
        threadId: "new-scan-thread",
        model: "synthetic-model",
        reasoningEffort: "high",
        permissionProfile,
      });
      const calls = await readJsonLines(fixture.callsPath);
      assert.deepEqual(
        calls.map((call) => call.method),
        ["initialize", "initialized", "thread/start", "thread/inject_items"],
      );
      assert.deepEqual(calls[2].params, {
        cwd: fixture.cwd,
        threadSource: "security_scan",
        ephemeral: false,
      });
      assert.deepEqual(calls[3].params, {
        threadId: result.threadId,
        items: [
          {
            type: "message",
            role: "user",
            content: [
              {
                type: "input_text",
                text: "Review the supplied synthetic repository.",
              },
            ],
          },
        ],
      });
      assert.deepEqual((await readJson(fixture.launchPath)).argv, [
        "--config",
        'model_provider="synthetic_provider"',
        "--config",
        'model_reasoning_effort="high"',
        "app-server",
        "--stdio",
      ]);
    },
  );
  await withFakeCodex({ parentPermissionProfile: null }, async (fixture) => {
    await assert.rejects(
      prepareCliDeepScanSession({
        codexPath: fixture.codexPath,
        cwd: fixture.cwd,
        configOverrides: [],
        prompt: "Synthetic scan.",
        signal: new AbortController().signal,
      }),
      /effective permissions/,
    );
  });
});

test(async function testParentTurnCyberAccessProgram() {
  const parentTurn = {
    threadId: "fixture-parent-thread",
    turnId: "fixture-current-turn",
  };
  const context = (turnId: string, program: unknown) => ({
    type: "turn_context",
    payload: {
      turn_id: turnId,
      ...(program === undefined ? {} : { cyber_access_program: program }),
    },
  });
  const load = (fixture: PreflightFixture, watchRefusal = false) =>
    readDeepScanParentTurn({
      codexPath: fixture.codexPath,
      cwd: fixture.cwd,
      configOverrides: rawOverrides,
      parentTurn,
      watchRefusal,
      signal: new AbortController().signal,
    });
  const refusal = {
    type: "event_msg",
    payload: {
      type: "task_complete",
      turn_id: parentTurn.turnId,
      error: { codex_error_info: "cyber_policy", message: "Refused" },
    },
  };
  await withFakeCodex(
    {
      parentRollout: [
        refusal,
        context(parentTurn.turnId, "future_program"),
        { type: "session_meta", payload: { id: "other" } },
        refusal,
        { type: "session_meta", payload: { id: parentTurn.threadId } },
      ],
    },
    async (fixture) => {
      const parent = await load(fixture, true);
      assert.equal(parent?.cyberAccessProgram, "future_program");
      const check = parent!.readRefusal!;
      assert.equal(await check(), undefined);
      const file = fixture.callsPath + ".parent.jsonl";
      await rename(file, file + ".old");
      await copyFile(file + ".old", file);
      await appendFile(file, JSON.stringify(refusal) + "\n");
      assert.equal(await check(), undefined);
    },
  );
  await withFakeCodex({}, async (fixture) => {
    const file = fixture.callsPath + ".parent.jsonl";
    await assert.rejects(load(fixture), { code: "ENOENT" });
    await writeFile(
      file,
      jsonLines([context("older", "daybreak_blue")]) + "{broken\n",
    );
    // Without the current turn the initial read must still report damaged input.
    await assert.rejects(load(fixture, true), SyntaxError);
    await appendFile(
      file,
      jsonLines([
        context(parentTurn.turnId, "future_program"),
        refusal,
        context("newer", "daybreak_red"),
      ]),
    );
    const parent = await load(fixture, true);
    assert.equal(parent?.cyberAccessProgram, "future_program");
    assert.equal(await parent?.readRefusal?.(), "Refused");
    const plain = await load(fixture);
    assert.equal(plain.cyberAccessProgram, "future_program");
    assert.equal(plain.useServerDefault, false);
    assert.equal(plain.readRefusal, undefined);
  });
  // Only the current turn can explicitly leave selection to the server.
  for (const matched of [true, false]) {
    await withFakeCodex(
      {
        parentRollout: [
          context("fixture-older-turn", "daybreak_blue"),
          context(matched ? parentTurn.turnId : "unrelated-turn", null),
          context("fixture-newer-turn", "daybreak_red"),
        ],
      },
      async (fixture) => {
        const parent = await load(fixture);
        assert.equal(parent.useServerDefault, matched);
        assert.equal(parent.cyberAccessProgram, undefined);
        assert.equal(parent.readRefusal, undefined);
        const calls = await readJsonLines(fixture.callsPath);
        assert.deepEqual(
          calls.map((call) => call.method),
          ["initialize", "initialized", "thread/read"],
        );
        assert.deepEqual(calls[2].params, {
          threadId: parentTurn.threadId,
          includeTurns: false,
        });
      },
    );
  }
  for (const scenario of [
    { parentPathUnavailable: true },
    {
      returnedParentThreadId: "fixture-other-thread",
      parentRollout: [context(parentTurn.turnId, "daybreak_blue")],
    },
    {
      methodErrors: {
        "thread/read": {
          code: -32600,
          message: `thread not loaded: ${parentTurn.threadId}`,
        },
      },
    },
  ]) {
    await withFakeCodex(scenario, async (fixture) => {
      assert.equal(await load(fixture), undefined);
    });
  }
  await withFakeCodex(
    {
      methodErrors: {
        "thread/read": {
          code: -32000,
          message: "Synthetic native read failure",
        },
      },
      stderr: "Synthetic native stderr detail",
    },
    async (fixture) => {
      await assert.rejects(load(fixture), (error: Error) => {
        assert.match(error.message, /Synthetic native read failure/);
        assert.match(error.message, /Synthetic native stderr detail/);
        return true;
      });
    },
  );
});

async function assertPreflightStopped(
  children: ChildProcess[],
  terminatedPath: string,
) {
  assert.equal(children.length, 1);
  assert.ok(children[0].exitCode !== null || children[0].signalCode !== null);
  // Windows termination need not run the fixture's signal or stdin handlers.
  if (process.platform !== "win32")
    assert.ok(
      ["SIGTERM", "stdin-end"].includes(await readFile(terminatedPath, "utf8")),
    );
}

function preflight(codexPath: string, cwd: string) {
  return preflightDeepScanWorkerPermissionProfile({
    codexPath,
    cwd,
    configOverrides: rawOverrides,
    expectedProfile,
    worker: {},
    signal: new AbortController().signal,
  });
}

function configReadResult(
  profile: unknown,
  defaultPermissions: unknown = profileId,
): {
  config: {
    default_permissions: unknown;
    permissions: Record<string, unknown>;
    forced_login_method?: string;
  };
  origins: Record<string, unknown>;
  layers: null;
} {
  return {
    config: {
      default_permissions: defaultPermissions,
      permissions: { [profileId]: profile },
    },
    origins: {},
    layers: null,
  };
}

function catalogResult(allowed: boolean) {
  return {
    data: [{ id: profileId, description: null, allowed }],
    nextCursor: null,
  };
}

async function withFakeCodex(
  scenario: Record<string, unknown>,
  callback: (fixture: PreflightFixture) => Promise<void>,
  { longExecutable = false } = {},
) {
  const root = await temporaryDirectory("deep-scan-profile-preflight-");
  const scriptPath = path.join(root, "fake-codex.mjs");
  let codexPath = scriptPath;
  const paths = {
    launchPath: path.join(root, "launch.json"),
    callsPath: path.join(root, "calls.jsonl"),
    readyPath: path.join(root, "ready"),
    terminatedPath: path.join(root, "terminated"),
    descendantPidPath: path.join(root, "descendant-pid"),
  };
  await writeFile(
    scriptPath,
    // Valid defaults keep a later invalid reply from masking a broken guard.
    fakeCodexSource({
      configResult: configReadResult(expectedProfile),
      catalogResults: [catalogResult(true)],
      ...scenario,
      ...paths,
    }),
    { mode: 0o755 },
  );
  const originalSpawn = childProcess.spawn;
  const children: ChildProcess[] = [];
  try {
    if (process.platform === "win32") {
      codexPath = process.execPath;
      if (longExecutable) {
        codexPath = path.join(
          root,
          ...Array(10).fill("nested executable directory"),
          "node.exe",
        );
        await mkdir(path.dirname(codexPath), { recursive: true });
        await copyFile(process.execPath, codexPath);
        assert.ok(codexPath.length > 260);
      }
    }
    childProcess.spawn = ((
      command: string,
      args: readonly string[],
      options: SpawnOptions,
    ) => {
      if (
        command !== codexPath &&
        command !== path.toNamespacedPath(codexPath)
      ) {
        return originalSpawn(command, args, options);
      }
      assert.equal(options.windowsHide, true);
      // Reuse the protocol script without replacing or normalizing the executable.
      const child = originalSpawn(
        command,
        process.platform === "win32" ? [scriptPath, ...args] : args,
        options,
      );
      children.push(child);
      return child;
    }) as typeof childProcess.spawn;
    syncBuiltinESMExports();
    await callback({ codexPath, cwd: root, ...paths, children });
  } finally {
    const descendantPid = await readFile(paths.descendantPidPath, "utf8").catch(
      (error: NodeJS.ErrnoException) => {
        if (error.code !== "ENOENT") throw error;
        return undefined;
      },
    );
    if (descendantPid !== undefined)
      process.kill(Number(descendantPid), "SIGKILL");
    for (const child of children) {
      if (child.exitCode === null && child.signalCode === null) {
        const closed = new Promise((resolve) => child.once("close", resolve));
        child.kill("SIGKILL");
        await closed;
      }
    }
    childProcess.spawn = originalSpawn;
    syncBuiltinESMExports();
    // On Windows a terminated fixture descendant may briefly retain its working directory.
    await rm(root, {
      recursive: true,
      force: true,
      maxRetries: 5,
      retryDelay: 50,
    });
  }
}

function fakeCodexSource(scenario: unknown) {
  return `#!/usr/bin/env node
import { spawn } from "node:child_process";
import { appendFileSync, writeFileSync } from "node:fs";

const scenario = JSON.parse(${JSON.stringify(JSON.stringify(scenario))});
writeFileSync(scenario.launchPath, JSON.stringify({
  argv: process.argv.slice(2),
  cwd: process.cwd(),
  codexHome: process.env.CODEX_HOME ?? null,
  sentinel: process.env.DEEP_SCAN_PREFLIGHT_ENV_SENTINEL ?? null
}));
if (scenario.stderr) process.stderr.write(scenario.stderr);
if (scenario.inheritStdio) {
  const descendant = spawn(process.execPath, ["-e", "setInterval(() => {}, 1_000)"], {
    detached: true,
    stdio: ["ignore", "inherit", "inherit"],
  });
  writeFileSync(scenario.descendantPidPath, String(descendant.pid));
  descendant.unref();
}
let catalogIndex = 0;
if (scenario.ignoreTermination) setInterval(() => {}, 1_000);

process.on("SIGTERM", () => {
  writeFileSync(scenario.terminatedPath, "SIGTERM");
  if (!scenario.ignoreTermination) process.exit(0);
});
${jsonLineInputSource(`    appendFileSync(scenario.callsPath, JSON.stringify(message) + "\\n");
    handle(message);`)}
process.stdin.on("end", () => {
  writeFileSync(scenario.terminatedPath, "stdin-end");
  if (!scenario.ignoreTermination) process.exit(0);
});

function handle(message) {
  if (message.method === "initialized") return;
  if (scenario.exitOnMethod === message.method) {
    process.exit(scenario.exitCode ?? 1);
  }
  if (scenario.hangAt === message.method) {
    writeFileSync(scenario.readyPath, "ready");
    return;
  }
  const rawOutput = scenario.rawOutputByMethod?.[message.method];
  if (rawOutput !== undefined) {
    process.stdout.write(rawOutput);
    return;
  }
  const methodError = scenario.methodErrors?.[message.method];
  if (methodError) {
    send(message.id, undefined, methodError);
    return;
  }
  if (message.method === "initialize") {
    send(message.id, { userAgent: "fixture", codexHome: "/fixture", platformFamily: "unix", platformOs: "macos" });
    return;
  }
  if (message.method === "thread/start") {
    send(message.id, {
      thread: { id: 'new-scan-thread', path: scenario.callsPath + '.session.jsonl' },
      model: 'synthetic-model', reasoningEffort: 'high',
    });
    return;
  }
  if (message.method === "thread/read") {
    const path = scenario.callsPath + '.parent.jsonl';
    if (scenario.parentRollout !== undefined) {
      writeFileSync(path, scenario.parentRollout.map((item) => JSON.stringify(item)).join("\\n") + "\\n");
    }
    send(message.id, { thread: {
      id: scenario.returnedParentThreadId ?? message.params.threadId,
      path: scenario.parentPathUnavailable ? null : path,
    } });
    return;
  }
  if (message.method === "thread/inject_items") {
    writeFileSync(scenario.callsPath + '.session.jsonl', JSON.stringify({
      type: 'turn_context', payload: scenario.parentPermissionProfile ? { permission_profile: scenario.parentPermissionProfile } : {},
    }) + "\\n");
    send(message.id, {});
    return;
  }
  if (message.method === "config/read") {
    send(message.id, scenario.configResult);
    return;
  }
  if (message.method === "model/list") {
    if (scenario.eof) {
      process.stdout.end();
      return;
    }
    send(message.id, scenario.pages[catalogIndex++]);
    return;
  }
  if (message.method === "permissionProfile/list") {
    send(message.id, scenario.catalogResults?.[catalogIndex++] ?? { data: [], nextCursor: null });
    return;
  }
  if (message.method === "account/read") {
    send(message.id, scenario.accountResult);
    return;
  }
  if (message.method === "configRequirements/read") {
    send(message.id, scenario.requirementsResult ?? { requirements: null });
    return;
  }
  send(message.id, undefined, { code: -32601, message: "Method not found" });
}

function send(id, result, error) {
  const message = error
    ? { jsonrpc: "2.0", id, error }
    : { jsonrpc: "2.0", id, result };
  if (scenario.streamResponses) {
    // Exercise blank lines, ignored notifications/requests, CRLF framing,
    // coalesced messages, and a UTF-8 character split across writes.
    const notification = { jsonrpc: "2.0", method: "fixture/notice", params: { message: "☃" } };
    const request = { jsonrpc: "2.0", id, method: "fixture/request" };
    const output = Buffer.from("\\r\\n" + JSON.stringify(notification) + "\\r\\n"
      + JSON.stringify(request) + "\\r\\n" + JSON.stringify(message) + "\\r\\n");
    const split = output.indexOf(Buffer.from("☃")) + 1;
    process.stdout.write(output.subarray(0, split));
    setImmediate(() => process.stdout.write(output.subarray(split)));
    return;
  }
  process.stdout.write(JSON.stringify(message) + "\\n");
}
`;
}

async function waitForFile(file: string) {
  for (let attempt = 0; attempt < 200; attempt += 1) {
    try {
      await stat(file);
      return;
    } catch {
      await new Promise((resolve) => setTimeout(resolve, 10));
    }
  }
  throw new Error(`Timed out waiting for fixture file: ${file}`);
}
