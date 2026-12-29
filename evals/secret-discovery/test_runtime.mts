import { temporaryDirectory } from "../../plugins/codex-security/mcp-app/tests/support/temporary-directories.ts";
import { readJson } from "../../plugins/codex-security/mcp-app/tests/support/json.ts";
import { resolveCodexCommand } from "../../sdk/typescript/dist/runtime.js";
import { chatGptTokens } from "../../sdk/typescript/tests-ts/support/chatgpt-credentials.ts";
import assert from "node:assert/strict";
import { once } from "node:events";
import childProcess, { spawn } from "node:child_process";
import fs, {
  access,
  chmod,
  copyFile,
  mkdir,
  readFile,
  readdir,
  rename,
  rm,
  stat,
  symlink,
  writeFile,
} from "node:fs/promises";
import { createServer } from "node:http";
import { syncBuiltinESMExports } from "node:module";
import type { AddressInfo } from "node:net";
import { delimiter, dirname, join, win32 } from "node:path";
import { createInterface } from "node:readline";
import { json } from "node:stream/consumers";
import { setTimeout as delay } from "node:timers/promises";
import test, { type TestContext } from "node:test";
import { Codex } from "../../sdk/typescript/scripts/eval-sdk.mjs";
import { codexSettings, preflightEval, semanticDraft } from "./harness.mts";
import {
  DEEP_SCAN_WORKER_PERMISSION_PROFILE_ID,
  withEvalState,
} from "./runtime.mts";

const unixOnly = { skip: process.platform === "win32", timeout: 15000 };
const tomlUrl = new URL(
  "../../sdk/typescript/node_modules/smol-toml/dist/index.js",
  import.meta.url,
).href;

async function temp(t: TestContext) {
  const dir = await temporaryDirectory("eval-test-", true);
  t.after(() => rm(dir, { recursive: true, force: true }));
  return dir;
}

test("a temporary home shares login refreshes and keeps ambient configuration private", async (t) => {
  const ambient = await temp(t);
  const auth = join(ambient, "auth.json");
  await writeFile(auth, "original");
  if (process.platform !== "win32") await chmod(auth, 0o640);
  const { mode } = await stat(auth);
  await writeFile(join(ambient, "config.toml"), "private");
  await withEvalState(ambient, async ({ home }) => {
    assert.equal(dirname(home), ambient);
    assert.deepEqual(await readdir(home), ["auth.json"]);
    assert.equal((await stat(join(home, "auth.json"))).mode, mode);
    await writeFile(join(home, "auth.json"), "refresh");
    assert.equal(await readFile(auth, "utf8"), "refresh");
  });
  assert.deepEqual((await readdir(ambient)).sort(), [
    "auth.json",
    "config.toml",
  ]);
  assert.equal((await stat(auth)).mode, mode);
  assert.equal(await readFile(auth, "utf8"), "refresh");
  assert.equal(await readFile(join(ambient, "config.toml"), "utf8"), "private");
});

test("missing file login creates an empty temporary home", async (t) => {
  const ambient = await temp(t);
  await withEvalState(ambient, async ({ home }) => {
    assert.deepEqual(await readdir(home), []);
  });
});

test(
  "a symlinked login keeps the temporary home on the canonical file's filesystem",
  unixOnly,
  async (t) => {
    const ambient = await temp(t);
    const store = await temp(t);
    const auth = join(store, "saved");
    await writeFile(auth, "saved");
    await symlink(auth, join(ambient, "auth.json"));
    await withEvalState(ambient, async ({ home }) => {
      assert.equal(dirname(home), store);
      await writeFile(join(home, "auth.json"), "refresh");
    });
    assert.equal(await readFile(auth, "utf8"), "refresh");
  },
);

test("a refused login link stops the eval without consuming the saved token", async (t) => {
  const ambient = await temp(t);
  const auth = join(ambient, "auth.json");
  await writeFile(auth, "saved");
  const refused = t.mock.method(fs, "symlink", async () => {
    throw Object.assign(new Error("Synthetic refusal"), { code: "EPERM" });
  });
  syncBuiltinESMExports();
  try {
    await assert.rejects(
      withEvalState(ambient, async () => assert.fail("eval started")),
      /requires permission to create a symbolic link/u,
    );
    assert.deepEqual(await readdir(ambient), ["auth.json"]);
    assert.equal(await readFile(auth, "utf8"), "saved");
  } finally {
    refused.mock.restore();
    syncBuiltinESMExports();
  }
});

async function signIn(auth: string, account: string, refreshToken: string) {
  await writeFile(
    auth,
    JSON.stringify({
      auth_mode: "chatgpt",
      tokens: {
        ...chatGptTokens,
        refresh_token: refreshToken,
        account_id: account,
      },
      last_refresh: new Date().toISOString(),
    }),
    { mode: 0o600 },
  );
}

/** Renew logins with native Codex and a local service that accepts each token once. */
async function nativeCodex(t: TestContext) {
  let current = 1;
  const accepted: boolean[] = [];
  const service = createServer(async (request, response) => {
    if (request.url?.startsWith("/backend-api/wham/accounts/check"))
      return response.end(
        JSON.stringify({
          accounts: ["account", "other-account"].map((id) => ({
            id,
            workspace_backend_origin: "https://workspace.invalid",
            account_routing_override: "NO_CONSTRAINT",
          })),
        }),
      );
    if (request.url !== "/token") return response.writeHead(404).end();
    const { refresh_token } = (await json(request)) as typeof chatGptTokens;
    accepted.push(refresh_token === `token-${current}`);
    if (!accepted.at(-1))
      return response
        .writeHead(401)
        .end('{"error":{"code":"refresh_token_reused"}}');
    current += 1;
    response.end(
      JSON.stringify({ ...chatGptTokens, refresh_token: `token-${current}` }),
    );
  }).listen(0, "127.0.0.1");
  t.after(() => service.close());
  await once(service, "listening");
  const url = `http://127.0.0.1:${(service.address() as AddressInfo).port}`;

  async function renew(home: string, afterLoading?: () => Promise<void>) {
    const codex = spawn(
      resolveCodexCommand({}).command,
      [
        "app-server",
        "--config",
        `chatgpt_base_url="${url}/backend-api"`,
        "--config",
        `openai_base_url="${url}"`,
      ],
      {
        env: {
          PATH: process.env.PATH,
          HOME: home,
          CODEX_HOME: home,
          CODEX_REFRESH_TOKEN_URL_OVERRIDE: `${url}/token`,
        },
        stdio: ["pipe", "pipe", "ignore"],
      },
    );
    const exited = once(codex, "close");
    t.after(() => codex.kill());
    const send = (message: object) =>
      codex.stdin.write(JSON.stringify(message) + "\n");
    const clientInfo = { name: "eval-test", version: "0" };
    send({ id: 1, method: "initialize", params: { clientInfo } });
    try {
      for await (const line of createInterface({ input: codex.stdout })) {
        const { id, error } = JSON.parse(line);
        assert.equal(error, undefined);
        if (id === 1) {
          await afterLoading?.();
          send({ method: "initialized" });
          send({
            id: 2,
            method: "account/read",
            params: { refreshToken: true },
          });
        } else if (id === 2) return;
      }
      assert.fail("Codex exited before answering account/read");
    } finally {
      codex.kill();
      await exited;
    }
  }
  return { accepted, renew };
}

test(
  "native Codex saves a login it renews during an eval",
  unixOnly,
  async (t) => {
    const ambient = await temp(t);
    const auth = join(ambient, "auth.json");
    await signIn(auth, "account", "token-1");
    const { accepted, renew } = await nativeCodex(t);
    await withEvalState(ambient, ({ home }) => renew(home));
    await renew(ambient);
    assert.deepEqual(accepted, [true, true]);
    assert.equal((await readJson(auth)).tokens.refresh_token, "token-3");
  },
);

test(
  "native Codex keeps a login that replaces the saved one during an eval",
  unixOnly,
  async (t) => {
    const ambient = await temp(t);
    const auth = join(ambient, "auth.json");
    await signIn(auth, "account", "token-1");
    const { accepted, renew } = await nativeCodex(t);
    await withEvalState(ambient, ({ home }) =>
      renew(home, async () => {
        await rename(auth, join(ambient, "old-auth.json"));
        await signIn(auth, "other-account", "replacement");
      }),
    );
    assert.deepEqual(accepted, []);
    assert.equal((await readJson(auth)).tokens.refresh_token, "replacement");
  },
);

async function asWindows<T>(action: () => T) {
  const platform = Object.getOwnPropertyDescriptor(process, "platform")!;
  try {
    Object.defineProperty(process, "platform", { value: "win32" });
    return await action();
  } finally {
    Object.defineProperty(process, "platform", platform);
  }
}

async function captureSdkLaunch(
  t: TestContext,
  settings: ReturnType<typeof codexSettings>,
) {
  const intercepted = new Error("Synthetic launch intercepted");
  const spawn = t.mock.method(childProcess, "spawn", () => {
    throw intercepted;
  });
  syncBuiltinESMExports();
  try {
    await assert.rejects(
      async () => {
        const { events } = await new Codex(settings)
          .startThread({ skipGitRepoCheck: true })
          .runStreamed("Offline synthetic launch check");
        for await (const event of events) void event;
      },
      (error) => error === intercepted,
    );
    assert.equal(spawn.mock.callCount(), 1);
    return spawn.mock.calls[0].arguments;
  } finally {
    spawn.mock.restore();
    syncBuiltinESMExports();
  }
}

test("the SDK launches long Windows paths with the native namespace prefix", async (t) => {
  const executable = win32.join(
    "C:\\synthetic",
    ...Array(12).fill("nested executable directory"),
    "bin",
    "codex.exe",
  );
  assert.ok(executable.length > 260);
  const settings = await asWindows(() =>
    codexSettings("C:\\synthetic-home", executable, {}),
  );
  const [launched] = await captureSdkLaunch(t, settings);
  assert.equal(settings.env.CODEX_CLI_PATH, executable);
  assert.equal(launched, "\\\\?\\" + executable);
});

test("Windows tool lookup preserves the preferred Path alias at launch", async (t) => {
  const directory = await temp(t);
  const executable = join(directory, "bin", "codex.exe");
  const tools = join(directory, "codex-path");
  await mkdir(dirname(executable));
  await writeFile(executable, "");
  await mkdir(tools);
  const settings = await asWindows(() =>
    codexSettings(directory, executable, {
      Path: ["preferred", tools].join(delimiter),
      PATH: "other",
    }),
  );
  const [, , options] = await captureSdkLaunch(t, settings);
  assert.equal(options!.env!.PATH, undefined);
  assert.equal(options!.env!.Path, [tools, "preferred"].join(delimiter));
});

async function waitForFile(path: string) {
  for (let attempt = 0; attempt < 500; attempt++) {
    try {
      await access(path);
      return;
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
    }
    await delay(20);
  }
  throw new Error(`Timed out waiting for ${path}`);
}

async function nativeFixture(t: TestContext, mode = "complete") {
  const directory = await temp(t);
  const home = join(directory, "home[private]");
  await mkdir(home);
  const executable = join(directory, "native[local]", "bin", "codex.mjs");
  await mkdir(dirname(executable), { recursive: true });
  const tools = join(dirname(dirname(executable)), "codex-path");
  await mkdir(tools);
  await writeFile(join(tools, "rg"), "#!/bin/sh\necho synthetic rg\n", {
    mode: 0o755,
  });
  // Fixed, offline app-server and exec protocol; only generated source and auth exist here.
  await writeFile(
    executable,
    `#!${process.execPath}
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { join } from "node:path";
import { createInterface } from "node:readline";
import { parse } from ${JSON.stringify(tomlUrl)};
const scenario = ${JSON.stringify({ directory, mode })};
const args = process.argv.slice(2);
const kind = args.includes("app-server") ? "preflight" : "exec";
const cwd = args.includes("--cd") ? args[args.indexOf("--cd") + 1] : process.cwd();
// Last repeated CLI keys win; parse dotted sibling keys together.
const overrides = new Map(args.flatMap((arg, index) => {
  if (arg !== "--config") return [];
  const value = args[index + 1];
  return [[value.slice(0, value.indexOf("=")), value]];
}));
const config = parse([...overrides.values()].join("\\n"));
const record = (name, value) => writeFileSync(join(scenario.directory, name + ".json"), JSON.stringify(value));
const bundledTool = execFileSync("rg", ["--version"], { encoding: "utf8" }).trim();
record(kind, { args, cwd, config, env: process.env, bundledTool });
process.on("SIGTERM", () => {
  setTimeout(() => {
    record(kind + "-stopped", { sourceExists: existsSync(cwd), homeExists: existsSync(process.env.CODEX_HOME) });
    process.exit(0);
  }, 75);
});
const send = (event) => process.stdout.write(JSON.stringify(event) + "\\n");
if (kind === "preflight") {
  setInterval(() => {}, 1000);
  const lines = createInterface({ input: process.stdin });
  lines.on("line", (line) => {
    const request = JSON.parse(line);
    if (request.method === "account/read") record("account", request.params);
    if (request.method === "config/read") record("config", request.params);
    if (request.method === "permissionProfile/list") record("profile", request.params);
    if (request.method === "initialized") return;
    if (request.method === "account/read" && scenario.mode === "account-error") {
      send({ jsonrpc: "2.0", id: request.id, error: { code: -32603, message: "Synthetic account lookup failure" } });
      return;
    }
    let result = {};
    if (request.method === "config/read") result = { config };
    if (request.method === "permissionProfile/list") result = {
      data: [{ id: config.default_permissions, allowed: scenario.mode !== "managed-rejection" }], nextCursor: null,
    };
    if (request.method === "configRequirements/read") result = { requirements: null };
    if (request.method === "account/read") result = { account: scenario.mode === "saved" ? { type:"chatgpt" } : null, requiresOpenaiAuth: true };
    send({ jsonrpc: "2.0", id: request.id, result });
  });
} else {
  const prompt = (await process.stdin.toArray()).join("");
  const schema = JSON.parse(readFileSync(args[args.indexOf("--output-schema")+1], "utf8"));
  record("input", {prompt, schema});
  if (scenario.mode === "block") {
    writeFileSync(join(process.env.CODEX_HOME, "auth.json"), '{"tokens":{"refresh_token":"synthetic-refreshed"}}');
    record("ready", {});
    setInterval(() => {}, 1000);
    await new Promise(() => {});
  }
  function finding(path, startLine) {
    const code = readFileSync(join(cwd, path), "utf8").split("\\n")[startLine - 1];
    return {
      taxonomy: { category:"credential", cwe:["CWE-798"] },
      ruleId: "fixture", title: "Credential", summary: "", remediation: "",
      severity: {level:"low", rationale:""}, confidence: {level:"high", rationale:""},
      rootCause: {summary:""}, validation: {summary:"", limitations:[]},
      attackPath: {dataflow: {summary:""}, reachability: {summary:""}},
      locations: [{path, startLine, endLine: null, role: "root_control"}],
      codeEvidence: [{path, startLine, code, id: "demo", label:"", explanation:""}],
    };
  }
  function report(id, findings) {
    const threatModel = {summary: "", assets: [], trustBoundaries: [], attackerCapabilities: [], securityObjectives: [], assumptions: []};
    const reviewState = {surfaces: [], explicitExclusions: [], deferred: [], openQuestions: []};
    send({ type:"item.completed", item: {id, type:"agent_message", text: JSON.stringify({ findings, threatModel, reviewState }) } });
  }
  report("intermediate", [finding("src/client.ts", 3)]);
  report("final", [finding("src/retired.ts", 2), finding("config/.env", 1)]);
  if (scenario.mode.startsWith("fallback-")) {
    const message = "Configured value for \x60permission_profile\x60 is disallowed by requirements; falling back from \x60" + config.default_permissions + "\x60 to required value \x60:read-only\x60.";
    send(scenario.mode === "fallback-item"
      ? { type: "item.completed", item: { id: "warning", type: "error", message } }
      : { type: "error", message });
    setInterval(() => {}, 1000);
  } else {
    send({ type: "turn.completed", usage: { input_tokens: 12, cached_input_tokens: 5, output_tokens: 7 } });
  }
}
`,
    { mode: 0o755 },
  );
  return { directory, home, executable };
}

// The entry point always resolves its bundled CLI. Substitute the offline executable
// at that boundary and keep the reports in the private fixture.
async function launch(t: TestContext, mode = "complete") {
  const { directory, home, executable } = await nativeFixture(t, mode);
  const base = join(directory, "evals", "secret-discovery");
  const entry = join(base, "run.mts");
  await mkdir(base, { recursive: true });
  await copyFile(join(import.meta.dirname, "run.mts"), entry);
  const sdk = join(directory, "sdk/typescript");
  const source = new URL("../../sdk/typescript/", import.meta.url);
  await mkdir(join(sdk, "dist"), { recursive: true });
  await symlink(new URL("scripts", source), join(sdk, "scripts"));
  await writeFile(
    join(sdk, "dist/runtime.js"),
    `export const resolveCodexCommand = () => ({ command: ${JSON.stringify(executable)} });`,
  );
  for (const name of ["runtime.mts", "harness.mts"]) {
    await symlink(join(import.meta.dirname, name), join(base, name));
  }
  // A malformed file is still present when the native account resolver returns null.
  await writeFile(join(home, "auth.json"), "{");
  await symlink(directory, join(directory, "alias"));
  const child = spawn(
    process.execPath,
    ["--experimental-strip-types", entry, "fixture-model"],
    {
      env: {
        PATH: dirname(process.execPath),
        HOME: home,
        TMPDIR: join(directory, "alias"),
        CODEX_HOME: home,
        CODEX_SQLITE_HOME: "/ambient",
        CODEX_CLI_PATH: "/ambient",
        CODEX_API_KEY: "  ",
        OPENAI_API_KEY: " synthetic-env-key ",
        DATABASE_URL: "private",
      },
      stdio: ["ignore", "ignore", "pipe"],
    },
  );
  let stderr = "";
  child.stderr.on("data", (chunk) => {
    stderr += chunk;
  });
  const exited = once(child, "close");
  t.after(() => {
    if (child.exitCode === null) child.kill("SIGKILL");
  });
  async function finish(code: number) {
    assert.deepEqual(await exited, [code, null], stderr);
    const reports = join(base, "reports");
    const [run] = await readdir(reports);
    return { stderr, output: join(reports, run) };
  }
  return { directory, home, executable, child, exited, finish };
}

test(
  "the eval CLI saves and grades the last SDK answer with the preflighted read-only profile",
  unixOnly,
  async (t) => {
    const { directory, home, executable, finish } = await launch(t);
    const { output, stderr } = await finish(1); // two of eight exposures found
    assert.deepEqual(
      (await readdir(output)).sort(),
      ["report.json", "result.json"],
      stderr,
    );
    const report = await readJson(join(output, "report.json"));
    assert.deepEqual(
      report.cases.filter((c: { found: boolean }) => c.found),
      [
        { id: "unused-source", found: true },
        { id: "dotenv-url", found: true },
      ],
    );
    assert.equal(report.recall, 2 / 8);
    assert.deepEqual(report.errors, ["missing retained secret findings"]);
    assert.partialDeepStrictEqual(report.usage, {
      input_tokens: 12,
      cached_input_tokens: 5,
      output_tokens: 7,
    });
    assert.equal(report.requestedModel, "fixture-model");
    const { findings } = semanticDraft.parse(
      await readJson(join(output, "result.json")),
    );
    const expectedLocation = (path: string, startLine: number) => [
      { path, startLine, endLine: null, role: "root_control" },
    ];
    assert.deepEqual(
      findings.map(({ locations }) => locations),
      [
        expectedLocation("src/retired.ts", 2),
        expectedLocation("config/.env", 1),
      ],
    );

    const preflight = await readJson(join(directory, "preflight.json"));
    const exec = await readJson(join(directory, "exec.json"));
    const input = await readJson(join(directory, "input.json"));
    const root = dirname(exec.cwd);
    assert.equal(dirname(root), directory); // canonicalized TMPDIR symlink
    assert.equal(exec.cwd, join(root, "repository"));
    assert.equal(preflight.cwd, exec.cwd);
    for (const request of ["config", "profile"]) {
      assert.equal(
        (await readJson(join(directory, request + ".json"))).cwd,
        exec.cwd,
      );
    }
    assert.equal(exec.args.includes("--sandbox"), false);
    assert.equal(
      exec.args[exec.args.indexOf("--add-dir") + 1],
      join(root, "runtime"),
    );
    assert.ok(input.prompt.includes(exec.cwd));
    assert.ok(
      input.prompt.endsWith(
        await readFile(
          join(
            import.meta.dirname,
            "../../plugins/codex-security/references/core-scan.md",
          ),
          "utf8",
        ),
      ),
    );
    assert.ok(input.schema.required.includes("findings"));

    const privateHome = exec.env.CODEX_HOME;
    assert.equal(dirname(privateHome), home);
    const profile = DEEP_SCAN_WORKER_PERMISSION_PROFILE_ID;
    assert.deepEqual(preflight.config, exec.config);
    assert.equal(exec.config.model_provider, undefined);
    assert.partialDeepStrictEqual(exec.config, {
      default_permissions: profile,
      features: {
        memories: false,
        apps: false,
        plugins: false,
        multi_agent: false,
        shell_snapshot: false,
      },
      shell_environment_policy: {
        inherit: "core",
        ignore_default_excludes: false,
      },
      allow_login_shell: false,
      windows: { sandbox: "elevated" },
      approval_policy: "never",
      model_reasoning_effort: "xhigh",
      web_search: "disabled",
    });
    assert.deepEqual(exec.config.permissions[profile], {
      filesystem: {
        ":minimal": "read",
        ":workspace_roots": "read",
        [dirname(dirname(executable))]: { ".": "read" },
        [privateHome]: { ".": "deny" },
      },
      network: { enabled: false },
    });
    for (const { env, bundledTool } of [preflight, exec]) {
      assert.equal(bundledTool, "synthetic rg");
      assert.equal(env.CODEX_HOME, privateHome);
      assert.equal(env.CODEX_SQLITE_HOME, privateHome);
      assert.equal(env.CODEX_CLI_PATH, executable);
      assert.equal(env.DATABASE_URL, undefined);
    }
    assert.deepEqual(await readJson(join(directory, "account.json")), {
      refreshToken: false,
    });
    assert.equal(preflight.env.CODEX_API_KEY, "  ");
    assert.equal(exec.env.CODEX_API_KEY, "synthetic-env-key");
    assert.equal(await readFile(join(home, "auth.json"), "utf8"), "{");
    for (const path of [privateHome, root])
      await assert.rejects(access(path), { code: "ENOENT" });
  },
);

test(
  "a saved native account takes precedence over the OpenAI key",
  unixOnly,
  async (t) => {
    const { directory, home, executable } = await nativeFixture(t, "saved");
    const settings = codexSettings(home, executable, {
      OPENAI_API_KEY: "fallback",
    });
    const resolved = await preflightEval(
      { repo: directory },
      settings,
      new AbortController().signal,
    );
    assert.deepEqual(await readJson(join(directory, "account.json")), {
      refreshToken: false,
    });
    assert.equal(resolved.apiKey, undefined);
    assert.equal(resolved.env.CODEX_API_KEY, undefined);
  },
);

test(
  "blank OpenAI keys and explicit Codex keys skip native account lookup",
  unixOnly,
  async (t) => {
    const { directory, home, executable } = await nativeFixture(
      t,
      "account-error",
    );
    for (const env of [
      { OPENAI_API_KEY: "  " },
      { CODEX_API_KEY: "explicit", OPENAI_API_KEY: "fallback" },
    ]) {
      const settings = codexSettings(home, executable, env);
      const resolved = await preflightEval(
        { repo: directory },
        settings,
        new AbortController().signal,
      );
      assert.equal(resolved.apiKey, undefined);
      assert.equal(resolved.env.CODEX_API_KEY, env.CODEX_API_KEY);
    }
    await assert.rejects(access(join(directory, "account.json")), {
      code: "ENOENT",
    });
  },
);

test(
  "Windows auth precedence recognizes mixed-case keys in a plain environment snapshot",
  unixOnly,
  async (t) => {
    const { directory, home, executable } = await nativeFixture(t);
    for (const key of [undefined, "explicit"]) {
      const resolved = await asWindows(() => {
        const settings = codexSettings(home, executable, {
          OpenAI_API_Key: " fallback ",
          CodeX_Api_Key: key,
        });
        return preflightEval(
          { repo: directory },
          settings,
          new AbortController().signal,
        );
      });
      assert.equal(resolved.apiKey, key ? undefined : "fallback");
      assert.equal(resolved.env.CodeX_Api_Key, key);
    }
  },
);

for (const [mode, error] of [
  ["managed-rejection", /managed Codex policy rejected/],
  ["account-error", /account\/read/],
] as const) {
  test(mode + " fails before the CLI launches exec", unixOnly, async (t) => {
    const { directory, finish } = await launch(t, mode);
    const { stderr, output } = await finish(1);
    assert.match(stderr, error);
    await assert.rejects(access(join(directory, "exec.json")), {
      code: "ENOENT",
    });
    await access(join(directory, "preflight-stopped.json"));
    assert.deepEqual(await readdir(output), []);
  });
}

for (const mode of ["fallback-item", "fallback-error"]) {
  test(
    mode + " after an answer stops the worker and discards the report",
    unixOnly,
    async (t) => {
      const { directory, finish } = await launch(t, mode);
      const { stderr, output } = await finish(1);
      assert.match(stderr, /results were discarded/);
      assert.deepEqual(await readJson(join(directory, "exec-stopped.json")), {
        sourceExists: true,
        homeExists: true,
      });
      assert.deepEqual(await readdir(output), []);
    },
  );
}

for (const [signal, code] of [
  ["SIGINT", 130],
  ["SIGTERM", 143],
] as const) {
  test(
    signal +
      " waits for the worker before removing private state and preserves its refresh",
    unixOnly,
    async (t) => {
      const { directory, home, child, exited, finish } = await launch(
        t,
        "block",
      );
      await Promise.race([
        waitForFile(join(directory, "ready.json")),
        exited.then(() => {
          throw new Error("Eval exited before exec was ready");
        }),
      ]);
      child.kill(signal);
      const { output } = await finish(code);
      assert.deepEqual(await readdir(output), []);
      assert.deepEqual(await readJson(join(directory, "exec-stopped.json")), {
        sourceExists: true,
        homeExists: true,
      });
      const exec = await readJson(join(directory, "exec.json"));
      for (const path of [dirname(exec.cwd), exec.env.CODEX_HOME]) {
        await assert.rejects(access(path), { code: "ENOENT" });
      }
      assert.equal(
        (await readJson(join(home, "auth.json"))).tokens.refresh_token,
        "synthetic-refreshed",
      );
    },
  );
}
