import assert from "node:assert/strict";
import { execFile, execFileSync, spawn } from "node:child_process";
import { once } from "node:events";
import fs from "node:fs";
import os from "node:os";
import { createServer } from "node:net";
import path, { join, dirname } from "node:path";
import test, { after, type TestContext } from "node:test";
import { DatabaseSync } from "node:sqlite";
import type { ApiProvider, ProviderOptions } from "promptfoo";
import { parse } from "yaml";
import { CODEX_EXECUTABLE_VERSION } from "../../../sdk/typescript/dist/version.js";
import { beforeAll } from "./triage-provider.mts";

const scripts = import.meta.dirname;
const evalRoot = dirname(scripts);
const suite = (name: string) =>
  parse(fs.readFileSync(join(evalRoot, name), "utf8"));
const transform = "file://" + join(scripts, "runtime-vars.mts");
const providerId = "openai:codex-sdk:gpt-5.5";
const posix = { skip: process.platform === "win32", timeout: 120000 };
const proxies = {
  HTTP_PROXY: "http://http.example.test:8080",
  HTTPS_PROXY: "http://https.example.test:8080",
  ALL_PROXY: "http://all.example.test:8080",
  NO_PROXY: "localhost,.example.test",
};

const scratch = fs.realpathSync(
  fs.mkdtempSync(join(os.tmpdir(), "triage.fixture-")),
);
after(() => fs.rmSync(scratch, { recursive: true, force: true }));

function write(file: string, text: string) {
  fs.mkdirSync(dirname(file), { recursive: true });
  fs.writeFileSync(file, text, { mode: 0o755 });
  return file;
}
function json(file: string, content: unknown) {
  return write(file, JSON.stringify(content));
}
function copy(source: string, destination: string) {
  fs.mkdirSync(dirname(destination), { recursive: true });
  fs.copyFileSync(source, destination, fs.constants.COPYFILE_FICLONE);
  return destination;
}

function temporaryRoot(t: TestContext) {
  const root = fs.mkdtempSync(join(scratch, "case-"));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  return root;
}

function environment(root: string) {
  return {
    OPENAI_API_KEY: "synthetic-test-key",
    NODE_USE_ENV_PROXY: "",
    PROMPTFOO_CONFIG_DIR: join(root, "state"),
    PROMPTFOO_DISABLE_WAL_MODE: "true",
    PROMPTFOO_DISABLE_TELEMETRY: "1",
    PROMPTFOO_DISABLE_UPDATE: "1",
  };
}

interface Launch {
  cwd: string;
  executable: string;
  model: string;
  config: string[];
  directories: string[];
  searchPath: string;
  node: string;
  marker?: string;
  proxies: typeof proxies;
  policy?: string;
  target?: string;
  apiKey?: string;
  prompt: string;
}

// The pinned provider and SDK launch this executable. Capture the effective
// process settings after the provider has merged overrides and rendered vars.
function fakeCodex(
  filename: string,
  observe = "",
  version = CODEX_EXECUTABLE_VERSION,
) {
  return write(
    filename,
    `#!${process.execPath}
if (process.argv.includes('--version')) {
  console.log('codex-cli-exec ${version}');
  process.exit(0);
}
const fs = require('node:fs');
const path = require('node:path');
const args = flag => process.argv.flatMap((arg,i) => arg === flag ? [process.argv[i+1]] : []);
const cwd = args('--cd')[0];
const prompt = fs.readFileSync(0,'utf8').trim();
const launch = {
  cwd, prompt, executable: process.env.TEST_LAUNCHER || fs.realpathSync(process.argv[1]),
  model: args('--model')[0], config: args('--config'), directories: args('--add-dir'),
  searchPath: process.env.PATH, node: process.env.CODEX_MCP_NODE_PATH,
  proxies: Object.fromEntries(${JSON.stringify(Object.keys(proxies))}.map(k => [k, process.env[k]])),
  marker: process.env.TEST_MARKER,
};
let failed = false;
let text;
${observe}
function emit(event) {console.log(JSON.stringify(event));}
emit({type:'thread.started',thread_id:'synthetic'});
if (failed) {
  emit({type:'turn.failed', error:{message:'synthetic retryable failure'}});
} else {
  emit({type:'item.completed',item:{id:'message',type:'agent_message',text:text ?? JSON.stringify(launch)}});
  emit({type:'turn.completed',usage:{input_tokens:1,cached_input_tokens:0,output_tokens:1}});
}
`,
  );
}

function directories(row: Launch, ...expected: string[]) {
  assert.deepEqual(new Set(row.directories), new Set(expected));
}
function quote(arg: string) {
  return "'" + arg.replaceAll("'", "'\\''") + "'";
}

async function nativeProvider(t: TestContext, observe = "") {
  const root = temporaryRoot(t);
  const codex = fakeCodex(join(root, "bin", "codex"), observe);
  const env = {
    ...environment(root),
    TRIAGE_RUNTIME_ROOT: root,
    PROMPTFOO_DISABLE_TEMPLATING: "",
    NODE_BASENAME: "node",
    CODEX_MCP_NODE_PATH: "",
  };
  for (const [k, value] of Object.entries(env)) {
    const old = process.env[k];
    process.env[k] = value;
    t.after(() => {
      if (old === undefined) delete process.env[k];
      else process.env[k] = old;
    });
  }
  await import("./initialize-provider.mts");
  const { loadApiProvider } = await import("promptfoo");
  async function load(
    config: ProviderOptions["config"] = {},
    env: Record<string, string> = {},
    providerEnv: Record<string, string> = {},
  ) {
    const provider = await loadApiProvider(providerId, {
      basePath: root,
      env,
      options: {
        env: providerEnv,
        config: {
          skip_git_repo_check: true,
          maxRetries: 0,
          codex_path_override: codex,
          ...config,
        },
      },
    });
    t.after(async () => {
      await provider.cleanup?.();
    });
    return provider;
  }
  return { root, codex, load };
}

function context(
  vars: Record<string, string>,
  config?: Record<string, unknown>,
) {
  return { vars, prompt: { raw: "test", label: "test", config } };
}
async function launch(
  provider: ApiProvider,
  input?: ReturnType<typeof context>,
): Promise<Launch> {
  const result = await provider.callApi("test", input);
  assert.equal(result.error, undefined);
  return JSON.parse(String(result.output));
}

test(
  "the adapter preserves credential precedence and repeated legacy hooks wrap once",
  posix,
  async (t) => {
    const { root, codex, load } = await nativeProvider(
      t,
      "launch.apiKey = process.env.CODEX_API_KEY;",
    );
    const both = { OPENAI_API_KEY: "openai", CODEX_API_KEY: "codex" };
    for (const [env, providerEnv, apiKey, expected] of [
      [
        { OPENAI_API_KEY: "global" },
        { CODEX_API_KEY: "codex" },
        undefined,
        "codex",
      ],
      [
        { CODEX_API_KEY: "global" },
        { OPENAI_API_KEY: "openai" },
        undefined,
        "openai",
      ],
      [{ OPENAI_API_KEY: "global" }, both, undefined, "openai"],
      [{ OPENAI_API_KEY: "global" }, both, "explicit", "explicit"],
      [
        { OPENAI_API_KEY: "global" },
        { CODEX_API_KEY: "" },
        undefined,
        "global",
      ],
    ] as const) {
      const provider = await load(
        {
          apiKey,
          working_dir: scripts,
          cli_config: { default_permissions: "triage_runtime_only" },
        },
        env,
        providerEnv,
      );
      const hooks = { suite: { providers: [provider] } };
      beforeAll(hooks);
      beforeAll(hooks);
      const row = await launch(provider);
      assert.equal(row.apiKey, expected);
      assert.equal(row.cwd, root);
      assert.equal(
        row.directories.filter((d) => d === dirname(codex)).length,
        1,
      );
    }
  },
);

test(
  "concurrent prompts each select their own templated node and codex",
  posix,
  async (t) => {
    const { root, codex, load } = await nativeProvider(t);
    const other = copy(codex, join(root, "other", "codex"));
    const first = write(join(root, "first & node", "node"), "#!/bin/sh");
    const second = write(join(root, "second", "node"), "#!/bin/sh");
    const extra = join(root, "allowed");
    const provider = await load({
      codex_path_override: "{{selected}}",
      cli_env: { CODEX_MCP_NODE_PATH: "{{folder}}/{{env.NODE_BASENAME}}" },
    });
    const base = context({ selected: codex, folder: dirname(first) });
    const override = context(
      { selected: other, folder: dirname(first), data: JSON.stringify(second) },
      {
        cli_env: {
          CODEX_MCP_NODE_PATH: "{{data | load}}",
          TEST_MARKER: '{{folder | replace("first", "picked")}}',
        },
        additional_directories: [extra],
      },
    );
    const saved = structuredClone([base, override]);
    const [a, b] = await Promise.all([
      launch(provider, base),
      launch(provider, override),
    ]);
    assert.deepEqual([a.node, a.executable], [first, codex]);
    directories(a, dirname(first), dirname(codex));
    assert.deepEqual(
      [b.node, b.executable, b.marker],
      [second, other, join(root, "picked & node")],
    );
    directories(b, extra, dirname(second), dirname(other));
    assert.deepEqual([base, override], saved);
    const next = await launch(provider, base);
    directories(next, dirname(first), dirname(codex));
    const wrong = fakeCodex(join(root, "wrong"), "", "0.0.0");
    const result = await provider.callApi("test", context({ selected: wrong }));
    assert.match(result.error ?? "", /reports 0\.0\.0/);
  },
);

test(
  "empty overrides choose the running Node and literal templates survive disabled rendering",
  posix,
  async (t) => {
    const { root, load } = await nativeProvider(t);
    const node = write(join(root, "literal", "{{custom_node}}"), "#!/bin/sh");
    process.env.CODEX_MCP_NODE_PATH = node;
    const fallback = await load({
      cli_env: { CODEX_MCP_NODE_PATH: "{{custom_node}}" },
    });
    assert.equal(
      (await launch(fallback, context({ custom_node: "" }))).node,
      process.execPath,
    );
    const literal = await load({
      cli_env: { CODEX_MCP_NODE_PATH: node, TEST_MARKER: "{{marker}}" },
    });
    assert.equal((await launch(literal)).marker, "{{marker}}");
    process.env.PROMPTFOO_DISABLE_TEMPLATING = "true";
    assert.equal(
      (await launch(literal, context({ custom_node: "other" }))).node,
      node,
    );
  },
);

test(
  "Node paths keep native symlink traversal relative to the staged runtime",
  posix,
  async (t) => {
    const { root, codex, load } = await nativeProvider(t);
    const chosen = write(join(root, "actual", "node"), "#!/bin/sh");
    write(join(root, "node"), "#!/bin/sh");
    const alias = join(root, "alias");
    const child = join(dirname(chosen), "child");
    fs.mkdirSync(child);
    fs.symlinkSync(child, alias);
    for (const [command, search] of [
      [alias + "/../node", process.env.PATH],
      ["alias/../node", process.env.PATH],
      ["node", alias + "/.."],
      ["node", "alias/.."],
    ]) {
      const row = await launch(
        await load({ cli_env: { CODEX_MCP_NODE_PATH: command, PATH: search } }),
      );
      assert.equal(fs.realpathSync.native(row.node), chosen);
      directories(row, dirname(chosen), dirname(row.node), dirname(codex));
    }
  },
);

test(
  "Codex receives read access to the executable found by native spawn",
  posix,
  async (t) => {
    const { root, codex, load } = await nativeProvider(t);
    const child = join(root, "actual", "child");
    fs.mkdirSync(child, { recursive: true });
    const alias = join(root, "alias");
    fs.symlinkSync(child, alias);
    // Node's main-module loader resolves '..' lexically; the shell wrapper
    // records the executable the OS actually chose.
    const target = join(dirname(child), "codex");
    write(
      target,
      `#!/bin/sh\nTEST_LAUNCHER=${quote(target)} exec ${quote(process.execPath)} ${quote(codex)} "$@"\n`,
    );
    copy(codex, join(root, "codex"));
    const builtin = copy(codex, join(root, "test"));
    const literal = copy(codex, join(root, "codex\\probe"));
    const link = join(root, "link");
    fs.symlinkSync(codex, link);
    const relative = path.relative(process.cwd(), alias);
    for (const [command, search, expected] of [
      ["test", ":" + path.relative(process.cwd(), root), builtin],
      ["codex\\probe", root, literal],
      ["codex", alias + "/..", target],
      ["codex", relative + "/..", target],
      [alias + "/../codex", root, target],
      [relative + "/../codex", root, target],
      [link, root, codex],
    ]) {
      const row = await launch(
        await load({ codex_path_override: command, cli_env: { PATH: search } }),
      );
      assert.equal(row.executable, expected);
      assert.equal(row.searchPath, search);
      directories(row, dirname(process.execPath), dirname(expected!));
    }
  },
);

test(
  "npm launchers gain their own native binary and tools directories",
  posix,
  async (t) => {
    const { root, codex, load } = await nativeProvider(t);
    const provider = await load({ codex_path_override: "{{pkg}}" });
    await Promise.all(
      ["first", "second", "vendored"].map(async (name) => {
        const modules = join(root, name, "node_modules/@openai");
        const pkg = join(modules, "codex");
        const optional = join(
          modules,
          `codex-${process.platform}-${process.arch}`,
        );
        const bundled = name === "vendored";
        const target = join(
          bundled ? pkg : optional,
          "vendor/synthetic-target",
        );
        const native = copy(codex, join(target, "bin/codex"));
        const tools = join(target, "codex-path");
        fs.mkdirSync(tools);
        json(join(pkg, "package.json"), {
          name: "@openai/codex",
          bin: { codex: "bin/codex.js" },
        });
        if (!bundled) json(join(optional, "package.json"), {});
        const launcher = write(
          join(pkg, "bin/codex.js"),
          `#!${process.execPath}
const {status} = require("node:child_process").spawnSync(${JSON.stringify(native)},process.argv.slice(2),{stdio:"inherit"});
process.exit(status ?? 1);`,
        );
        const additional_directories = bundled ? [dirname(native), tools] : [];
        const row = await launch(
          provider,
          context({ pkg: launcher }, { additional_directories }),
        );
        assert.equal(row.executable, native);
        assert.equal(row.searchPath, process.env.PATH);
        directories(
          row,
          dirname(process.execPath),
          dirname(launcher),
          dirname(native),
          tools,
        );
      }),
    );
  },
);

// Promptfoo 0.125.1 redacts persisted strings of >=64 base64 characters,
// including some executable paths. Give all synthetic saved paths a dot.
let copiedNode: string | undefined;
function evalNode() {
  return (copiedNode ??= copy(
    process.execPath,
    join(scratch, "node-bin", "node"),
  ));
}

let builtMcp: string | undefined;
function replayRunnerArgs() {
  if (!builtMcp) {
    const output = join(scratch, "mcp");
    const cwd = join(evalRoot, "../../plugins/codex-security/mcp-app");
    execFileSync(
      process.execPath,
      ["scripts/build_mcp_app.mjs", "--output", output],
      { cwd },
    );
    builtMcp = output;
  }
  return [
    "--experimental-strip-types",
    join(scripts, "run-provider-fixture.mts"),
    builtMcp,
  ];
}

const probePolicy = `
if (prompt.startsWith("policy")) {
  const launcher = path.join(cwd,"plugins/codex-security/scripts/launch_codex_security_mcp");
  const repo = path.join(cwd,"evals/triage-finding/fixtures/repo");
  fs.writeFileSync(path.join(repo,"SECURITY.md"),"# Fixture policy\\n");
  launch.policy = require("node:child_process").execFileSync(launcher,
    ["--helper","resolve-security-md","--repo",repo,"--scope","src/server.js","--out","-"],{encoding:"utf8"});
}
`;
const checkOk = { assert: [{ type: "equals", value: "ok" }] };

function cli(t: TestContext, observe = "") {
  const root = temporaryRoot(t);
  const output = join(root, "launches");
  const fail = join(root, "fail");
  const codex = fakeCodex(
    join(root, "bin/codex"),
    `
${observe}
fs.appendFileSync(${JSON.stringify(output)}, JSON.stringify(launch) + '\\n');
failed = fs.existsSync(${JSON.stringify(fail)});
text = "ok";
`,
  );
  const env: NodeJS.ProcessEnv = { ...process.env, ...environment(root) };
  delete env.CODEX_MCP_NODE_PATH;
  delete env.TRIAGE_CALIBRATION_ROOT;
  delete env.SASTBENCH_GIT_CACHE_ROOT;
  function run(args: string[], runner = replayRunnerArgs()) {
    return new Promise<void>((resolve, reject) => {
      execFile(
        evalNode(),
        [
          ...runner,
          "eval",
          ...args,
          "--no-cache",
          "--no-share",
          "--no-progress-bar",
        ],
        { env, cwd: evalRoot, signal: t.signal },
        (error, stdout, stderr) => {
          if (error) reject(new Error(stdout + stderr, { cause: error }));
          else resolve();
        },
      );
    });
  }
  const config = (suite: unknown) => json(join(root, "config.json"), suite);
  const db = () =>
    new DatabaseSync(join(env.PROMPTFOO_CONFIG_DIR!, "promptfoo.db"), {
      enableForeignKeyConstraints: false,
    });
  function saved() {
    const database = db();
    try {
      const row = database
        .prepare(
          `SELECT evals.id, config, prompts, metadata, test_case
        FROM evals JOIN eval_results ON eval_id = evals.id
        ORDER BY evals.created_at DESC LIMIT 1`,
        )
        .get();
      assert.ok(row, "expected a saved evaluation");
      const meta = JSON.parse(String(row.metadata)) ?? {};
      return {
        id: row.id,
        provider: JSON.parse(String(row.config)).providers[0],
        metrics: meta.sastbench,
        namedScores: JSON.parse(String(row.prompts))[0].metrics.namedScores,
        vars: meta.inputVars ?? JSON.parse(String(row.test_case)).vars,
      };
    } finally {
      database.close();
    }
  }
  async function startFailed(suite: unknown) {
    write(fail, "");
    await assert.rejects(
      run(["-c", config(suite)]),
      /synthetic retryable failure/,
    );
    fs.unlinkSync(fail);
  }
  async function retryAndResume() {
    await run(["--retry-errors"]);
    // Simulate an interrupted run with a saved definition and missing rows.
    const database = db();
    try {
      database.exec("DELETE FROM eval_results");
    } finally {
      database.close();
    }
    await run(["--resume"]);
  }
  function launches(expected: number): Launch[] {
    const lines = fs.readFileSync(output, "utf8").trim().split("\n");
    assert.equal(lines.length, expected);
    return lines.map((line) => JSON.parse(line));
  }
  return {
    root,
    codex,
    env,
    config,
    run,
    launches,
    startFailed,
    retryAndResume,
    saved,
  };
}

async function replayInViewer(
  t: TestContext,
  f: ReturnType<typeof cli>,
  prompt: string,
) {
  const { id, vars } = f.saved();
  const listener = createServer().listen(0, "127.0.0.1");
  await once(listener, "listening");
  const address = listener.address();
  assert.ok(address && typeof address !== "string");
  const port = String(address.port);
  listener.close();
  await once(listener, "close");

  const child = spawn(
    evalNode(),
    [...replayRunnerArgs(), "view", "--port", port, "--no"],
    {
      cwd: evalRoot,
      env: f.env,
      stdio: ["ignore", "pipe", "pipe"],
    },
  );
  let log = "";
  for (const stream of [child.stdout, child.stderr])
    stream.on("data", (chunk) => {
      log += chunk;
    });
  const closed = once(child, "close");
  const url = "http://127.0.0.1:" + port + "/api/eval";
  try {
    while (true) {
      t.signal.throwIfAborted();
      const ready = await fetch(url, { signal: t.signal }).catch(
        () => undefined,
      );
      await ready?.body?.cancel();
      if (ready?.ok) break;
      assert.ok(child.exitCode === null && child.signalCode === null, log);
      await new Promise((resolve) => setTimeout(resolve, 50));
    }
    const result = await fetch(url + "/replay", {
      signal: t.signal,
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        evaluationId: id,
        testIndex: 0,
        prompt,
        variables: vars,
      }),
    });
    assert.equal(result.status, 200, log);
    assert.partialDeepStrictEqual(await result.json(), { output: "ok" });
  } finally {
    child.kill("SIGTERM");
    await closed;
  }
  assert.doesNotMatch(log, /afterEach extension hook failed/);
}

function staged(rows: Launch[], roots: number) {
  const unique = new Set(rows.map((row) => row.cwd));
  assert.equal(unique.size, roots);
  for (const cwd of unique) {
    assert.ok(path.isAbsolute(cwd));
    assert.equal(fs.existsSync(cwd), false, cwd);
  }
}

test(
  "the real CLI with --providers builds and stages the skill without a profile or working directory",
  posix,
  async (t) => {
    const f = cli(t, probePolicy);
    const provider = {
      id: providerId,
      config: { codex_path_override: f.codex, skip_git_repo_check: true },
    };
    const config = f.config({
      providers: [provider],
      prompts: ["policy"],
      tests: [checkOk],
    });
    const runner = join(f.root, "linked-runner.mts");
    fs.symlinkSync(join(scripts, "run-promptfoo.mts"), runner);
    await f.run(
      ["-c", config, "--providers", providerId],
      ["--experimental-strip-types", runner],
    );
    const [row] = f.launches(1);
    assert.match(row!.policy!, /Fixture policy/);
    assert.equal(row!.node, evalNode());
    directories(row!, dirname(evalNode()), dirname(f.codex));
    staged([row!], 1);
  },
);

function configured(name: string) {
  const config = suite(
    name === "triage" ? "promptfooconfig.yaml" : `promptfooconfig.${name}.yaml`,
  );
  const provider = suite(config.providers[0].$ref);
  return { config, provider };
}

test(
  "concurrent triage and calibration runners use private roots and the selected MCP launcher",
  posix,
  async (t) => {
    const left = cli(t, probePolicy);
    const right = cli(t, probePolicy);
    const { provider: triage } = configured("triage");
    triage.config.codex_path_override = left.codex;
    const first = left.config({
      providers: [triage],
      prompts: ["policy"],
      tests: [checkOk],
    });
    const ambient = join(left.root, "ambient-node");
    fs.linkSync(evalNode(), ambient);
    Object.assign(left.env, proxies, { CODEX_MCP_NODE_PATH: ambient });
    Object.assign(right.env, proxies, { CODEX_MCP_NODE_PATH: ambient });

    const { provider: calibration } = configured("calibration");
    calibration.config.codex_path_override = right.codex;
    const dispatcher = write(
      join(right.root, "runtime", "dispatcher"),
      `#!/bin/sh
case "$0" in */node-alias) exec ${quote(evalNode())} "$@" ;; *) exit 42 ;; esac
`,
    );
    const alias = join(right.root, "node-alias");
    fs.symlinkSync(dispatcher, alias);
    const selected = join(right.root, "runtime", "custom-node");
    fs.linkSync(evalNode(), selected);
    const target = join(right.root, "case");
    fs.mkdirSync(target);
    calibration.config.cli_env.CODEX_MCP_NODE_PATH = "{{command}}";
    calibration.config.cli_env.PATH = [
      dirname(selected),
      dirname(evalNode()),
      process.env.PATH,
    ].join(path.delimiter);
    const second = right.config({
      providers: [calibration],
      defaultTest: { options: { transformVars: transform } },
      prompts: ["{{task}}"],
      tests: [
        ["policy", alias],
        ["search", "custom-node"],
        ["fallback", join(right.root, "missing")],
      ].map(([task, command]) => ({
        vars: {
          task,
          command,
          calibration_repo_root: right.root,
          calibration_repo: "case",
        },
        ...checkOk,
      })),
    });
    await Promise.all([left.run(["-c", first]), right.run(["-c", second])]);
    const [a] = left.launches(1);
    const others = right.launches(3);
    staged([a!, ...others], 2);
    assert.equal(a!.node, ambient);
    assert.match(a!.policy!, /Fixture policy/);
    directories(a!, dirname(ambient), dirname(left.codex));
    for (const row of [a!, ...others]) {
      assert.deepEqual(row.proxies, proxies);
      assert.match(
        row.config.join("\n"),
        /permissions\.triage_runtime_only\.filesystem\.:workspace_roots="read"/,
      );
    }
    const byPrompt = new Map(others.map((row) => [row.prompt, row]));
    for (const [key, expected] of [
      ["policy", alias],
      ["search", selected],
      ["fallback", evalNode()],
    ] as const) {
      const row = byPrompt.get(key)!;
      assert.equal(row.node, expected);
      directories(
        row,
        target,
        dirname(fs.realpathSync.native(expected)),
        dirname(expected),
        dirname(right.codex),
      );
    }
    assert.match(byPrompt.get("policy")!.policy!, /Fixture policy/);
  },
);

test(
  "retry and resume rebind each case and prompt override and run the staged helper",
  posix,
  async (t) => {
    const f = cli(t, probePolicy);
    Object.assign(f.env, proxies);
    const { provider } = configured("triage");
    const custom = join(f.root, "custom", "node");
    fs.mkdirSync(dirname(custom));
    fs.linkSync(evalNode(), custom);
    const baseRoot = join(f.root, "base");
    const alternateRoot = join(f.root, "alternate");
    const settings = (key: string) => ({
      cli_env: {
        ...provider.config.cli_env,
        CODEX_MCP_NODE_PATH: "{{" + key + "}}",
      },
      additional_directories: ["{{" + key + "_root}}"],
    });
    const override = settings("alternate");
    Object.assign(provider.config, settings("base"), {
      codex_path_override: f.codex,
    });
    const vars = {
      base: custom,
      base_root: baseRoot,
      alternate: evalNode(),
      alternate_root: alternateRoot,
    };
    await f.startFailed({
      providers: [provider],
      prompts: [
        "{{task}} base",
        { id: "override {{task}}", label: "override", config: override },
      ],
      tests: [
        { vars: { task: "policy", ...vars }, ...checkOk },
        {
          vars: { ...vars, task: "other", base: evalNode(), alternate: custom },
          ...checkOk,
        },
      ],
      evaluateOptions: { maxConcurrency: 2 },
    });
    await f.retryAndResume();
    const rows = f.launches(12);
    staged(rows, 3);
    for (const start of [0, 4, 8]) {
      const group = new Map(
        rows.slice(start, start + 4).map((row) => [row.prompt, row]),
      );
      assert.match(group.get("policy base")!.policy!, /Fixture policy/);
      for (const [prompt, node, allowed] of [
        ["policy base", custom, baseRoot],
        ["other base", evalNode(), baseRoot],
        ["override policy", evalNode(), alternateRoot],
        ["override other", custom, alternateRoot],
      ] as const) {
        const row = group.get(prompt)!;
        assert.equal(row.node, node, prompt);
        directories(row, allowed, dirname(node), dirname(f.codex));
        assert.deepEqual(row.proxies, proxies);
      }
    }
  },
);

test(
  "saved native configs without a startup hook retain stable source paths through viewer replay",
  posix,
  async (t) => {
    const f = cli(
      t,
      `
launch.target = prompt;
fs.readFileSync(path.join(cwd, "skills/triage-finding/SKILL.md"));
fs.readFileSync(path.join(prompt, "src/server.js"));
`,
    );
    const source = join(f.root, "saved.checkout");
    const plugin = join(source, "plugins/codex-security");
    const evalDir = join(source, "evals/triage-finding");
    const fixtures = join(evalDir, "fixtures");
    const target = join(fixtures, "repo");
    write(join(plugin, "skills/triage-finding/SKILL.md"), "saved skill");
    write(join(target, "src/server.js"), "saved fixture");
    const file = copy(
      join(scripts, "runtime-vars.mts"),
      join(evalDir, "scripts/runtime-vars.mts"),
    );
    // Placeholders from configs saved before the preload was introduced.
    const provider = {
      id: providerId,
      config: {
        working_dir: "{{triage_runtime_root}}",
        codex_path_override: f.codex,
        skip_git_repo_check: true,
        additional_directories: [
          "{{triage_fixture_root}}",
          "{{triage_node_root}}",
        ],
        cli_env: { CODEX_MCP_NODE_PATH: "{{triage_node_path}}" },
      },
    };
    await f.startFailed({
      providers: [provider],
      prompts: ["{{target_repo}}"],
      defaultTest: { options: { transformVars: "file://" + file } },
      tests: [
        {
          vars: { target_repo: "evals/triage-finding/fixtures/repo" },
          ...checkOk,
        },
      ],
    });
    await f.retryAndResume();
    const saved = f.saved();
    assert.equal(saved.provider.config.working_dir, "{{triage_runtime_root}}");
    assert.equal(saved.vars.target_repo, target);
    await replayInViewer(t, f, saved.vars.target_repo);
    for (const row of f.launches(4)) {
      assert.equal(row.cwd, plugin);
      assert.equal(row.target, target);
      assert.equal(row.node, evalNode());
      directories(row, fixtures, dirname(evalNode()));
    }
    assert.ok(fs.existsSync(plugin));
  },
);

for (const name of ["calibration", "sastbench", "legacy-sastbench"]) {
  test(
    `${name} reloads the saved provider and grants only the selected target on retry, resume and viewer replay`,
    posix,
    async (t) => {
      const f = cli(t);
      const sast = name !== "calibration";
      const legacy = name === "legacy-sastbench";
      const { config, provider } = configured(
        sast ? "sastbench" : "calibration",
      );
      const base = sast ? join(evalRoot, "sastbench") : evalRoot;
      const absolute = (ref: string) =>
        ref.replace("file://./", "file://" + base + "/");
      const extensions = (config.extensions ?? []).map(absolute);
      if (legacy)
        extensions.unshift(
          "file://" + join(scripts, "triage-provider.mts") + ":beforeAll",
        );
      const id = "calibration-0123456789abcdef";
      const calibrationRoot = join(f.root, "pinned targets");
      f.env.TRIAGE_CALIBRATION_ROOT = calibrationRoot;
      const target = sast
        ? join(f.root, "targets", "selected")
        : join(calibrationRoot, id);
      const vars = sast
        ? { target_repo: target }
        : { calibration_repo: id, calibration_repo_root: "" };
      Object.assign(provider.config, {
        codex_path_override: f.codex,
        model: "gpt-5.5",
        model_reasoning_effort: "high",
        cli_env: { ...provider.config.cli_env, TEST_MARKER: "saved-provider" },
      });
      const file = json(join(f.root, "provider.json"), provider);
      await f.startFailed({
        providers: [legacy ? provider : { $ref: file }],
        derivedMetrics: sast
          ? [
              {
                name: "error_percent",
                value: "100 * execution_or_parse_error_rate",
              },
            ]
          : config.derivedMetrics,
        extensions,
        prompts: ["{{target_repo}}"],
        defaultTest: sast
          ? undefined
          : {
              options: {
                transformVars: absolute(
                  config.defaultTest.options.transformVars,
                ),
              },
            },
        tests: [
          {
            vars,
            metadata: sast ? { ground_truth: "true_positive" } : undefined,
            ...checkOk,
          },
        ],
      });
      const initial = f.saved();
      assert.equal(initial.provider.id, provider.id);
      if (sast) {
        assert.equal(initial.metrics.status, "model_error");
        assert.equal(initial.namedScores.execution_or_parse_error_rate, 1);
        assert.equal(initial.namedScores.error_percent, 100);
      }
      // Re-evaluation has to work after the original provider file disappears.
      fs.unlinkSync(file);
      await f.retryAndResume();
      const saved = f.saved();
      assert.equal(saved.vars.target_repo, target);
      if (sast) {
        assert.equal(saved.metrics.status, "invalid_output"); // The fixture answers "ok".
        assert.equal(saved.namedScores.execution_or_parse_error_rate, 1);
        assert.equal(saved.namedScores.error_percent, 100);
      }
      await replayInViewer(t, f, saved.vars.target_repo);
      const rows = f.launches(4);
      staged(rows, 4);
      const cache = sast
        ? [join(evalRoot, "artifacts/sastbench-git-cache")]
        : [];
      for (const row of rows) {
        assert.equal(row.prompt, target);
        assert.equal(row.marker, "saved-provider");
        assert.equal(row.model, "gpt-5.5");
        assert.ok(row.config.includes('model_reasoning_effort="high"'));
        directories(
          row,
          ...cache,
          target,
          dirname(evalNode()),
          dirname(f.codex),
        );
      }
    },
  );
}
