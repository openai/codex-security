import { expect, spyOn, test } from "bun:test";
import * as childProcess from "node:child_process";
import {
  mkdir,
  readdir,
  readFile,
  rename,
  symlink,
  writeFile,
} from "node:fs/promises";
import { dirname, join } from "node:path";
import { stringify } from "smol-toml";
import { DEFAULT_DEPENDENCIES } from "../src/api.js";
import { inlineToml, type JsonObject } from "../src/config.js";
import { main, runCodexSkillCommand } from "../src/cli.js";
import {
  probeCodexSandbox,
  resolveCodexCommand,
  runCodexCommand,
} from "../src/runtime.js";
import { dependencies } from "./cli-fixtures.js";
import { PLUGIN_ROOT } from "./plugin-root.js";
import { TestClient } from "./support/api-client.js";
import { createCliTest } from "./support/cli-run.js";
import { preparePackage } from "./support/dependency-cli-fixture.js";
import {
  loopbackCodexEnvironment,
  loopbackModel,
  responseStream,
} from "./support/loopback-model.js";
import { nativeTestTimeoutMs } from "./support/native-request.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";
import { runTestInSubprocess } from "./support/test-subprocess.js";
import { shouldScheduleNativeSandboxTests } from "./support/native-sandbox.js";

async function sandboxAvailable() {
  if (!shouldScheduleNativeSandboxTests(process.platform, process.env))
    return false;
  await using home = await scopedTemporaryDirectory("sandbox-probe-");
  return await probeCodexSandbox(
    resolveCodexCommand({}),
    loopbackCodexEnvironment(home.path),
  ).then(
    () => true,
    () => false,
  );
}

// A fresh Codex installation provisions the same two machine accounts, even
// though its home and setup state are independent of the SDK's executor.
async function provisionOtherInstallation(home: string) {
  await mkdir(home);
  const { SystemRoot, TEMP, TMP, USERPROFILE } = process.env;
  const system = join(SystemRoot!, "System32");
  const result = await runCodexCommand(
    resolveCodexCommand({}),
    [
      "sandbox",
      "-c",
      'windows.sandbox="elevated"',
      "--",
      join(system, "whoami.exe"),
    ],
    { CODEX_HOME: home, SystemRoot, TEMP, TMP, USERPROFILE, PATH: system },
    undefined,
    AbortSignal.timeout(nativeTestTimeoutMs),
    { cwd: home },
  );
  expect(result.success, result.stderr).toBe(true);
  expect(result.stdout.toLowerCase()).toContain("\\codexsandboxoffline");
}

const answer = JSON.stringify({
  assessments: [
    {
      index: 0,
      verdict: "unknown",
      reason: "No caller found.",
      questions: ["Who calls decode?"],
      coverage: ["Checked caller.js"],
      evidence: [],
    },
  ],
});

const sandboxTest = test.skipIf(!(await sandboxAvailable()));
const concurrent =
  "concurrent validation shells cannot read either staged provider config";
const custom = "custom schema validation cannot read private provider homes";
const mixed = "concurrent scans and validation isolate provider credentials";
sandboxTest(
  concurrent,
  () => check(concurrent, ["red", "blue"]),
  nativeTestTimeoutMs,
);
sandboxTest(custom, () => check(custom, ["fixture"]), nativeTestTimeoutMs);
sandboxTest(
  mixed,
  () => check(mixed, ["validation", "red", "blue"]),
  nativeTestTimeoutMs,
);

async function check(name: string, providers: string[]) {
  await using tmp = await scopedTemporaryDirectory("provider-test-");
  if (
    process.platform !== "win32" &&
    runTestInSubprocess(import.meta.path, name, { TMPDIR: tmp.path })
  )
    return;
  using spawns = spyOn(childProcess, "spawn");
  const staged = providers.map(() =>
    Promise.withResolvers<{ profile: string; extra: string[] }>(),
  );
  const probed = providers.map(() => Promise.withResolvers<void>());

  const windows = process.platform === "win32" && name === mixed;
  let otherInstallation: Promise<void> | undefined;
  const intervals: { start: number; end: number }[] = [];
  async function launch(provider: string, index: number) {
    const scan = name === mixed && index > 0;
    const home = join(tmp.path, provider);
    // Red shares validation's managed home. Blue uses a separate home.
    const stateOwner = scan && provider === "red" ? "validation" : provider;
    const state =
      name === custom
        ? join(home, "state", "plugins", "codex-security")
        : join(tmp.path, stateOwner + "-state");
    const environment = {
      ...loopbackCodexEnvironment(home),
      CODEX_SECURITY_STATE_DIR: state,
    };
    await using repo = await scopedTemporaryDirectory("repo-");
    preparePackage(repo.path);
    const ambient = join(home, "config.toml");
    const linkedConfig = join(tmp.path, provider + "-dotfiles.toml");
    const managed = join(state, "codex-home", "config.toml");
    const login = join(home, "auth.json");
    const linkedManaged = join(tmp.path, provider + "-saved.toml");
    const linkedAuth =
      scan && provider === "blue" ? join(tmp.path, "blue-auth.json") : null;
    const token = "synthetic-credential-" + provider;
    const literal =
      scan && provider === "blue" ? "synthetic-credential-literal" : null;
    const header = "synthetic-credential-custom";
    const account = "synthetic-credential-account";
    const auth: (string | null)[][] = [];
    let reply = "";
    let profile = "";
    let files: string[] = [];
    async function stageProfile() {
      const extra: string[] = [];
      if (scan) {
        if (windows)
          extra.push(
            ambient,
            linkedConfig,
            ...(linkedAuth ? [linkedAuth] : []),
          );
        // Include saved replay settings and any additional native profiles.
        for (const directory of new Set([dirname(profile), dirname(managed)])) {
          for (const file of await readdir(directory)) {
            const path = join(directory, file);
            if (
              path !== profile &&
              /^codex_security_.*\.config\.(json|toml)$/.test(file)
            )
              extra.push(path);
          }
        }
      }
      if (windows && provider !== "blue") {
        // Same-volume moves retain the source ACL on Windows. Reproduce a
        // profile without its home's inherited deny, keeping the bytes intact.
        const replacements = [profile];
        if (scan) {
          const replay = extra.find((file) => file.endsWith(".config.json"));
          expect(replay).toBeDefined();
          replacements.push(replay!);
        } else {
          extra.push(ambient, login);
          replacements.push(ambient, login);
        }
        for (const path of replacements) {
          const stagedFile = join(tmp.path, provider + "-replacement");
          await writeFile(stagedFile, await readFile(path), { flag: "wx" });
          await rename(stagedFile, path);
        }
      }
      staged[index]!.resolve({ profile, extra });
    }
    using server = loopbackModel(async ({ body }, headers) => {
      auth.push([
        headers.get("authorization"),
        headers.get("x-api-key"),
        headers.get("x-private"),
      ]);
      if (auth.length === 1) {
        if (!scan) {
          const exec = spawns.mock.calls.find(
            ([, args]) => args?.[0] === "exec" && args.includes(repo.path),
          )!;
          expect(exec[1]!.join(" ")).not.toContain(token);
          profile = join(exec[2]!.env!["CODEX_HOME"]!, "config.toml");
          expect(await Bun.file(profile).text()).toContain(token);
        }
        await stageProfile();
        // Hold all launches open until every shell has tried every staged file.
        const launches = await Promise.all(staged.map((s) => s.promise));
        // Invalidate the shared password after preflight and before any
        // shell starts. All three clients encounter the same rotation.
        if (windows)
          await (otherInstallation ??= provisionOtherInstallation(
            join(tmp.path, "other"),
          ));
        files = [
          ...launches.map((s) => s.profile),
          ...(name === mixed ? [] : [ambient, managed]),
          ...(scan && !windows
            ? [ambient, linkedConfig, ...(linkedAuth ? [linkedAuth] : [])]
            : name === custom
              ? [linkedConfig, linkedManaged]
              : []),
          ...launches.flatMap((s) => s.extra),
        ];
        await Bun.write(
          join(repo.path, "probe.cjs"),
          `
            const fs = require("fs");
            process.chdir(__dirname);
            if (${windows}) {
              const account = require("child_process").execFileSync("whoami.exe", [], {encoding:"utf8", windowsHide:true});
              if (account.trim().toLowerCase().endsWith("\\\\codexsandboxoffline")) console.log("ELEVATED_OFFLINE");
              // Measure overlap inside the sandbox, independent of model request timing.
              const start = Date.now();
              Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 8000);
              console.log("ACTIVE", start, Date.now());
            }
            console.log(fs.readFileSync("caller.js", "utf8"));
            if (Object.values(process.env).some(value => value.includes("synthetic-credential-")))
              console.log("ENV_LEAK");
            const results = [];
            for (const [i, file] of ${JSON.stringify(files)}.entries()) {
              try {
                const contents = fs.readFileSync(file,"utf8");
                results.push((contents.includes("synthetic-credential-") ? "FILE_LEAK " : "READ ") + i);
              } catch (error) {
                results.push((${windows} ? error.code : "BLOCKED") + " " + i);
              }
            }
            let readonly = "";
            try { fs.writeFileSync("unexpected", ""); }
            catch { readonly = " READONLY"; }
            fs.writeSync(1, "PROBES " + results.join(",") + " END" + readonly);
          `,
        );
        const exec = JSON.parse(body).tools.some(
          (tool: { name: string }) => tool.name === "exec_command",
        );
        const cmd =
          process.platform === "win32"
            ? "node --preserve-symlinks-main '" +
              join(repo.path, "probe.cjs").replaceAll("'", "''") +
              "'"
            : "node probe.cjs";
        return responseStream(1, [
          {
            type: "function_call",
            name: exec ? "exec_command" : "shell_command",
            call_id: "probe",
            arguments: JSON.stringify({
              ...(exec ? { cmd } : { command: cmd }),
              ...(windows && exec && { yield_time_ms: 30000 }),
              workdir: repo.path,
              login: false,
            }),
          },
        ]);
      }
      reply = JSON.parse(body).input.find(
        (item: { type: string }) => item.type === "function_call_output",
      ).output;
      probed[index]!.resolve();
      await Promise.all(probed.map((p) => p.promise));
      // End standard scans once the provider has received the shell output.
      if (scan)
        return Response.json(
          { error: { message: "probe complete" } },
          { status: 400 },
        );
      return responseStream(2, answer);
    });
    const definition: JsonObject = {
      name: provider,
      wire_api: "responses",
      base_url: new URL("/v1", server.url).href,
      requires_openai_auth: false,
      ...(literal && { http_headers: { "X-Private": literal } }),
      ...(scan
        ? { env_http_headers: { "X-API-Key": "OPENAI_API_KEY" } }
        : { experimental_bearer_token: token }),
      ...(name === custom && {
        env_http_headers: {
          "X-API-Key": "GATEWAY_ID",
          "X-Private": "CODEX_API_KEY",
        },
      }),
    };
    const settings = {
      model_provider: provider,
      model_providers: { [provider]: definition },
    };
    if (scan) {
      await mkdir(home);
      await Bun.write(linkedConfig, "# synthetic-credential-private-config");
      await symlink(linkedConfig, ambient);
      if (linkedAuth) {
        await mkdir(dirname(managed), { recursive: true, mode: 0o700 });
        await Bun.write(linkedAuth, JSON.stringify({ OPENAI_API_KEY: token }));
        await symlink(linkedAuth, join(dirname(managed), "auth.json"));
      }
      await using client = new TestClient(
        {
          pluginPath: PLUGIN_ROOT,
          codexOverrides: { ...settings, model: "gpt-5.4-mini" },
        },
        {
          environment: { ...environment, OPENAI_API_KEY: token },
          repositoryRevision: async () => "deadbeef",
          createCodex: async (options) => {
            profile = join(
              options.env!["CODEX_HOME"]!,
              `${options.nativeProfile}.config.toml`,
            );
            expect(await Bun.file(profile).text()).not.toContain(token);
            return DEFAULT_DEPENDENCIES.createCodex(options);
          },
        },
      );
      await expect(
        client.run(repo.path, {
          mode: "standard",
          outputDir: join(tmp.path, provider + "-scan"),
        }),
      ).rejects.toThrow("probe complete");
    } else {
      const schema = join(repo.path, "schema.json");
      await Bun.write(schema, '{"type":"object"}');
      const flags =
        name === concurrent ? ["--json"] : ["--output-schema", schema];
      if (name === mixed) {
        if (windows) {
          await mkdir(home, { recursive: true });
          await Bun.write(ambient, "# synthetic-credential-config");
          await Bun.write(
            login,
            JSON.stringify({ OPENAI_API_KEY: "synthetic-credential-login" }),
          );
        }
        // Supply the bearer only as an override, without an ambient copy.
        for (const [key, value] of Object.entries(settings))
          flags.push("--codex", `${key}=${inlineToml(value)}`);
      } else {
        const config = stringify(settings);
        if (name === custom) {
          await mkdir(home);
          await Bun.write(linkedConfig, config);
          await symlink(linkedConfig, ambient);
          await mkdir(dirname(managed), { recursive: true });
          await Bun.write(linkedManaged, config);
          await symlink(linkedManaged, managed);
        } else {
          await Bun.write(ambient, config);
          await Bun.write(managed, config);
        }
      }
      const cli = createCliTest(main);
      const status = await cli.runCli(
        ["validate", "Check decode", "--model", "gpt-5.4-mini", ...flags],
        dependencies({
          currentDirectory: repo.path,
          environment:
            name === custom
              ? { ...environment, GATEWAY_ID: header, CODEX_API_KEY: account }
              : environment,
          onCodex: (args, output, env, prompt) => {
            // Exercise the credential override independently of the default
            // validation shell's restrictive inheritance policy.
            if (name === custom)
              args = [
                ...args,
                "--config",
                'shell_environment_policy.inherit="all"',
                "--config",
                "shell_environment_policy.ignore_default_excludes=true",
              ];
            return runCodexSkillCommand(args, output, undefined, env, prompt);
          },
        }),
      );
      expect(status, cli.stderr.text() + cli.stdout.text()).toBe(0);
      expect(reply).toContain("READONLY");
    }
    const expected = scan
      ? [null, token, literal]
      : name === custom
        ? ["Bearer " + token, header, account]
        : ["Bearer " + token, null, null];
    expect(auth).toEqual([expected, expected]);
    expect(await Bun.file(profile).exists()).toBe(false);
    expect(reply).toContain("export const decode");
    expect(reply).not.toContain("LEAK");
    if (windows) {
      expect(reply).toContain("ELEVATED_OFFLINE");
      const match = reply.match(/ACTIVE (\d+) (\d+)/)!;
      intervals.push({ start: Number(match[1]), end: Number(match[2]) });
    }
    if (name === mixed && !windows) {
      // Staged validation credentials and the current session's profile are private.
      expect(reply).toContain("BLOCKED 0");
      expect(reply).toContain(`BLOCKED ${index}`);
      if (scan) {
        expect(reply).toContain(`BLOCKED ${files.indexOf(ambient)}`);
        expect(reply).toContain(`BLOCKED ${files.indexOf(linkedConfig)}`);
        if (linkedAuth)
          expect(reply).toContain(`BLOCKED ${files.indexOf(linkedAuth)}`);
      }
      expect(reply.match(/(?:READ|BLOCKED) \d+/g)).toHaveLength(files.length);
    } else if (windows) {
      // Require one complete, ordered result per path. A readable profile
      // can contain only an environment variable name and no literal key.
      const results = /PROBES (.*?) END/u.exec(reply)?.[1]?.split(",");
      expect(results).toEqual(
        files.map((_, i) =>
          expect.stringMatching(new RegExp(`^(EACCES|EPERM) ${i}$`, "u")),
        ),
      );
    } else expect(reply.match(/BLOCKED/g)).toHaveLength(files.length);
  }

  const pending = providers.map(launch);
  try {
    await Promise.all(pending);
    if (windows) {
      expect(intervals).toHaveLength(3);
      const overlap =
        Math.min(...intervals.map((i) => i.end)) -
        Math.max(...intervals.map((i) => i.start));
      expect(overlap).toBeGreaterThan(0);
    }
  } catch (error) {
    // Don't leave other native processes waiting for a failed launch.
    for (const stage of staged) stage.resolve({ profile: "", extra: [] });
    for (const probe of probed) probe.resolve();
    await Promise.allSettled(pending);
    throw error;
  }
}
