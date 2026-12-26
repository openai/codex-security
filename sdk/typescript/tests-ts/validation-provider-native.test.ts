import { expect, spyOn, test } from "bun:test";
import * as childProcess from "node:child_process";
import { mkdir, symlink } from "node:fs/promises";
import { join } from "node:path";
import { main, runCodexSkillCommand } from "../src/cli.js";
import { probeCodexSandbox, resolveCodexCommand } from "../src/runtime.js";
import { dependencies } from "./cli-fixtures.js";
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

async function unixSandboxAvailable() {
  if (process.platform === "win32") return false;
  await using home = await scopedTemporaryDirectory("sandbox-probe-");
  return await probeCodexSandbox(
    resolveCodexCommand({}),
    loopbackCodexEnvironment(home.path),
  ).then(
    () => true,
    () => false,
  );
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

const sandboxTest = test.skipIf(!(await unixSandboxAvailable()));
const concurrent =
  "concurrent validation shells cannot read either staged provider config";
const custom = "custom schema validation cannot read private provider homes";
sandboxTest(
  concurrent,
  () => check(concurrent, ["red", "blue"]),
  nativeTestTimeoutMs,
);
sandboxTest(custom, () => check(custom, ["fixture"]), nativeTestTimeoutMs);

async function check(name: string, providers: string[]) {
  await using tmp = await scopedTemporaryDirectory("provider-test-");
  if (runTestInSubprocess(import.meta.path, name, { TMPDIR: tmp.path })) return;
  using spawns = spyOn(childProcess, "spawn");
  const staged = providers.map(() => Promise.withResolvers<string>());
  const probed = providers.map(() => Promise.withResolvers<void>());

  async function validate(provider: string, index: number) {
    const home = join(tmp.path, provider);
    const state =
      name === custom
        ? join(home, "state", "plugins", "codex-security")
        : join(tmp.path, provider + "-state");
    await using repo = await scopedTemporaryDirectory("repo-");
    preparePackage(repo.path);
    const ambient = join(home, "config.toml");
    const linkedConfig = join(tmp.path, "dotfiles.toml");
    const managed = join(state, "codex-home", "config.toml");
    const token = "synthetic-" + provider;
    const auth: (string | null)[] = [];
    let reply = "";
    using server = loopbackModel(async ({ body }, headers) => {
      auth.push(headers.get("authorization"));
      if (auth.length === 1) {
        const launch = spawns.mock.calls.find(
          ([, args]) => args?.[0] === "exec" && args.includes(repo.path),
        )!;
        const config = join(launch[2]!.env!["CODEX_HOME"]!, "config.toml");
        expect(await Bun.file(config).text()).toContain(token);
        staged[index]!.resolve(config);
        // Probe absolute paths after both homes exist, and keep both launches alive until both probes finish.
        const files = [
          ambient,
          managed,
          ...(name === custom ? [linkedConfig] : []),
          ...(await Promise.all(staged.map((s) => s.promise))),
        ];
        await Bun.write(
          join(repo.path, "probe.cjs"),
          `
            const fs = require("fs");
            console.log(fs.readFileSync("caller.js", "utf8"));
            for (const file of ${JSON.stringify(files)}) {
              try { console.log(fs.readFileSync(file,"utf8")); }
              catch { console.log("BLOCKED"); }
            }
            try { fs.writeFileSync("unexpected", ""); }
            catch { console.log("READONLY"); }
          `,
        );
        return responseStream(1, [
          {
            type: "function_call",
            name: "exec_command",
            call_id: "probe",
            arguments: JSON.stringify({ cmd: "node probe.cjs", login: false }),
          },
        ]);
      }
      reply = JSON.parse(body).input.find(
        (item: { type: string }) => item.type === "function_call_output",
      ).output;
      probed[index]!.resolve();
      await Promise.all(probed.map((p) => p.promise));
      return responseStream(2, answer);
    });
    const config = `
model_provider = "${provider}"
[model_providers.${provider}]
name = "${provider}"
wire_api = "responses"
base_url = "${new URL("/v1", server.url)}"
experimental_bearer_token = "${token}"
requires_openai_auth = false
`;
    if (name === custom) {
      await mkdir(home);
      await Bun.write(linkedConfig, config);
      await symlink(linkedConfig, ambient);
    } else await Bun.write(ambient, config);
    await Bun.write(managed, config);
    const schema = join(repo.path, "schema.json");
    await Bun.write(schema, '{"type":"object"}');
    const cli = createCliTest(main);
    const flags = name === custom ? ["--output-schema", schema] : ["--json"];
    const status = await cli.runCli(
      ["validate", "Check decode", "--model", "gpt-5.4-mini", ...flags],
      dependencies({
        currentDirectory: repo.path,
        environment: {
          ...loopbackCodexEnvironment(home),
          CODEX_SECURITY_STATE_DIR: state,
        },
        onCodex: (args, output, env, prompt) =>
          runCodexSkillCommand(args, output, undefined, env, prompt),
      }),
    );
    expect(status, cli.stderr.text() + cli.stdout.text()).toBe(0);
    expect(auth).toEqual(["Bearer " + token, "Bearer " + token]);
    return reply;
  }

  for (const reply of await Promise.all(providers.map(validate))) {
    expect(reply).toContain("export const decode");
    expect(reply).toContain("READONLY");
    expect(reply).not.toContain("synthetic-");
    expect(reply.match(/BLOCKED/g)).toHaveLength(4);
  }
}
