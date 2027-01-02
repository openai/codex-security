import { afterEach, expect, mock, spyOn, test } from "bun:test";
import { readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { parse } from "smol-toml";
import { main, runCodexSkillCommand } from "../src/cli.js";
import { resolveSkillAuthentication } from "../src/skill-authentication.js";
import { dependencies } from "./cli-fixtures.js";
import { git } from "./git-fixture.js";
import { createCliTest } from "./support/cli-run.js";
import { answer, preparePackage } from "./support/dependency-cli-fixture.js";
import { readJson, writeJson } from "./support/json.js";
import { useTestDirectory } from "./support/temporary-directories.js";

const temporaryDirectory = useTestDirectory(afterEach, "validation-config-");

test("package lookup requires a commit even when no advisories match", async () => {
  const repo = await temporaryDirectory();
  git(repo, "init", "-q");
  const onCodex = mock(() => 1);
  using lookup = spyOn(globalThis, "fetch");
  for (const vulns of [[], [{ id: "CVE-2019-10744" }]]) {
    lookup.mockResolvedValue(Response.json({ vulns }));
    const cli = createCliTest(main);
    const status = await cli.runCli(
      ["validate", "--package", "npm:sample", "--json"],
      dependencies({ currentDirectory: repo, onCodex }),
    );
    expect(status).toBe(2);
    expect(JSON.parse(cli.stdout.text())).toMatchObject({
      status: "blocked",
      reason: expect.stringContaining("pinned Git checkout"),
    });
    expect(lookup).not.toHaveBeenCalled();
    expect(onCodex).not.toHaveBeenCalled();
  }
});

test.each(["project", "auto", "api-key"] as const)(
  "all roles use the initial project settings and %s auth selection",
  async (choice) => {
    const repo = await temporaryDirectory();
    const home = await temporaryDirectory();
    preparePackage(repo);
    const config = join(home, "project.json");
    await writeJson(config, {
      auth: "chatgpt",
      codex: { model: "initial-model" },
    });
    const environment = { CODEX_HOME: home, OPENAI_API_KEY: "synthetic-key" };
    const cli = createCliTest(main);
    const methods: string[] = [];
    const status = await cli.runCli(
      [
        "validate",
        "--package",
        "npm:sample",
        "Suspected issue",
        "--json",
        "-c",
        config,
        ...(choice === "project" ? [] : ["--auth", choice]),
      ],
      dependencies({
        currentDirectory: repo,
        environment,
        async onCodex(args, output, env, input) {
          expect(args).toContain('model="initial-model"');
          const resolved = resolveSkillAuthentication(
            { ...output!, auth: output!.auth! },
            environment,
            {},
          );
          methods.push(resolved.authentication.method);
          if (methods.length === 1)
            await writeJson(config, {
              auth: "api-key",
              codex: { model: "replacement-model" },
            });
          return answer(args, output, env, input);
        },
      }),
    );
    expect(status, cli.stdout.text() + cli.stderr.text()).toBe(0);
    expect(methods).toEqual(
      Array(4).fill(choice === "project" ? "stored_credentials" : "api_key"),
    );
  },
);

test.each([
  ["validate", "https://provider.invalid"],
  ["exploitability", "https://provider.invalid"],
  ["validate", "https://api.x.ai/v1"],
] as const)(
  "%s keeps provider credentials for %s out of child arguments",
  async (command, baseUrl) => {
    const repo = await temporaryDirectory();
    const home = await temporaryDirectory();
    preparePackage(repo);
    const input = join(home, "finding.json");
    const config = join(home, "project.json");
    const observed = join(home, "observed.json");
    await writeJson(input, { title: "Check the decoder" });
    await writeFile(
      join(home, "config.toml"),
      '[model_providers.ambient]\nexperimental_bearer_token="synthetic-ambient"',
    );
    const provider = {
      name: "Fixture",
      base_url: baseUrl,
      env_key: "FIXTURE_KEY",
      http_headers: { "X-Fixture": "synthetic-selected" },
    };
    await writeJson(config, {
      codex: {
        model: "fixture-model",
        model_provider: "fixture",
        model_providers: {
          fixture: provider,
          unused: { experimental_bearer_token: "synthetic-unused" },
        },
      },
    });
    const result = {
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
    };
    const script = `
      const fs = require("node:fs"), path = require("node:path");
      const file = path.join(process.env.CODEX_HOME, "config.toml");
      fs.writeFileSync(${JSON.stringify(observed)}, JSON.stringify({
        args: process.argv.slice(1), config: fs.readFileSync(file, "utf8")
      }));
      console.log(JSON.stringify({type:"item.completed",item:{id:"r",type:"agent_message",text:${JSON.stringify(JSON.stringify(result))}}}));
      console.log(JSON.stringify({type:"turn.completed"}));
    `;
    const cli = createCliTest(main);
    const status = await cli.runCli(
      [
        command,
        ...(command === "validate" ? [] : ["check"]),
        input,
        "--config",
        config,
        "--json",
      ],
      dependencies({
        currentDirectory: repo,
        environment: {
          CODEX_HOME: home,
          PATH: process.env["PATH"],
          FIXTURE_KEY: "synthetic-key",
          CODEX_SECURITY_STATE_DIR: join(home, "state"),
        },
        onCodex(args, output, env, prompt) {
          expect(output?.codexOverrides?.["model_providers"]).toEqual({
            fixture: provider,
          });
          expect(args.join(" ")).not.toContain("synthetic-");
          // The main process gets the full argv. The separate MCP list
          // preflight uses the command prefix and returns no inherited servers.
          return runCodexSkillCommand(
            ["-e", script, "--", ...args],
            output,
            {
              command: process.execPath,
              args: ["-e", 'console.log("[]")', "--"],
            },
            env,
            prompt,
          );
        },
      }),
    );
    expect(status, cli.stderr.text()).toBe(0);
    const child = await readJson<{ args: string[]; config: string }>(observed);
    const route = child.args.find((arg) => arg.startsWith("model_providers="));
    if (baseUrl === "https://api.x.ai/v1")
      expect(parse(route!)["model_providers"]).toEqual({
        fixture: {
          base_url: expect.stringMatching(/^http:\/\/127\.0\.0\.1:/u),
          env_http_headers: {
            "x-codex-security-adapter-token":
              "CODEX_SECURITY_XAI_ADAPTER_TOKEN",
          },
        },
      });
    else expect(route).toBeUndefined();
    expect(child.args.join(" ")).not.toContain("synthetic-");
    expect(parse(child.config)["model_providers"]).toEqual({
      fixture: provider,
    });
    expect(await readFile(join(home, "config.toml"), "utf8")).not.toContain(
      "synthetic-selected",
    );
  },
);
