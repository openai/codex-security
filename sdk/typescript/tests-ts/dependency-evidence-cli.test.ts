import { parse as parseToml } from "smol-toml";
import { expect, test } from "bun:test";
import { readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { Writable } from "node:stream";
import { exploitabilityReportSchema } from "../src/exploitability/report/schema.js";
import {
  synthesisAnswer,
  checkReportSchema,
} from "./support/dependency-report-fixtures.js";
import { main, readSkillCommandOutput } from "../src/cli.js";
import { dependencies } from "./cli-fixtures.js";
import {
  answer,
  enabled,
  checkPackage,
  preparePackage,
  progressEvents,
  promptPacket,
} from "./support/dependency-cli-fixture.js";
import { createCliTest } from "./support/cli-run.js";
import { requestMetadata } from "./support/request-metadata.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";

async function* commandOutput(...events: object[]) {
  for (const event of events) yield JSON.stringify(event) + "\n";
}

test.each([
  "exploitability run finalize --json --full-output",
  "--json --full-output -- exploitability run finalize",
])("names the missing option in the nested command for %s", async (command) => {
  const { stdout, runCli } = createCliTest(main);
  const argv = command.split(" ");
  expect(await runCli(argv, dependencies({ environment: enabled }))).toBe(2);
  expect(JSON.parse(stdout.text())).toMatchObject({
    error: {
      code: "VALIDATION_ERROR",
      message: "Missing required option --state.",
    },
    meta: { command: "exploitability run finalize" },
  });
});

test("check rejects invalid analyzer options before launching an investigation", async () => {
  await using repo = await scopedTemporaryDirectory(
    "dependency-analyzer-options-",
  );
  preparePackage(repo.path);
  const config = join(repo.path, "project.json");
  let launches = 0;
  const deps = dependencies({
    currentDirectory: repo.path,
    environment: enabled,
    onCodex() {
      launches++;
      return 1;
    },
  });
  for (const [project, flags, problem] of [
    [{ analyzers: {} }, [], /at least 1|fewer than 1|at least one/i],
    [{ analyzers: { other: {} } }, [], /additional properties|unknown/i],
    [{ analyzers: { stacks: {} } }, [], /No analyzer has input/],
    [
      { analyzers: { repository: {} } },
      ["--analyzer-input", "stacks=unused"],
      /unknown or disabled/,
    ],
    [undefined, ["--sources", "  "], /sources/],
    [undefined, ["--sinks="], /sinks/],
    [
      undefined,
      ["--analyzer-input", "repository=unused"],
      /takes no input path/,
    ],
    [undefined, ["--analyzer-input", "stacks"], /NAME=PATH/],
    [
      undefined,
      ["--analyzer-input", "stacks=a", "--analyzer-input", "stacks=b"],
      /Duplicate --analyzer-input/,
    ],
    [
      undefined,
      ["--analyzer-input", "stacks=missing-capture"],
      /missing-capture|does not exist/,
    ],
  ] as const) {
    const { stdout, stderr, runCli } = createCliTest(main);
    if (project)
      await writeFile(config, JSON.stringify({ exploitability: project }));
    const code = await runCli(
      [
        "exploitability",
        "check",
        "CVE-2099-1000",
        ...(project ? ["--config", config] : []),
        ...flags,
      ],
      deps,
    );
    expect(code).not.toBe(0);
    expect(stderr.text() + stdout.text()).toMatch(problem);
  }
  expect(launches).toBe(0);
});

test.each([
  ["project", { model_provider: "openrouter" }, "--model is required"],
  ["selected profile", { model_provider: "openrouter" }, "--model is required"],
  [
    "profile provider",
    {
      model_provider: "gateway",
      model: "fixture-model",
      model_providers: { gateway: { base_url: "https://profile.invalid/" } },
    },
    "provider definitions in a selected profile",
  ],
  [
    "OpenAI gateway",
    { model_provider: "openai", openai_base_url: "https://profile.invalid/" },
    "custom OpenAI or ChatGPT endpoints",
  ],
] satisfies [string, object, string][])(
  "rejects invalid investigator settings from the %s",
  async (source, review, reason) => {
    await using repo = await scopedTemporaryDirectory("investigator-provider-");
    preparePackage(repo.path);
    const config = join(repo.path, "project.json");
    const codex =
      source === "project"
        ? review
        : {
            model_provider: "gateway",
            profile: "review",
            profiles: { review },
          };
    await writeFile(config, JSON.stringify({ codex }));
    await writeFile(
      join(repo.path, "config.toml"),
      '[model_providers.gateway]\nbase_url="https://ambient.invalid/"',
    );
    const { stdout, stderr, runCli } = createCliTest(main);
    const status = await runCli(
      [
        "exploitability",
        "check",
        "npm:sample",
        "--config",
        config,
        "--vuln-description",
        "Synthetic issue",
        "--json",
      ],
      dependencies({
        currentDirectory: repo.path,
        async onCodex() {
          throw new Error("Unexpected investigator launch");
        },
        environment: { CODEX_HOME: repo.path, ...enabled },
      }),
    );
    expect(status, stderr.text()).toBe(2);
    expect(JSON.parse(stdout.text())).toMatchObject({
      status: "blocked",
      reason: expect.stringContaining(reason),
    });
  },
);

test.each(["inline", "native"] as const)(
  "loads the %s profile and selects settings for each role",
  checkReviewed,
);

async function checkReviewed(source: "inline" | "native") {
  const blue = source === "native";
  await using repo = await scopedTemporaryDirectory("dependency-evidence-cli-");
  preparePackage(repo.path);
  const server = { command: "fixture-server", enabled_tools: ["read_build"] };
  const config = join(repo.path, "investigation.json");
  await using home = await scopedTemporaryDirectory("investigator-home-");
  if (source === "native") {
    await writeFile(
      join(home.path, "review.config.toml"),
      'model = "fixture-model"\n[model_providers.unused]\nexperimental_bearer_token = "synthetic-private-value"\n',
    );
  }
  await writeFile(
    config,
    JSON.stringify({
      codex: {
        profile: "review",
        ...(source === "inline" && {
          profiles: { review: { model: "fixture-model" } },
        }),
        agents: {
          max_concurrent_threads_per_session: 7,
          default_subagent_reasoning_effort: "xhigh",
        },
        mcp_servers: { builds: server, unused: { command: "unselected" } },
      },
      exploitability: {
        evidence_sources: [
          { server: "builds", instructions: "Look up the deployed build." },
        ],
      },
    }),
  );
  let reviewed = false;
  const { stdout, stderr, runCli } = createCliTest(main);
  const reportPath = join(repo.path, "report.json");
  const eventsPath = join(repo.path, "progress.jsonl");
  const status = await runCli(
    [
      "exploitability",
      "check",
      "npm:sample",
      "--config",
      config,
      "--codex",
      `model_provider="${blue ? "openai" : "openrouter"}"`,
      ...(blue ? ["--cyber-access-program", "daybreak_blue"] : []),
      "--codex",
      "features.multi_agent_v2.max_concurrent_threads_per_session=49",
      "--codex",
      'model_reasoning_effort="medium"',
      "--vuln-description",
      "A parser issue",
      ...(source === "inline"
        ? [
            "--sources",
            "handle",
            "--sources",
            "loadConfig",
            "--sinks",
            "decode",
          ]
        : []),
      "--json",
      "--report-file",
      reportPath,
      "--progress-events",
      eventsPath,
    ],
    dependencies({
      currentDirectory: repo.path,
      environment: {
        CODEX_HOME: home.path,
        ...enabled,
      },
      async onCodex(args, output, _environment, prompt) {
        expect(args.join(" ")).not.toContain("synthetic-private-value");
        expect(args).toContain(
          `model_provider="${blue ? "openai" : "openrouter"}"`,
        );
        expect(args).toContain('model="fixture-model"');
        expect(args[0]).toBe(output?.appServer ? "app-server" : "exec");
        if (blue) {
          if (output?.appServer)
            expect(output.appServer.cyberAccessProgram).toBe("daybreak_blue");
          else {
            expect(args).toContain("--cyber-access-program");
            expect(args[args.indexOf("--cyber-access-program") + 1]).toBe(
              "daybreak_blue",
            );
          }
          expect(
            parseToml(args.find((v) => v.startsWith("features="))!)["features"],
          ).toMatchObject({ api_key_cyber_access_programs: true });
        }
        expect(output?.command).toBe("exploitability");
        expect(requestMetadata(args)).toEqual(output?.requestMetadata);
        expect(output?.requestMetadata).toMatchObject({
          codex_security_surface: "cli",
          codex_security_command: "exploitability",
          codex_security_provider: blue ? "openai" : "openrouter",
        });
        const guidance = parseToml(
          args.find((v) => v.startsWith("developer_instructions="))!,
        )["developer_instructions"];
        expect(guidance).toContain("Never run `git grep`");
        expect(guidance).toContain("rg --no-config --threads 1");
        const text = (prompt ?? output?.appServer?.prompt)!;
        const synthesis = synthesisAnswer(text);
        if (synthesis) {
          expect(output?.readOnly).toBe(true);
          output!.stdout.write(JSON.stringify(synthesis));
          return 0;
        }
        const payload = promptPacket(text);
        if (source === "inline") {
          expect(payload.sources).toEqual([
            { function: "handle" },
            { function: "loadConfig" },
          ]);
          expect(payload.sinks).toEqual([{ function: "decode" }]);
        } else {
          expect(payload).not.toHaveProperty("sources");
          expect(payload).not.toHaveProperty("sinks");
        }
        const features = parseToml(
          args.find((v) => v.startsWith("features="))!,
        )["features"];
        expect(
          parseToml(args.find((v) => v.startsWith("model_reasoning_effort="))!)[
            "model_reasoning_effort"
          ],
        ).toBe(payload.claims ? "low" : "high");
        const bridge = output!.investigationServers![
          "dependency_investigation"
        ] as {
          url: string;
          bearer_token_env_var: string;
        };
        const secret = _environment![bridge.bearer_token_env_var]!;
        expect(secret).toBeTruthy();
        expect(args.join(" ")).not.toContain(secret);
        for (const token of [undefined, "incorrect", secret]) {
          const response = await fetch(bridge.url, {
            method: "POST",
            headers: {
              Accept: "application/json, text/event-stream",
              "Content-Type": "application/json",
              ...(token && { Authorization: "Bearer " + token }),
            },
            body: JSON.stringify({
              jsonrpc: "2.0",
              id: 1,
              method: "tools/list",
              params: {},
            }),
          });
          expect(response.status).toBe(token === secret ? 200 : 401);
          if (token === secret)
            expect(await response.text()).toContain('"tools"');
        }
        if (payload.claims) {
          reviewed = true;
          expect(Object.keys(output!.investigationServers!)).toEqual([
            "dependency_investigation",
          ]);
          expect(features).toMatchObject({
            apps: false,
            multi_agent_v2: false,
          });
          expect(
            output!.investigationServers!["dependency_investigation"],
          ).toMatchObject({ default_tools_approval_mode: "approve" });
        } else {
          const requests: { method?: string; params?: object }[] = [];
          await readSkillCommandOutput(
            commandOutput({
              id: 2,
              result: {
                thread: { id: "investigator", ephemeral: false },
                activePermissionProfile: { id: "dependency_investigation" },
                model: "fixture",
                modelProvider: "fixture",
                sandbox: {},
              },
            }),
            {
              ...output!.appServer!,
              linkedEvidence: undefined,
              cyberAccessProgram: blue
                ? output!.appServer!.cyberAccessProgram
                : "standard",
              input: new Writable({
                write(chunk, _encoding, done) {
                  requests.push(JSON.parse(chunk.toString()));
                  done();
                },
              }),
            },
          );
          expect(
            requests.find((r) => r.method === "turn/start")?.params,
          ).toMatchObject({
            cyberAccessProgram: blue ? "daybreakBlue" : "standard",
          });
          expect(output?.investigationServers).toEqual({
            builds: server,
            dependency_investigation: expect.objectContaining({
              required: true,
              default_tools_approval_mode: "approve",
            }),
          });
          expect(features).toMatchObject({ apps: false, multi_agent_v2: true });
          expect(
            parseToml(args.find((v) => v.startsWith("agents="))!)["agents"],
          ).toMatchObject({
            max_concurrent_threads_per_session: 49,
            default_subagent_reasoning_effort: "xhigh",
          });
          expect(args.join(" ")).not.toContain("read_build");
        }
        return answer(args, output, _environment, prompt);
      },
    }),
  );
  expect(status, stderr.text() + stdout.text()).toBe(0);
  expect(reviewed).toBe(true);
  const json = JSON.parse(stdout.text());
  expect(JSON.parse(await readFile(reportPath, "utf8"))).toEqual(json);
  if (source === "inline") await checkReportSchema(json);
  const report = exploitabilityReportSchema.parse(json);
  const events = await progressEvents(eventsPath);
  expect([...new Set(events.map((event) => event.type))]).toEqual([
    "stage",
    "report_ready",
    "finished",
  ]);
  expect(events.find((e) => e.type === "report_ready")).toMatchObject({
    path: reportPath,
    verdicts: { unknown: 1 },
  });
  expect(events.at(-1)).toMatchObject({
    type: "finished",
    outcome: "completed",
  });
  expect(stderr.text()).toContain(reportPath);
  expect(stderr.text()).not.toContain("\u001b");
  expect(report.subject).toEqual({
    kind: "package",
    ecosystem: "npm",
    name: "sample",
  });
  const vulnerability = report.vulnerabilities[0]!;
  expect(vulnerability).toMatchObject({
    kind: "hypothesis",
    description: "A parser issue",
    result: { verdict: "unknown", review: { status: "approved" } },
    analyses: [
      { analyzer: "repository", status: "complete" },
      { analyzer: "stacks", status: "skipped" },
    ],
  });
}

const outputFlags = {
  md: ["--format", "md"],
  html: ["--format", "html"],
  summary: [],
};
test.each(Object.keys(outputFlags) as (keyof typeof outputFlags)[])(
  "saves the report and prints the requested %s output",
  checkCoordinatorOutput,
);

async function checkCoordinatorOutput(format: keyof typeof outputFlags) {
  await using repo = await scopedTemporaryDirectory("dependency-output-");
  preparePackage(repo.path);
  // The suffix alone must not turn a canonical JSON report into HTML.
  const requestedPath = join(
    repo.path,
    format === "summary" ? "report.html" : "report." + format,
  );
  const { status, stdout, stderr } = await checkPackage(
    repo.path,
    [
      ...(format === "html" ? [] : ["--report-file", requestedPath]),
      ...outputFlags[format],
    ],
    { tty: format === "summary" },
  );
  expect(status, stderr + stdout).toBe(0);
  const reportPath =
    format === "html" ? stdout.split("\n").at(-1)! : requestedPath;
  if (format === "html") {
    expect(reportPath.startsWith(repo.path)).toBe(true);
    expect(reportPath).toMatch(/exploitability_report_\d{8}T\d{9}Z\.html$/u);
    const contents = await readFile(reportPath, "utf8");
    expect(contents).toStartWith("<!doctype html>");
    expect(contents).toContain("No candidate build.");
  } else if (format === "md") {
    const contents = await readFile(reportPath, "utf8");
    expect(contents).toStartWith("# ");
    expect(contents).toContain("No candidate build.");
    expect(stdout).toEndWith(reportPath);
  } else {
    const saved = JSON.parse(await readFile(reportPath, "utf8"));
    expect(saved.vulnerabilities[0]).toMatchObject({
      kind: "hypothesis",
      description: "Supplied condition",
      result: { review: { status: "approved" } },
    });
  }
  const summary = stdout;
  expect(summary).not.toContain("<!doctype html>");
  expect(summary).toContain("Runtime reachability is unresolved.");
}
