import { mkdir, readFile } from "node:fs/promises";
import { join } from "node:path";
import type { CodexOptions, TurnOptions } from "@openai/codex-sdk";
import { afterEach, expect, test, mock } from "bun:test";
import { parse as parseToml } from "smol-toml";
import {
  resolveCodexProfile,
  scanCyberAccessConfig,
  type JsonObject,
} from "../src/config.js";
import { TestClient, mockWorkbench } from "./support/api-client.js";
import type { ScanOptions } from "../src/index.js";
import {
  codexWithStream,
  failedEvents,
  preparedRuntime,
  scanRuntimeDependencies,
} from "./support/api-events.js";
import { createApiTestFixtures } from "./support/temporary-directories.js";

const fixtures = createApiTestFixtures();
afterEach(fixtures.cleanup);

const denied = "403: API key is not entitled to the requested Cyber program";
test.each([
  [true, false, false],
  [false, true, true],
  [false, null, false],
] as const)(
  "preserves root gate %s with profile override %s",
  (root, selected, expected) => {
    const gate = "api_key_cyber_access_programs";
    const config = scanCyberAccessConfig(
      {
        profile: "selected",
        features: { [gate]: root },
        profiles: { selected: { features: { [gate]: selected } } },
      },
      "daybreak_blue",
    );
    expect(config["features"]).toEqual({ [gate]: root });
    expect(resolveCodexProfile(config)["features"]).toEqual({
      [gate]: expected,
    });
  },
);

const cases: [ScanOptions["cyberAccessProgram"], JsonObject, JsonObject][] = [
  [undefined, {}, {}],
  [
    undefined,
    {
      daybreak: false,
      features: { cli_daybreak: true },
      profile: "selected",
      profiles: {
        selected: { daybreak: true, features: { cli_daybreak: false } },
      },
    },
    { daybreak: true, cli_daybreak: false },
  ],
  [
    "standard",
    { daybreak: true },
    { daybreak: true, api_key_cyber_access_programs: true },
  ],
  [
    "daybreak_blue",
    { features: { api_key_cyber_access_programs: false } },
    { api_key_cyber_access_programs: false },
  ],
  [
    "daybreak_red",
    {
      daybreak: false,
      features: { cli_daybreak: false, api_key_model_discovery: true },
      profile: "selected",
      profiles: {
        selected: {
          features: { cli_daybreak: true, api_key_model_discovery: false },
        },
      },
    },
    {
      daybreak: false,
      cli_daybreak: true,
      api_key_cyber_access_programs: true,
      api_key_model_discovery: false,
    },
  ],
];

test.each(cases)(
  "forwards %s and preserves API-key gates %j",
  async (program, overrides, expected) => {
    const root = await fixtures.temporaryDirectory();
    const repository = join(root, "repository");
    const codexHome = join(root, "codex-home");
    const scanDir = join(root, "scan");
    await mkdir(repository);
    await mkdir(codexHome);
    await mkdir(scanDir, { mode: 0o700 });
    const configPath = join(root, "runtime.toml");
    const environment = { OPENAI_API_KEY: "synthetic-api-key" };
    const runStreamed = mock(async (_input: string, _options: TurnOptions) => ({
      events: failedEvents(denied),
    }));
    let clientOptions!: CodexOptions;
    let recipe!: JsonObject;
    await using client = new TestClient(
      { codexOverrides: overrides },
      {
        ...scanRuntimeDependencies(codexHome, scanDir),
        environment,
        prepareRuntime: async () => ({
          ...preparedRuntime(codexHome),
          environment,
          configPath,
        }),
        runWorkbench: async (_options, args, input) => {
          if (args[0] === "register-cli-scan")
            recipe = JSON.parse(input!).recipe;
          return mockWorkbench(args, input);
        },
        createCodex: (options) => {
          clientOptions = options;
          return codexWithStream(runStreamed);
        },
      },
    );
    await expect(
      client.run(repository, { auth: "api-key", cyberAccessProgram: program }),
    ).rejects.toThrow(denied);
    expect(runStreamed.mock.lastCall![1].cyberAccessProgram).toBe(program);
    expect(recipe["cyberAccessProgram"]).toBe(program);
    expect(recipe["config"]).not.toHaveProperty("codex_security");
    expect(clientOptions.apiKey).toBe("synthetic-api-key");
    const config = parseToml(await readFile(configPath, "utf8"));
    expect(config["codex_security"]).toEqual(
      program === undefined ? undefined : { cyber_access_program: program },
    );
    for (const snapshot of [
      config,
      clientOptions.config!,
      recipe["config"] as JsonObject,
    ]) {
      expect(snapshot["daybreak"]).toBe(expected["daybreak"]);
      const features = snapshot["features"] as JsonObject;
      for (const key of [
        "cli_daybreak",
        "api_key_cyber_access_programs",
        "api_key_model_discovery",
      ])
        expect(features[key], key).toBe(expected[key]);
    }
  },
);
