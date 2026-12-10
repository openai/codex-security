import { mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { afterEach, expect, test } from "bun:test";
import { parse, stringify } from "smol-toml";
import { main } from "../src/cli.js";
import { resolveCodexProfile, type JsonObject } from "../src/config.js";
import { codexSecurityCredentialHome } from "../src/runtime.js";
import { dependencies } from "./cli-fixtures.js";
import { PLUGIN_ROOT } from "./plugin-root.js";
import { TestClient, mockWorkbench } from "./support/api-client.js";
import {
  completedCodex,
  preparedRuntime,
  scanRuntimeDependencies,
} from "./support/api-events.js";
import { createCliTest } from "./support/cli-run.js";
import { useTestPython } from "./support/python.js";
import { createApiTestFixtures } from "./support/temporary-directories.js";
import { writeSession } from "./support/usage-rollout.js";
import { workbenchCommand } from "./support/workbench-command.js";

const python = useTestPython();
const { temporaryDirectory, cleanup } = createApiTestFixtures();
afterEach(cleanup);

async function directories() {
  const root = await temporaryDirectory();
  const repository = join(root, "repo");
  const home = join(root, "profile-home");
  const scanDir = join(root, "scan");
  await mkdir(repository);
  await mkdir(home);
  await writeFile(join(repository, "source.py"), "value = 1\n");
  const environment = {
    PATH: process.env["PATH"],
    SystemRoot: process.env["SystemRoot"],
    TEMP: process.env["TEMP"],
    TMP: process.env["TMP"],
    CODEX_HOME: home,
    CODEX_SECURITY_STATE_DIR: join(root, "state"),
    OPENAI_API_KEY: "launch-key",
    CUSTOM_PROVIDER_KEY: "custom-key",
    AWS_BEARER_TOKEN_BEDROCK: "bedrock-key",
    AWS_REGION: "us-east-2",
  };
  const profilePath = join(home, "review.config.toml");
  const privateProfile = (recipe: JsonObject) => {
    const ref = recipe["providerProfile"] as JsonObject;
    expect(ref["home"]).toBe("managed");
    return join(
      codexSecurityCredentialHome(environment),
      ref["name"] + ".config.json",
    );
  };
  return {
    root,
    repository,
    home,
    scanDir,
    environment,
    profilePath,
    privateProfile,
  };
}

test("successful registration retains private clears when the client closes", async () => {
  const {
    root,
    repository,
    home,
    scanDir,
    environment,
    profilePath,
    privateProfile,
  } = await directories();
  await mkdir(scanDir, { mode: 0o700 });
  await writeFile(
    profilePath,
    'model="example"\nmodel_instructions_file="inherited.md"\n',
  );
  let saved!: string;
  {
    await using client = new TestClient(
      {
        pluginPath: PLUGIN_ROOT,
        codexOverrides: { profile: "review", model_instructions_file: null },
      },
      {
        environment,
        ...scanRuntimeDependencies(home, scanDir),
        createCodex: completedCodex(root),
        runWorkbench: async (_, args, input) => {
          if (args[0] === "register-cli-scan")
            saved = privateProfile(JSON.parse(input!).recipe);
          return mockWorkbench(args, input);
        },
      },
    );
    await client.run(repository);
  }
  expect(JSON.parse(await readFile(saved, "utf8"))).toEqual({
    model_instructions_file: null,
  });
});

type Mode = "standard" | "deep" | "leads";
const interrupted = "Stopped after scan registration";
type Launch = {
  config: JsonObject;
  providers: unknown;
  profile?: string;
  prompt: string;
};

// Use the real recipe producer, workbench and CLI replay. Stop at inference
// after recording the public settings and native provider file for the turn.
async function campaign(mode: Mode) {
  const dirs = await directories();
  const { root, repository, home, scanDir, environment } = dirs;
  const command = workbenchCommand(python()!, () => environment);
  let threads = 0;
  async function attempt(args: string[], overrides?: JsonObject) {
    const { runCli, stderr } = createCliTest(main);
    let launch!: Launch;
    const status = await runCli([...args, "--json"], {
      ...dependencies({ environment, currentDirectory: root }),
      runWorkbench: command,
      createSecurity: (config) =>
        new TestClient(
          overrides ? { ...config, codexOverrides: overrides } : config,
          {
            environment,
            prepareRuntime: async () => ({
              ...preparedRuntime(home),
              deepScanConfigPath: join(home, "deep.toml"),
            }),
            resolvePluginPython: async () => python()!,
            runWorkbench: async (_, args, input) => {
              // Leave the interrupted scan resumable.
              if (mode !== "standard" && args[0] === "fail-scan")
                throw new Error("Workbench disconnected");
              return command(args, input);
            },
            createCodex: async (options) => {
              const thread = (id: string, cwd?: string) => ({
                id,
                async runStreamed(prompt: string) {
                  const profile =
                    options.nativeProfile &&
                    join(
                      options.env!["CODEX_HOME"]!,
                      options.nativeProfile + ".config.toml",
                    );
                  const providers = profile
                    ? parse(await readFile(profile, "utf8"))["model_providers"]
                    : undefined;
                  launch ??= {
                    config: options.config as JsonObject,
                    providers,
                    profile,
                    prompt,
                  };
                  await writeSession(home, id, {}, { cwd });
                  return {
                    events: (async function* () {
                      yield { type: "thread.started" as const, thread_id: id };
                      throw new Error(interrupted);
                    })(),
                  };
                },
              });
              return {
                startThread: (options) =>
                  thread("recipe-" + ++threads, options?.workingDirectory),
                resumeThread: (id, options) =>
                  thread(id, options?.workingDirectory),
              };
            },
          },
        ),
    });
    return { status, stderr: stderr.text(), launch };
  }
  async function run(args: string[], overrides?: JsonObject) {
    const { status, stderr, launch } = await attempt(args, overrides);
    expect(status, stderr).toBe(2);
    expect(stderr).toContain(interrupted);
    expect(launch).toBeDefined();
    if (launch.profile)
      await expect(readFile(launch.profile)).rejects.toMatchObject({
        code: "ENOENT",
      });
    return launch;
  }
  async function start(overrides: JsonObject, extra: string[] = []) {
    const launch = await run(
      ["scan", repository, "--mode", mode, "--output-dir", scanDir, ...extra],
      overrides,
    );
    const scans = (await command(["list-scans", "--repository", repository]))[
      "scans"
    ] as { scanId: string }[];
    expect(scans).toHaveLength(1);
    const id = scans[0]!.scanId;
    const recipe = (await command(["get-scan-recipe", "--scan-id", id]))[
      "recipe"
    ] as JsonObject;
    return {
      id,
      recipe,
      launch,
      replay: (action: "rerun" | "resume") => run(["scans", action, id]),
    };
  }
  return { ...dirs, command, start, attempt };
}

test("lead scans retain their mode and SARIF report identity across registration and resume", async () => {
  const { root, repository, command, start, attempt } = await campaign("leads");
  const file = join(root, "results.sarif");
  const original = JSON.stringify({ version: "2.1.0", runs: [] });
  await writeFile(file, original);
  const { id, recipe, replay } = await start({}, ["--leads-file", file]);
  expect(recipe).toMatchObject({ mode: "leads", leadsFile: file });
  expect(recipe["leadsSha256"]).toMatch(/^[a-f0-9]{64}$/);
  const list = async (mode: Mode) =>
    (await command(["list-scans", "--repository", repository, "--mode", mode]))[
      "scans"
    ];
  expect(await list("leads")).toMatchObject([
    { scanId: id, mode: "leads", lifecycle: { mode: "leads" } },
  ]);
  expect(await list("standard")).toEqual([]);
  await writeFile(file, original + " ");
  const changed = await attempt(["scans", "resume", id]);
  expect(changed.status).toBe(2);
  expect(changed.stderr).toContain("original discovery mode and lead input");
  expect(changed.launch).toBeUndefined();
  await writeFile(file, original);
  const resumed = await replay("resume");
  expect(resumed.prompt).toMatch(/continue.*Standard scan/i);
  expect(resumed.prompt).not.toContain("references/leads.md");
  const same = await attempt(["scans", "rerun", id]);
  expect(same.stderr).toContain(interrupted);
  expect(same.stderr).not.toContain("lead input changed");
  await writeFile(file, original + "\n");
  const updated = await attempt(["scans", "rerun", id]);
  expect(updated.stderr).toContain(interrupted);
  expect(updated.stderr).toContain("lead input changed");
});

test("resume and rerun keep automatic dependency matching separate from SARIF input", async () => {
  const { repository, environment, start, attempt } = await campaign("leads");
  const state = environment.CODEX_SECURITY_STATE_DIR;
  await mkdir(state, { recursive: true });
  const db = join(state, "advisories.jsonl");
  await writeFile(join(repository, "requirements.txt"), "codec==1.2.0\n");
  await writeFile(
    db,
    JSON.stringify({
      id: "EXAMPLE",
      database_specific: { severity: "HIGH" },
      affected: [
        { package: { ecosystem: "PyPI", name: "codec" }, versions: ["1.2.0"] },
      ],
    }),
  );
  const { id, recipe, replay } = await start({});
  expect(recipe["leadsFile"]).toBeUndefined();
  expect(recipe["leadsSha256"]).toMatch(/^[a-f0-9]{64}$/);
  expect((await replay("resume")).prompt).toContain("references/leads.md");
  expect((await replay("rerun")).prompt).toContain("references/leads.md");
  await writeFile(db, "");
  const changed = await attempt(["scans", "resume", id]);
  expect(changed.stderr).toContain("original discovery mode and lead input");
  expect(changed.launch).toBeUndefined();
});

test("a rerun warns when a local advisory cache has appeared since launch", async () => {
  const { environment, start, attempt } = await campaign("leads");
  const { id } = await start({});
  await writeFile(
    join(environment.CODEX_SECURITY_STATE_DIR, "advisories.jsonl"),
    "",
  );
  const updated = await attempt(["scans", "rerun", id]);
  expect(updated.stderr).toContain(interrupted);
  expect(updated.stderr).toContain("lead input changed");
});

test("Leads lifecycle retains its mode after a lost cancellation reply", async () => {
  const { repository, home, scanDir, environment } = await directories();
  const command = workbenchCommand(python()!, () => environment);
  const controller = new AbortController();
  const observed: string[][] = [];
  await using client = TestClient.withDependencies({
    environment,
    prepareRuntime: async () => preparedRuntime(home),
    resolvePluginPython: async () => python()!,
    runWorkbench: async (_, args, input) => {
      const saved = await command(args, input);
      if (args[0] === "cancel-scan") throw new Error("Workbench disconnected");
      return saved;
    },
  });
  await expect(
    client.run(repository, {
      mode: "leads",
      outputDir: scanDir,
      signal: controller.signal,
      onScanRegistered: () => controller.abort(),
      onLifecycle: ({ mode, status }) => observed.push([mode, status]),
    }),
  ).rejects.toThrow();
  expect(observed).toEqual([
    ["leads", "running"],
    ["leads", "canceled"],
  ]);
});

test.each([
  ["openrouter", "standard"],
  ["gateway", "deep"],
] as const)(
  "replays explicit %s settings against a reloaded file on %s launches",
  async (provider, mode) => {
    const { profilePath, privateProfile, start, command } =
      await campaign(mode);
    const configure = (retries: number) =>
      writeFile(
        profilePath,
        stringify({
          model: "example",
          model_provider: provider,
          model_providers: {
            [provider]: {
              env_key: "OLD_ENV",
              request_max_retries: retries,
              base_url: "https://inherited.example/",
              auth: { command: "inherited-auth" },
            },
            agent: { name: "Old agent", wire_api: "responses" },
            secondary: { http_headers: { "X-Inherited": "old-header" } },
          },
        }),
      );
    await configure(4);
    const endpoint = "https://provider.example/custom";
    const credential = "private-header-value";
    const explicit = {
      name: "Custom provider",
      wire_api: "responses",
      env_key: "CUSTOM_PROVIDER_KEY",
      base_url: endpoint,
      http_headers: { "X-Secret": credential },
    };
    const secondary = {
      name: "New agent provider",
      wire_api: "responses",
      env_key: "SECONDARY_KEY",
    };
    const providers = {
      [provider]: { ...explicit, auth: null },
      agent: null,
      secondary: { ...secondary, http_headers: null },
    };
    const { recipe, id, launch, replay } = await start({
      profile: "review",
      model_provider: provider,
      model_providers: providers,
    });
    expect(launch.providers).toEqual({
      [provider]: { ...explicit, request_max_retries: 4 },
      secondary,
    });
    expect(recipe["config"]).toMatchObject({ profile: "review" });
    expect(recipe["config"]).not.toHaveProperty("model_providers");
    expect(JSON.parse(await readFile(privateProfile(recipe), "utf8"))).toEqual({
      model_providers: providers,
    });
    const publicData = JSON.stringify([
      recipe,
      await command(["get-scan", "--scan-id", id]),
    ]);
    for (const secret of [credential, endpoint, "custom-key", "OLD_ENV"])
      expect(publicData).not.toContain(secret);
    await configure(8);
    const expected = {
      [provider]: { ...explicit, request_max_retries: 8 },
      secondary,
    };
    expect((await replay("rerun")).providers).toEqual(expected);
    if (mode === "deep")
      expect((await replay("resume")).providers).toEqual(expected);
  },
);

test("deep rerun and resume preserve explicit clears as inherited settings change", async () => {
  const { profilePath, start, privateProfile } = await campaign("deep");
  const keys = [
    "model_catalog_json",
    "model_instructions_file",
    "experimental_compact_prompt_file",
  ];
  const configure = (model: string) =>
    writeFile(
      profilePath,
      stringify({
        model,
        ...Object.fromEntries(keys.map((key) => [key, model + ".txt"])),
        analytics: { enabled: true },
        agents: {
          reviewer: { description: model, config_file: "inherited.toml" },
        },
        model_providers: {
          agent: { name: "Inherited", wire_api: "responses" },
        },
      }),
    );
  const clears = {
    ...Object.fromEntries(keys.map((key) => [key, null])),
    model_providers: null,
    analytics: null,
    agents: { reviewer: { config_file: null } },
  };
  await configure("original");
  const { recipe, launch, replay } = await start({
    profile: "review",
    ...clears,
  });
  expect(JSON.parse(await readFile(privateProfile(recipe), "utf8"))).toEqual(
    clears,
  );
  const check = (turn: Launch, model: string) => {
    expect(turn.providers).toBeUndefined();
    expect(turn.config["model"]).toBe(model);
    for (const key of [...keys, "analytics", "agents.reviewer.config_file"])
      expect(turn.config).not.toHaveProperty(key);
  };
  check(launch, "original");
  await configure("updated");
  check(await replay("rerun"), "updated");
  check(await replay("resume"), "updated");
});

test.each([
  ["standard", "review"],
  ["deep", "分析"],
] as const)(
  "replays effective inline settings and model file origins from a %s %s recipe",
  async (mode, profile) => {
    const { root, scanDir, environment, start, command } = await campaign(mode);
    const aws = {
      "amazon-bedrock": { aws: { region: "us-east-2", profile: "selected" } },
    };
    const selected = {
      model: "selected",
      model_provider: "amazon-bedrock",
      model_reasoning_effort: "high",
      features: { goals: false },
    };
    const files = {
      model_catalog_json: join(root, "catalog.json"),
      model_instructions_file: join(scanDir, "instructions.md"),
      experimental_compact_prompt_file: join(root, "compact.md"),
    };
    const unused = { model_instructions_file: "unused.txt" };
    const promptPath = join(root, "prompt.md");
    const prompt = "Review the findings.\n".repeat(15_000);
    await writeFile(promptPath, prompt);
    const { recipe, id, launch } = await start(
      {
        model: "ambient",
        model_provider: "openai",
        model_reasoning_effort: "low",
        model_providers: {
          "amazon-bedrock": {
            aws: { region: "us-west-2", profile: "ambient" },
          },
        },
        model_catalog_json: "../catalog.json",
        profile,
        profiles: {
          unused,
          [profile]: {
            ...selected,
            model_providers: aws,
            model_instructions_file: "instructions.md",
            experimental_compact_prompt_file:
              files.experimental_compact_prompt_file,
          },
        },
      },
      ["--post-scan-prompt-file", promptPath],
    );
    expect(launch.config).toMatchObject(selected);
    expect(recipe["config"]).toMatchObject({
      ...files,
      model_providers: aws,
      profiles: { unused },
    });
    expect(recipe["postScanPrompt"]).toBe(prompt);
    for (const secret of ["launch-key", "bedrock-key", promptPath])
      expect(JSON.stringify(recipe)).not.toContain(secret);
    await rm(promptPath);
    let replayedPrompt: string | undefined;
    let config: JsonObject | undefined;
    const { stderr, runCli } = createCliTest(main);
    const status = await runCli(
      ["scans", "rerun", id, "--json"],
      dependencies({
        environment,
        currentDirectory: root,
        onWorkbench: command,
        onConfig: ({ codexOverrides }) => {
          config = resolveCodexProfile(codexOverrides!);
        },
        onTurn: (_, options) => {
          replayedPrompt = options.postScanPrompt;
        },
      }),
    );
    expect(status, stderr.text()).toBe(0);
    expect(config).toMatchObject({
      ...selected,
      model_providers: aws,
      ...files,
    });
    expect(replayedPrompt).toBe(prompt);
  },
);
