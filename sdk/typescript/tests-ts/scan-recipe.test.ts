import { Database } from "bun:sqlite";
import { existsSync } from "node:fs";
import {
  mkdir,
  readdir,
  realpath,
  readFile,
  rename,
  rm,
  symlink,
  writeFile,
} from "node:fs/promises";
import { dirname, join } from "node:path";
import { gzipSync } from "node:zlib";
import { afterEach, expect, test } from "bun:test";
import { parse, stringify } from "smol-toml";
import { main } from "../src/cli.js";
import { resolveCodexProfile, type JsonObject } from "../src/config.js";
import type { LeadRequest } from "../src/dependency-leads.js";
import { codexSecurityCredentialHome, pluginMetadata } from "../src/runtime.js";
import { isWithin } from "../src/trusted-executable.js";
import { workbenchArgs } from "../src/workbench-arguments.js";
import { dependencies } from "./cli-fixtures.js";
import { initGitFixture } from "./git-fixture.js";
import { PLUGIN_ROOT } from "./plugin-root.js";
import { TestClient, mockWorkbench } from "./support/api-client.js";
import {
  codexWithStream,
  completedCodex,
  completedEvents,
  completedTurn,
  preparedRuntime,
  scanRuntimeDependencies,
} from "./support/api-events.js";
import { createCliTest } from "./support/cli-run.js";
import { readJson, writeJson } from "./support/json.js";
import {
  exampleLeadFinding,
  osvArchive,
  toolServer,
} from "./support/lead-tools.js";
import { semgrepSarif } from "./support/semgrep-import-fixtures.js";
import { nodeCommand, runCommand, writeSource } from "./support/shell.js";
import { useTestDirectory } from "./support/temporary-directories.js";
import { buildNodeModule } from "./support/test-subprocess.js";
import {
  legacyUsageRecord,
  writeSession,
  writeSessionEvents,
} from "./support/usage-rollout.js";
import { workbenchCommand } from "./support/workbench-command.js";

const temporaryDirectory = useTestDirectory(afterEach);

async function directories() {
  const root = await temporaryDirectory();
  const repository = join(root, "repo");
  const home = join(root, "profile-home");
  const scanDir = join(root, "scan");
  await mkdir(repository);
  await mkdir(home);
  await writeFile(join(repository, "source.ts"), "const value = 1;\n");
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

async function savedRecipe(fields: JsonObject) {
  const { root, repository, scanDir, environment } = await directories();
  await mkdir(scanDir, { mode: 0o700 });
  const workbench = workbenchCommand(environment);
  const saved = await workbench(
    workbenchArgs("register-cli-scan", {
      repository,
      scanDir,
      recipeJson: JSON.stringify({
        repository,
        mode: "standard",
        target: { kind: "repository", paths: [] },
        config: {},
        ...fields,
      }),
    }),
  );
  return { root, environment, workbench, scanId: saved["scanId"] as string };
}

test("Node rerun reads saved recipes and reports unavailable ones", async () => {
  const { root, environment, scanId } = await savedRecipe({
    requiresScanPrompt: true,
  });
  const cli = await buildNodeModule("src/cli.ts");
  const node = nodeCommand().command;
  const rerun = () =>
    runCommand(node, [cli, "scans", "rerun", scanId.slice(0, 8), "--json"], {
      cwd: root,
      timeout: 30_000,
      env: { ...environment, PATH: "" },
    });
  const replay = await rerun();
  expect(replay.status, replay.stderr).toBe(2);
  expect(replay.stderr).toContain("Supply --scan-prompt-file");

  const db = new Database(
    join(environment.CODEX_SECURITY_STATE_DIR, "workbench.sqlite3"),
  );
  try {
    db.query("UPDATE scans SET recipe_json = NULL WHERE id = ?").run(scanId);
  } finally {
    db.close();
  }
  const missing = await rerun();
  expect(missing.status, missing.stderr).toBe(2);
  expect(missing.stderr).toContain(
    "This scan does not have a saved launch recipe.",
  );
  expect(missing.stderr).not.toMatch(
    /ExperimentalWarning|node:sqlite|helpers\.mjs/u,
  );
});

test.skipIf(process.platform !== "linux" || !existsSync("/usr/bin/flock"))(
  "Node raises a saved budget without discovering any executables",
  async () => {
    const { root, environment, workbench, scanId } = await savedRecipe({
      maxCostUsd: 1,
    });
    const runtime = await buildNodeModule("src/runtime.ts");
    const script = `
      const [runtime, pluginRoot, ...args] = process.argv.slice(1);
      const { runWorkbench } = await import(runtime);
      const options = { pluginRoot, environment: process.env };
      console.log(JSON.stringify(await runWorkbench(options, args)));
    `;
    const result = await runCommand(
      nodeCommand().command,
      [
        "--input-type=module",
        "-e",
        script,
        runtime,
        PLUGIN_ROOT,
        ...workbenchArgs("set-scan-cost-limit", { scanId, maxCostUsd: 2.5 }),
      ],
      {
        cwd: root,
        timeout: 30_000,
        env: { ...environment, PATH: "" },
      },
    );
    expect(result.status, result.stderr).toBe(0);
    expect(JSON.parse(result.stdout)).toEqual({ scanId, maxCostUsd: 2.5 });
    const loaded = await workbench(["get-scan-recipe", "--scan-id", scanId]);
    expect(loaded["recipe"]).toMatchObject({ maxCostUsd: 2.5 });
  },
);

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

type Mode = "standard" | "deep";
const interrupted = "Stopped after scan registration";
type Launch = {
  threadId: string;
  config: JsonObject;
  providers: unknown;
  profile?: string;
  prompt: string;
  leads?: {
    review: string;
    reports: Awaited<ReturnType<typeof readReports>>;
  };
};

async function readReports(directory: string, overrides: readonly string[]) {
  const permissions = overrides.find((entry) =>
    entry.startsWith("permissions.codex_security_scan.filesystem="),
  )!;
  expect(parse(permissions)).toMatchObject({
    permissions: {
      codex_security_scan: { filesystem: { [directory]: { ".": "read" } } },
    },
  });
  const names = await readdir(directory);
  for (const name of names) expect(name).toMatch(/^report(?:-\d+)?\.sarif$/);
  const read = (name: string) => readFile(join(directory, name), "utf8");
  const files = await Promise.all(names.sort().map(read));
  return files.map((text) => JSON.parse(text));
}

const sitePackages = ".venv/lib/python3.12/site-packages";
const codecSource = `${sitePackages}/codec/__init__.py`;
const codecMetadata = `${sitePackages}/codec-1.2.0.dist-info/METADATA`;
const codecFiles = {
  ".gitignore": ".venv/\n",
  [codecMetadata]: "Metadata-Version: 2.1\nName: codec\nVersion: 1.2.0\n\n",
  [codecSource]: "value = 1\n",
};
const cve = "CVE-2099-1234";
const codecAdvisory = {
  id: "GHSA-example",
  aliases: [cve],
  database_specific: { severity: "HIGH" },
  affected: [
    { package: { ecosystem: "PyPI", name: "codec" }, versions: ["1.2.0"] },
  ],
};

// Index the synthetic rollout so the workbench can measure an actual budget.
async function recordTurnUsage(home: string, id: string, cwd: string) {
  const timestamp = new Date().toISOString();
  const event = {
    timestamp,
    ...legacyUsageRecord({ ...completedTurn().usage, total_tokens: 13 }),
  };
  const rollout = await writeSessionEvents(home, id, [event], {
    cwd,
    timestamp,
  });
  using db = new Database(join(home, "state_5.sqlite"), { create: true });
  db.run(
    "CREATE TABLE IF NOT EXISTS threads (id, rollout_path, cwd, created_at)",
  );
  db.run(
    "CREATE TABLE IF NOT EXISTS thread_spawn_edges (parent_thread_id, child_thread_id)",
  );
  db.query("INSERT INTO threads VALUES (?, ?, ?, unixepoch(?))").run(
    id,
    rollout,
    cwd,
    timestamp,
  );
}

async function prepareDependencies(
  call: NonNullable<ReturnType<typeof toolServer>>,
  scanDir: string,
  source: string,
  prefix: string,
) {
  const dirs = (await readdir(scanDir)).filter((name) =>
    name.startsWith("dependency-leads-"),
  );
  expect(dirs).toHaveLength(1);
  const path = join(scanDir, dirs[0]!, "matches.json");
  const match = {
    ecosystem: "PyPI",
    name: "codec",
    version: "1.2.0",
    locations: [prefix + codecMetadata],
  };
  expect(await readJson(path)).toEqual([{ ...match, source: null }]);
  if (existsSync(source))
    await writeJson(path, [{ ...match, source: prefix + codecSource }]);
  expect(await call("check_sources")).toBe(true);
}

// Use the real recipe producer, workbench and CLI replay. Stop at inference
// after recording the public settings and native provider file for the turn.
async function campaign(
  mode: Mode,
  resumable = mode !== "standard",
  requestLeadData?: LeadRequest,
  now?: () => number,
) {
  const dirs = await directories();
  const { root, repository, home, scanDir, environment } = dirs;
  const command = workbenchCommand(environment);
  let threads = 0;
  async function attempt(
    args: string[],
    {
      overrides,
      inventoryFailure,
    }: {
      overrides?: JsonObject;
      inventoryFailure?: (id: string) => ReturnType<typeof completedEvents>;
    } = {},
  ) {
    const { runCli, stdout, stderr } = createCliTest(main);
    let launch!: Launch;
    const sourceFlag = args.indexOf("--dependency-source");
    const sourceRoot = sourceFlag < 0 ? repository : args[sourceFlag + 1]!;
    const prefix = sourceFlag < 0 ? "" : "__dependency_sources__/1/";
    const source = join(sourceRoot, codecSource);
    let inventory: { id: string; cwd: string } | undefined;
    let failedUsage: unknown;
    let reviewDirectory: string | undefined;
    const submitted = Promise.withResolvers<void>();
    const createCodex: ConstructorParameters<
      typeof TestClient
    >[1]["createCodex"] = async (options) => {
      const overrides = options.configOverrides ?? [];
      const investigation = toolServer(overrides);
      const index = options.env?.["CODEX_SECURITY_LEAD_INDEX"];
      const thread = (id: string, cwd: string) => ({
        id,
        async runStreamed(prompt: string) {
          if (investigation) {
            expect(overrides).toContain(
              `features.multi_agent_v2.max_concurrent_threads_per_session=${index ? 2 : 1}`,
            );
            expect(options.env?.["CODEX_SECURITY_SCAN_DIR"]).toBe(cwd);
            if (!index) {
              inventory = { id, cwd };
              if (inventoryFailure) return { events: inventoryFailure(id) };
              await recordTurnUsage(home, id, cwd);
              await prepareDependencies(investigation, cwd, source, prefix);
              return { events: completedEvents(id) };
            }
            reviewDirectory = dirname(index);
            try {
              expect(inventory).toEqual({ id, cwd });
              expect(isWithin(cwd, index)).toBe(false);
              launch.leads = {
                review: prompt,
                reports: await readReports(index, overrides),
              };
              expect(
                await investigation("submit_lead_findings", {
                  findings: [],
                }),
              ).toBe(true);
              submitted.resolve();
            } catch (error) {
              submitted.reject(error);
            }
            return { events: completedEvents(id) };
          }
          expect(index).toBeUndefined();
          expect(id).not.toBe(inventory?.id);
          expect(cwd).not.toBe(inventory?.cwd);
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
            threadId: id,
            config: options.config as JsonObject,
            providers,
            profile,
            prompt,
          };
          await writeSession(home, id, {}, { cwd });
          return {
            events: (async function* () {
              yield { type: "thread.started" as const, thread_id: id };
              if (inventory && isWithin(sourceRoot, await realpath(source))) {
                await writeJson(join(cwd, "scan-manifest.json"), {
                  scan: {
                    threatModel: { summary: "Test boundary in the decoder" },
                    reviewState: { privateNote: "Standard-only review notes" },
                  },
                });
                await submitted.promise;
              }
              throw new Error(interrupted);
            })(),
          };
        },
      });
      return {
        startThread: (options) =>
          thread("recipe-" + ++threads, options!.workingDirectory!),
        resumeThread: (id, options) => thread(id, options!.workingDirectory!),
      };
    };

    const status = await runCli([...args, "--json"], {
      ...dependencies({ environment, currentDirectory: root }),
      runWorkbench: command,
      createSecurity: (config) =>
        new TestClient(
          overrides ? { ...config, codexOverrides: overrides } : config,
          {
            environment,
            requestLeadData,
            now,
            prepareRuntime: async () => ({
              ...preparedRuntime(home),
              deepScanConfigPath: join(home, "deep.toml"),
            }),
            runWorkbench: async (options, args, input) => {
              if (
                sourceRoot !== repository &&
                (args[0] === "register-cli-scan" ||
                  args[0] === "get-cli-scan-resume")
              )
                expect(options.protectedRoot).toContain(sourceRoot);
              // Leave the interrupted scan resumable.
              if (resumable && launch && args[0] === "fail-scan")
                throw new Error("Workbench disconnected");
              const result = await command(args, input);
              if (args[0] === "fail-scan")
                failedUsage = (result["scan"] as JsonObject)["usage"];
              return result;
            },
            createCodex,
          },
        ),
    });
    if (inventory) expect(existsSync(inventory.cwd)).toBe(false);
    if (reviewDirectory) expect(existsSync(reviewDirectory)).toBe(false);
    return {
      status,
      stdout: stdout.text(),
      stderr: stderr.text(),
      launch,
      failedUsage,
    };
  }
  async function run(args: string[], overrides?: JsonObject) {
    const { status, stderr, launch } = await attempt(args, { overrides });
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

function mixedSarif() {
  const run = semgrepSarif().runs[0]!;
  const result = run.results[0]!;
  const active = [
    { ...result, kind: "review", suppressions: [{ status: "underReview" }] },
    { ...result, suppressions: [{ status: "rejected" }] },
  ];
  const inactive = [
    { ...result, suppressions: [{ status: "accepted" }] },
    { ...result, kind: "pass", suppressions: [] },
  ];
  const document = JSON.stringify({
    version: "2.1.0",
    runs: [
      { ...run, results: [...active, result] },
      { ...run, results: inactive },
    ],
  });
  const filtered = {
    version: "2.1.0",
    runs: [
      { ...run, results: active },
      { ...run, results: [] },
    ],
  };
  return { document, filtered };
}

function dependencyAlert(scan: Launch) {
  const { results } = scan
    .leads!.reports.flatMap((report) => report.runs)
    .find((run) => run.tool.driver.name === "OSV");
  expect(results).toHaveLength(1);
  return results[0].properties;
}

test("SARIF alone runs one reviewer, saves only cited findings and charges one session", async () => {
  const { root, repository, home, scanDir, environment } = await directories();
  const workbench = workbenchCommand(environment);
  const file = join(root, "alerts.sarif");
  await writeFile(file, mixedSarif().document);
  const finding = await exampleLeadFinding();
  writeSource(
    repository,
    "src/extract.py",
    "\n".repeat(40) + finding.codeEvidence[0]!.code + "\n".repeat(4),
  );
  const ruleId = "example.synthetic-rule";
  const runtime = preparedRuntime(home);
  runtime.plugin.version = (await pluginMetadata(PLUGIN_ROOT)).version;
  let turns = 0;
  await using client = TestClient.withDependencies({
    environment,
    prepareRuntime: async () => runtime,
    runWorkbench: (_, args, input) => workbench(args, input),
    createCodex: ({ env, configOverrides }) =>
      codexWithStream(async (prompt: string) => {
        turns++;
        expect(env!["CODEX_SECURITY_LEAD_INDEX"]).toBeDefined();
        expect(env!["CODEX_SECURITY_SCAN_DIR"]).toBe(scanDir);
        expect(prompt).toContain("Inspect the upload endpoint.");
        expect(configOverrides).toContain(
          "features.multi_agent_v2.max_concurrent_threads_per_session=1",
        );
        const call = toolServer(configOverrides!)!;
        expect(
          await call("submit_lead_findings", {
            findings: [
              { report: "report.sarif", run: 0, result: 0, ruleId, finding },
            ],
          }),
        ).toBe(true);
        await recordTurnUsage(home, "reviewer", scanDir);
        return { events: completedEvents("reviewer") };
      }),
  });
  const result = await client.run(repository, {
    outputDir: scanDir,
    leadSources: [file],
    scanPrompt: "Inspect the upload endpoint.",
    maxCostUsd: 1,
  });
  expect(turns).toBe(1);
  expect(result.threadId).toBe("reviewer");
  expect(result.cost).toMatchObject({ inputTokens: 10, outputTokens: 3 });
  const { scan } = await workbench([
    "get-scan",
    "--scan-id",
    result.manifest.scan.id,
  ]);
  expect((scan as JsonObject)["usage"]).toMatchObject({
    coverage: "complete",
    threadCount: 1,
    inputTokens: 10,
    outputTokens: 3,
  });
  expect(result.manifest.scan).not.toHaveProperty("threatModel");
  expect(result.manifest.scan["extensions"]).toMatchObject({
    leadReview: { status: "completed" },
  });
  expect(result.findings.findings).toMatchObject([
    { title: finding["title"], provenance: { lead: { ruleId } } },
  ]);
});

test("a failed inventory stream retains completed usage without a local rollout", async () => {
  const { repository, attempt } = await campaign("standard", false, async () =>
    osvArchive(codecAdvisory),
  );
  initGitFixture(repository, codecFiles);
  const result = await attempt(["scan", repository, "--include-dependencies"], {
    async *inventoryFailure(id) {
      yield* completedEvents(id);
      throw new Error("inventory cleanup failed");
    },
  });
  expect(result.stderr).toContain("inventory cleanup failed");
  expect(result.failedUsage).toMatchObject({
    inputTokens: 10,
    outputTokens: 3,
  });
});

test("mixed leads share an inventory and review session separate from Standard, including on resume", async () => {
  const osvURL =
    "https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip";
  const requests: string[] = [];
  let osvUnavailable = false;
  let score = 0.1;
  let clock = Date.UTC(2026, 0, 1);
  const { root, repository, start, attempt } = await campaign(
    "standard",
    true,
    async (url, init) => {
      requests.push(url);
      expect(init.body).toBeUndefined();
      if (url === osvURL) {
        clock += 120_000;
        if (osvUnavailable) return new Response(null, { status: 403 });
        return osvArchive(codecAdvisory);
      }
      const date = /epss_scores-(\d{4}-\d{2}-\d{2})/.exec(url)![1]!;
      return new Response(
        gzipSync(
          `#score_date:${date}\ncve,epss,percentile\n${cve},${score},0.99`,
        ),
      );
    },
    () => clock,
  );
  initGitFixture(repository, codecFiles);

  const file = join(root, "alerts.sarif");
  const { document, filtered } = mixedSarif();
  await writeFile(file, document);
  const project = join(root, "project.json");
  await writeJson(project, { scan: { inputs: ["dependencies"] } });
  const flags = [
    "-c",
    project,
    "--leads",
    file,
    "--leads",
    file,
    "--dependency-workers=2",
    "--max-time=6",
  ];
  const preview = await attempt(["scan", repository, ...flags, "--dry-run"]);
  expect(preview.status, preview.stderr).toBe(0);
  expect(JSON.parse(preview.stdout).leadSources).toMatchObject([
    { source: "dependencies" },
    { alerts: 2 },
  ]);
  expect(requests).toHaveLength(0);

  const { id, launch, recipe, replay } = await start({}, flags);
  const deadline = new Date(clock + 6 * 60_000).toISOString();
  expect(launch.prompt).toContain(deadline);
  expect(recipe).toMatchObject({
    timeBudgetStartedAt: new Date(clock).toISOString(),
    leadSources: ["dependencies", file],
    leadWorkers: 2,
    onLeadResolutionFailure: "warn",
  });
  expect(requests).toEqual([osvURL, expect.stringContaining("epss_scores-")]);
  expect(JSON.stringify(recipe)).not.toContain(cve);
  expect(launch.prompt).not.toContain(cve);
  const { reports, review } = launch.leads!;
  expect(review).toContain("Test boundary in the decoder");
  expect(review).not.toContain("Standard-only review notes");
  expect(launch.prompt).not.toContain("Test boundary in the decoder");
  expect(review).toContain("Delegate 1");
  expect(reports).toHaveLength(2);
  expect(reports).toContainEqual(filtered);
  const alert = dependencyAlert(launch);
  expect(alert.advisories[0].affected[0].matches).toEqual([
    { version: "1.2.0", source: codecSource, locations: [codecMetadata] },
  ]);
  expect(alert.epss).toMatchObject({ score: 0.1, percentile: 0.99 });

  const resume = ["scans", "resume", id];
  await writeFile(file, document + " ");
  const changed = await attempt(resume);
  expect(changed.stderr).toContain("original lead inputs");
  expect(changed.launch).toBeUndefined();
  await writeFile(file, document);
  osvUnavailable = true;
  const outage = await attempt(resume);
  expect(outage.stderr).toContain(
    "--include-dependencies=false --leads ./advisories.sarif",
  );
  expect(outage.stderr).toContain(`scans resume ${id}`);
  expect(outage.launch).toBeUndefined();
  osvUnavailable = false;
  const disconnected = await attempt(resume, {
    async *inventoryFailure(thread_id) {
      yield { type: "thread.started", thread_id };
      yield {
        type: "error",
        message:
          "Reconnecting... waiting for network (Connection failed: error sending request)",
      };
    },
  });
  expect(disconnected.stderr).toContain(`scans resume ${id}`);
  const resumed = await replay("resume");
  expect(resumed.threadId).toBe(launch.threadId);
  expect(resumed.leads?.reports).toEqual(reports);
  expect(resumed.prompt).toContain(deadline);

  // Rerun reads the current inputs. Only the dependency alert is still active.
  await writeFile(file, JSON.stringify(semgrepSarif()));
  score = 0.2;
  const rerun = await replay("rerun");
  expect(rerun.threadId).not.toBe(launch.threadId);
  expect(rerun.prompt).toContain(new Date(clock + 6 * 60_000).toISOString());
  expect(rerun.leads?.reports).toHaveLength(1);
  expect(dependencyAlert(rerun).epss.score).toBe(0.2);
});

test("saved scans require fresh permission to read external dependencies", async () => {
  const { root, repository, start, attempt } = await campaign(
    "standard",
    true,
    async () => osvArchive({ ...codecAdvisory, aliases: [] }),
  );
  initGitFixture(repository, {
    "uv.lock": `[[package]]
name = "codec"
version = "1.2.0"
source = { registry = "https://pypi.org/simple" }
`,
  });
  const dir = join(root, "dependencies");
  writeSource(dir, codecMetadata, codecFiles[codecMetadata]);
  writeSource(dir, codecSource, codecFiles[codecSource]);
  const source = ["--dependency-source", dir];
  const { id, recipe, launch } = await start({}, [
    "--include-dependencies",
    "--dependency-workers=2",
    ...source,
  ]);
  expect(JSON.stringify(recipe)).not.toContain(dir);
  expect(launch.prompt).not.toContain(dir);
  expect(launch.leads?.review).toContain(JSON.stringify(dir));
  const alert = dependencyAlert(launch);
  expect(alert.advisories[0].affected[0].matches).toMatchObject([
    {
      lockfiles: ["uv.lock"],
      source: "__dependency_sources__/1/" + codecSource,
    },
  ]);
  expect(JSON.stringify(alert)).not.toContain(dir);
  for (const action of ["resume", "rerun"]) {
    const denied = await attempt(["scans", action, id]);
    expect(denied.stderr).toContain("Supply --dependency-source again");
    expect(denied.launch).toBeUndefined();
  }
  const other = join(root, "other");
  await mkdir(other);
  const resume = ["scans", "resume", id, ...source];
  const changed = await attempt([...resume, "--dependency-source", other]);
  expect(changed.stderr).toContain("original --dependency-source");
  expect(changed.launch).toBeUndefined();
  const resumed = await attempt(resume);
  expect(resumed.launch?.threadId, resumed.stderr).toBe(launch.threadId);
  expect(resumed.stderr).toContain("Confirmed 1 in external directories.");
  expect(resumed.stderr).toContain("1 of 1 matched dependency version");
});

test("missing and out-of-tree dependency source follow the resolution policy", async () => {
  const { root, repository, attempt } = await campaign(
    "standard",
    false,
    async () => osvArchive({ ...codecAdvisory, aliases: [] }),
  );
  initGitFixture(repository, codecFiles);
  const external = join(root, "external");
  const packageDir = dirname(join(repository, codecSource));
  await rename(packageDir, external);
  const auto = ["scan", repository, "--include-dependencies"];
  const missing = await attempt([
    ...auto,
    "--on-lead-resolution-failure=fail",
    "--max-cost=1",
  ]);
  expect(missing.status).toBe(2);
  expect(missing.stderr).toContain("PyPI:codec@1.2.0");
  expect(missing.stderr).toContain("--on-lead-resolution-failure=warn");
  expect(missing.launch).toBeUndefined();
  expect(missing.failedUsage).toMatchObject({
    coverage: "complete",
    inputTokens: 10,
    outputTokens: 3,
  });

  // A readable file outside the checkout is still unresolved.
  await symlink(external, packageDir, "junction");
  const skipped = await attempt(auto);
  expect(skipped.stderr).toContain("PyPI:codec@1.2.0");
  expect(skipped.stderr).toContain("0 of 1 matched dependency version");
  expect(skipped.stderr).toContain("No automatic dependency leads");
  expect(skipped.launch.leads).toBeUndefined();
});

test("an OSV outage stops Standard and explains how to supply SARIF", async () => {
  const { repository, attempt } = await campaign(
    "standard",
    false,
    async () => new Response(null, { status: 403 }),
  );
  initGitFixture(repository, codecFiles);
  const unavailable = await attempt([
    "scan",
    repository,
    "--include-dependencies",
  ]);
  expect(unavailable.status).toBe(2);
  expect(unavailable.stderr).toContain(
    "--include-dependencies=false --leads ./advisories.sarif",
  );
  expect(unavailable.launch).toBeUndefined();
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
