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
import { pathToFileURL } from "node:url";
import { gzipSync } from "node:zlib";
import { afterEach, expect, test } from "bun:test";
import { parse, stringify } from "smol-toml";
import { main } from "../src/cli.js";
import { resolveCodexProfile, type JsonObject } from "../src/config.js";
import { deriveFindingIdentity, loadContract } from "../src/contract.js";
import type { Finding } from "../src/models.js";
import { asRecord } from "../src/record.js";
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
import { rejecting } from "./support/errors.js";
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
  appendRecords,
  completedMessage,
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
        pathToFileURL(runtime).href,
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
  scanId: string;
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
async function recordTurnUsage(
  home: string,
  id: string,
  cwd: string,
  resumedRollout?: string,
) {
  const timestamp = new Date().toISOString();
  const turns = resumedRollout ? 2 : 1;
  const usage = { ...completedTurn().usage, total_tokens: 13 };
  const cumulative = Object.fromEntries(
    Object.entries(usage).map(([k, v]) => [k, v * turns]),
  );
  const event = { timestamp, ...legacyUsageRecord(cumulative) };
  if (resumedRollout) {
    await appendRecords(resumedRollout, [event]);
    return resumedRollout;
  }
  const rollout = await writeSessionEvents(home, id, [event], {
    cwd,
    timestamp,
  });
  using db = new Database(join(home, "state_5.sqlite"), { create: true });
  // The workbench can be reading usage while the next turn is recorded.
  db.run("PRAGMA busy_timeout = 5000");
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
  return rollout;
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
  await call("check_sources");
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
              await investigation("submit_lead_findings", { findings: [] });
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
            scanId: options.env!["CODEX_SECURITY_SCAN_ID"]!,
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
    const id = launch.scanId;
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

function mixedSarif(run = semgrepSarif().runs[0]!) {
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

async function writeExampleSarif(root: string) {
  const file = join(root, "alerts.sarif");
  const run = semgrepSarif().runs[0]!;
  const site = run.results[0]!.locations[0]!.physicalLocation;
  site.artifactLocation.uri = "src/extract.py";
  site.region.startLine = site.region.endLine = 41;
  await writeFile(file, mixedSarif(run).document);
  return file;
}

async function leadRuntime(home: string) {
  const runtime = preparedRuntime(home);
  runtime.plugin.version = (await pluginMetadata(PLUGIN_ROOT)).version;
  return runtime;
}

async function reviewSarif({ canceled = false, retry = false } = {}) {
  const { root, repository, home, scanDir, environment } = await directories();
  const workbench = workbenchCommand(environment);
  const file = await writeExampleSarif(root);
  const finding = await exampleLeadFinding();
  writeSource(
    repository,
    "src/extract.py",
    "\n".repeat(40) + finding.codeEvidence[0]!.code + "\n".repeat(4),
  );
  const ruleId = "example.synthetic-rule";
  const runtime = await leadRuntime(home);
  const controller = new AbortController();
  let turns = 0;
  let writes = 0;
  await using client = TestClient.withDependencies({
    environment,
    prepareRuntime: async () => runtime,
    runWorkbench: async (options, args, input) => {
      options.signal?.throwIfAborted();
      if (retry && args[0] === "write-scan-draft") {
        if (++writes === 1) throw new Error("Draft write failed");
        if (writes === 2) return { status: "checkpoint_conflict" };
      }
      return workbench(args, input);
    },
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
        const lead = {
          report: "report.sarif",
          run: 0,
          result: 0,
          ruleId,
          finding,
        };
        const submit = () => call("submit_lead_findings", { findings: [lead] });
        if (retry) {
          await expect(submit()).rejects.toThrow("Draft write failed");
          await expect(submit()).rejects.toThrow("checkpoint");
        }
        expect(await submit()).toEqual({ accepted: 1 });
        // A hard exit here cannot run SDK cleanup.
        expect(await readJson(join(scanDir, "findings.json"))).toMatchObject({
          findings: [
            { title: finding["title"], provenance: { lead: { ruleId } } },
          ],
        });
        await recordTurnUsage(home, "reviewer", scanDir);
        if (canceled) controller.abort();
        return { events: completedEvents("reviewer") };
      }),
  });
  const running = client.run(repository, {
    outputDir: scanDir,
    leadSources: [file],
    scanPrompt: "Inspect the upload endpoint.",
    maxCostUsd: 1,
    signal: controller.signal,
  });
  if (canceled) {
    await expect(running).rejects.toThrow("interrupted");
    const saved = await loadContract(scanDir, { pluginRoot: PLUGIN_ROOT });
    expect(saved.manifest.scan).toMatchObject({
      status: "canceled",
      extensions: { leadReview: { status: "incomplete" } },
    });
    expect(saved.findings.findings).toMatchObject([
      { title: finding["title"], provenance: { lead: { ruleId } } },
    ]);
    return;
  }
  const result = await running;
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
    {
      title: finding["title"],
      provenance: { lead: { ruleId } },
      codeEvidence: [{ path: "src/extract.py", startLine: 41 }],
    },
  ]);
}

test("SARIF alone runs one reviewer, saves only cited findings and charges one session", () =>
  reviewSarif());
test("a SARIF reviewer can retry a failed or conflicting checkpoint before acceptance", () =>
  reviewSarif({ retry: true }));
test("a canceled scan keeps the submitted findings of a SARIF review", () =>
  reviewSarif({ canceled: true }));

async function bannerFixture(repository: string, withSarif: boolean) {
  const ordinary = await exampleLeadFinding();
  const evidence = ordinary.codeEvidence[0]!;
  const caller = { path: "upload.py", startLine: 4 };
  const callSite = "    codec.extract(entry)";
  const write = '    Path("uploads", entry.name).write_bytes(entry.data)';
  const renderer = {
    path: "src/example.ts",
    startLine: 3,
    code: '  return eval(readFileSync("banner.js", "utf8"));',
    id: "render",
    label: "Server renders the banner",
    explanation: "The renderer executes the overwritten file.",
  };
  initGitFixture(repository, {
    ...codecFiles,
    [evidence.path]:
      "\n".repeat(39) +
      `def extract(root, entry):\n    ${evidence.code}\n    destination.write_bytes(entry.data)\n\n\n`,
    [caller.path]: `import codec\n\ndef import_archive_entry(entry):\n${callSite}`,
    [codecSource]: `from pathlib import Path\n\ndef extract(entry):\n${write}`,
    [renderer.path]: `import { readFileSync } from "node:fs";\nexport function render() {\n${renderer.code}\n}`,
    "uploads/.keep": "",
    "banner.js": '"Welcome"',
  });
  const overwrite = {
    ...ordinary,
    title: "An upload can overwrite the server banner",
    locations: [caller],
    codeEvidence: [
      { ...evidence, ...caller, id: "caller", code: callSite },
      { ...evidence, path: codecSource, startLine: 4, code: write },
    ],
  };
  const report = withSarif ? "report-2.sarif" : "report.sarif";
  const lead = { report, run: 0, result: 0, ruleId: cve };
  const next = {
    report: "report.sarif",
    run: 0,
    result: 0,
    ruleId: "example.synthetic-rule",
  };
  const chainDescription =
    "Uploading ../banner.js replaces the file that render() evaluates on the server.";
  const execution = {
    ...overwrite,
    title: "The renderer executes an uploaded script",
    summary: chainDescription,
    ruleId: "code-execution",
    identity: { anchor: "server-evaluates-upload" },
    rootCause: "The renderer evaluates an attacker-writable file.",
    remediation: "Serve the banner as text.",
    locations: [caller, { path: renderer.path, startLine: renderer.startLine }],
    codeEvidence: [...overwrite.codeEvidence, renderer],
  };

  return {
    ordinary,
    overwrite: { ...lead, finding: overwrite },
    execution: { ...lead, finding: execution, chain: [next], chainDescription },
  };
}

async function saveStandard(
  workbench: ReturnType<typeof workbenchCommand>,
  scanDir: string,
  scanId: string,
  scan: JsonObject,
  finding: JsonObject,
) {
  const draftPath = join(scanDir, "drafts", scanId + ".json");
  await mkdir(dirname(draftPath), { recursive: true });
  await writeJson(draftPath, {
    manifest: { scan },
    findings: {
      findings: [{ ...finding, provenance: { source: "local_plugin" } }],
    },
    reviewState: { surfaces: [], explicitExclusions: [], deferred: [] },
  });
  await workbench(workbenchArgs("write-scan-draft", { scanId, draftPath }));
}

async function* comparison(match?: string) {
  const matches = match
    ? [
        {
          beforeOccurrenceIds: [match],
          afterOccurrenceIds: ["lead-0"],
          confidence: "high",
          reason: "Same upload path and fix.",
        },
      ]
    : [];
  yield completedMessage(
    "comparison",
    JSON.stringify({ matches, uncertain: [], related: [] }),
  );
}

async function scanBanner({
  withSarif = true,
  expireBefore,
  chain = (submit) => submit(),
  maxCostUsd,
  stop,
  complete = true,
}: {
  withSarif?: boolean;
  expireBefore?: "dependency" | "chain";
  chain?: (
    submit: (...findings: object[]) => Promise<unknown>,
    fixture: Awaited<ReturnType<typeof bannerFixture>>,
  ) => Promise<unknown>;
  maxCostUsd?: number;
  /** Cancel after submission or before the final write is acknowledged. */
  stop?: "standard" | "chain" | "chain-write";
  /** Whether Standard's saved draft is complete. */
  complete?: boolean;
} = {}) {
  const { root, repository, home, scanDir, environment } = await directories();
  const workbench = workbenchCommand(environment);
  const file = join(root, "alerts.sarif");
  if (withSarif) await writeFile(file, mixedSarif().document);
  const fixture = await bannerFixture(repository, withSarif);
  const { ordinary, overwrite } = fixture;
  const counterEvidence = ["Members cannot edit the banner directly."];
  const controller = new AbortController();
  const reviewed = Promise.withResolvers<void>();

  async function* canceledEvents() {
    yield completedMessage("progress", "Tracing the upload");
    await reviewed.promise;
    controller.abort();
    controller.signal.throwIfAborted();
  }

  function finishStandard(scanId: string) {
    return saveStandard(
      workbench,
      scanDir,
      scanId,
      {
        complete,
        // The dependency review starts once the threat model is saved.
        ...(stop === "standard" && {
          threatModel: { summary: "Members can upload archives." },
        }),
      },
      {
        ...ordinary,
        validation: { ...asRecord(ordinary["validation"]), counterEvidence },
      },
    );
  }

  let clock = Date.UTC(2026, 0, 1);
  const expiry = clock + 60_000;
  const deadline = new Date(expiry).toISOString();
  const turns: string[] = [];
  const rollouts = new Map<string, string>();
  const runtime = await leadRuntime(home);
  await using client = TestClient.withDependencies({
    environment,
    now: () => clock,
    prepareRuntime: async () => runtime,
    runWorkbench: async (options, args, input) => {
      options.signal?.throwIfAborted();
      const result = await workbench(args, input);
      if (
        stop === "chain-write" &&
        args[0] === "write-scan-draft" &&
        turns.includes("comparison")
      ) {
        controller.abort();
        options.signal?.throwIfAborted();
      }
      return result;
    },
    requestLeadData: async () => osvArchive(codecAdvisory),
    createCodex: ({ env, configOverrides }) => {
      const call = toolServer(configOverrides!);
      const index = env!["CODEX_SECURITY_LEAD_INDEX"];
      const work = env!["CODEX_SECURITY_SCAN_DIR"]!;

      async function finish(
        id: string,
        events?: Parameters<typeof completedEvents>[1],
      ) {
        if (maxCostUsd !== undefined)
          rollouts.set(
            id,
            await recordTurnUsage(home, id, work, rollouts.get(id)),
          );
        return { events: completedEvents(id, events) };
      }
      if (!env!["CODEX_SECURITY_REPOSITORY"])
        return codexWithStream(async () => {
          turns.push("comparison");
          return finish(
            "comparison",
            comparison(stop === "chain-write" ? "standard-1" : undefined),
          );
        });
      if (!call)
        return codexWithStream(async (prompt: string) => {
          expect(index).toBeUndefined();
          expect(prompt).toContain(deadline);
          await finishStandard(env!["CODEX_SECURITY_SCAN_ID"]!);
          if (expireBefore === "dependency") clock = expiry;
          return finish(
            "standard",
            stop === "standard" ? canceledEvents() : undefined,
          );
        });
      if (!index)
        return codexWithStream(async () => {
          await prepareDependencies(
            call,
            work,
            join(repository, codecSource),
            "",
          );
          return finish("inventory");
        });

      const submit = (...findings: object[]) =>
        call("submit_lead_findings", { findings });
      return {
        resumeThread: (id) => ({
          id,
          async runStreamed(prompt: string) {
            turns.push("dependency");
            expect(id).toBe("inventory");
            expect(prompt).toContain(deadline);
            await submit(overwrite);
            reviewed.resolve();
            clock = expireBefore === "chain" ? expiry : expiry - 1;
            return finish(id);
          },
        }),
        ...codexWithStream(async (prompt: string) => {
          turns.push("chain");
          const skill = await readFile(
            join(
              env!["CODEX_SECURITY_PLUGIN_ROOT"]!,
              "skills/chain-findings/SKILL.md",
            ),
            "utf8",
          );
          expect(prompt).toContain(skill);
          expect(prompt).toContain(deadline);
          expect(configOverrides).toContain(
            "features.multi_agent_v2.max_concurrent_threads_per_session=1",
          );
          const prior = await readJson(join(index, "prior-findings.json"));
          expect(prior).toMatchObject([
            { title: ordinary["title"], counterEvidence },
            { title: overwrite.finding.title },
          ]);
          await chain(submit, fixture);
          if (stop === "chain") controller.abort();
          controller.signal.throwIfAborted();
          return finish("chain");
        }),
      };
    },
  });
  let matched: number | undefined;
  const scan = client.run(repository, {
    outputDir: scanDir,
    leadSources: withSarif ? ["dependencies", file] : ["dependencies"],
    onDependencySources(counts) {
      matched = counts.matched;
      counts.matched = 0;
    },
    leadWorkers: 1,
    maxTimeMinutes: 1,
    maxCostUsd,
    signal: controller.signal,
  });
  if (stop) await expect(scan).rejects.toThrow("interrupted");
  const result = stop
    ? {
        ...(await loadContract(scanDir, { pluginRoot: PLUGIN_ROOT })),
        cost: null,
      }
    : await scan;
  const review = (result.manifest.scan["extensions"] as JsonObject)[
    "leadReview"
  ];
  expect(matched).toBe(1);
  expect(review).toMatchObject({ dependencies: { matched } });
  const findings = result.findings.findings;
  expect(findings[0]).toMatchObject({ title: ordinary["title"] });
  if (expireBefore !== "dependency")
    expect(findings[1]).toMatchObject({
      title: overwrite.finding.title,
      provenance: { lead: { ruleId: cve } },
    });
  return {
    turns,
    findings,
    review,
    status: result.manifest.scan.status,
    cost: result.cost,
    chain: fixture.execution,
  };
}

test("a one-worker scan charges for chain review and its duplicate check", async () => {
  const { cost, turns, findings, review, chain } = await scanBanner({
    maxCostUsd: 1,
    async chain(submit, { overwrite, execution }) {
      await expect(submit(overwrite)).rejects.toThrow("two distinct results");
      const missingReceiver = {
        ...execution.finding,
        codeEvidence: overwrite.finding.codeEvidence,
      };
      await expect(
        submit({ ...execution, finding: missingReceiver }),
      ).rejects.toThrow("src/example.ts:3");
      await submit(execution);
    },
  });
  const { finding, ...citation } = chain;
  expect(review).toMatchObject({ status: "completed" });
  expect(findings).toHaveLength(3);
  expect(findings[2]).toMatchObject({
    title: finding.title,
    provenance: { lead: citation },
  });
  expect(turns).toEqual(["dependency", "chain", "comparison"]);
  expect(cost).toMatchObject({ inputTokens: 50, outputTokens: 15 });
});

test("canceling after a draft commit keeps a matched chain only once", async () => {
  const { findings, turns, status, chain } = await scanBanner({
    stop: "chain-write",
    chain: (submit, { execution }) => submit(execution),
  });
  expect(status).toBe("canceled");
  expect(turns).toEqual(["dependency", "chain", "comparison"]);
  expect(findings[1]!.provenance["corroboratingLeads"]).toMatchObject([
    { chainDescription: chain.chainDescription },
  ]);
  expect(findings).toHaveLength(2);
});

const dependency = ["dependency"];
const both = [...dependency, "chain"];
const disconnected = { chain: rejecting("Disconnected") };
test.each([
  ["one lead and a Standard finding", { withSarif: false }, dependency, null],
  ["negative chain review", {}, both, null],
  ["interrupted chain review", disconnected, both, "Disconnected"],
  [
    "expired before first review",
    { expireBefore: "dependency" },
    [],
    "expired",
  ],
  [
    "expired before chain review",
    { expireBefore: "chain" },
    dependency,
    "expired",
  ],
] as const)("%s", async (_, options, expectedTurns, error) => {
  const { turns, findings, review } = await scanBanner(options);
  expect(turns).toEqual([...expectedTurns]);
  expect(findings).toHaveLength(expectedTurns.length ? 2 : 1);
  expect(review).toMatchObject(
    error
      ? { status: "incomplete", reason: expect.stringContaining(error) }
      : { status: "completed" },
  );
});

test.each([
  ["Standard still runs", { stop: "standard" }, ["dependency"], 2],
  [
    "Standard saved a partial draft",
    { stop: "standard", complete: false },
    ["dependency"],
    2,
  ],
  [
    "the chain reviewer submitted",
    { stop: "chain" },
    ["dependency", "chain"],
    3,
  ],
] as const)(
  "a canceled scan keeps submitted lead findings when %s",
  async (_, options, expectedTurns, count) => {
    const { turns, findings, review, status } = await scanBanner({
      ...options,
      chain: (submit, { execution }) => submit(execution),
    });
    expect(status).toBe("canceled");
    expect(turns).toEqual([...expectedTurns]);
    expect(findings).toHaveLength(count);
    expect(review).toMatchObject({
      status: "incomplete",
      reason: "The scan stopped before the lead review finished.",
    });
  },
);

for (const kind of [
  "SARIF",
  "dependency",
  "matching dependency",
  "overlapping dependency",
  "overlapping dependency with new SARIF",
  "overlapping dependency with failed replay",
  "overlapping dependency with failed comparison",
  "overlapping dependency with withdrawn advisory",
])
  test(`resuming a disconnected ${kind} review keeps accepted evidence once`, async () => {
    const mixed = kind !== "SARIF";
    const extra = kind.endsWith("new SARIF");
    const failed = kind.endsWith("failed replay");
    const unverified = kind.endsWith("failed comparison");
    const withdrawn = kind.endsWith("withdrawn advisory");
    const overlap = kind.startsWith("overlapping");
    const matched = kind === "matching dependency" || overlap;
    const { root, repository, home, scanDir, environment } =
      await directories();
    const workbench = workbenchCommand(environment);
    const { ordinary, overwrite } = await bannerFixture(repository, extra);
    const inputs = mixed ? ["--include-dependencies"] : [];
    if (!mixed || extra) inputs.push("--leads", await writeExampleSarif(root));
    const alert = {
      report: "report.sarif",
      run: 0,
      result: 0,
      ruleId: "example.synthetic-rule",
      finding: ordinary,
    };
    const lead = mixed ? overwrite : alert;
    const replay = extra ? [alert] : [];
    let comparisons = 0;
    const runtime = await leadRuntime(home);
    let resumeScanId: string | undefined;
    let finishing = false;
    let reviewed = Promise.withResolvers<void>();
    const createCodex: ConstructorParameters<
      typeof TestClient
    >[1]["createCodex"] = ({ env, configOverrides }) => {
      if (!env!["CODEX_SECURITY_REPOSITORY"]) {
        comparisons++;
        if (unverified)
          throw new Error("unexpected status 503 Service Unavailable");
        return codexWithStream(async () => ({
          events: completedEvents("comparison", comparison("standard-0")),
        }));
      }
      const call = toolServer(configOverrides!);
      const work = env!["CODEX_SECURITY_SCAN_DIR"]!;
      const index = env!["CODEX_SECURITY_LEAD_INDEX"];
      if (call && !index)
        return codexWithStream(async () => {
          await prepareDependencies(
            call,
            work,
            join(repository, codecSource),
            "",
          );
          return { events: completedEvents("inventory") };
        });
      async function runStreamed() {
        if (call) {
          if (finishing && failed) throw new Error("Reviewer unavailable");
          const submission = call("submit_lead_findings", {
            findings: finishing ? replay : [lead],
          });
          if (finishing)
            expect(await submission).toEqual({ accepted: replay.length });
          else await submission.then(() => reviewed.resolve(), reviewed.reject);
          if (mixed) return { events: completedEvents("inventory") };
        }
        const scanId = env!["CODEX_SECURITY_SCAN_ID"]!;
        if (!resumeScanId)
          await writeSession(home, "primary", {}, { cwd: scanDir });
        resumeScanId = scanId;
        const save = () =>
          saveStandard(
            workbench,
            scanDir,
            scanId,
            {
              complete: finishing,
              threatModel: { summary: "Members upload archives." },
            },
            matched
              ? {
                  ...overwrite.finding,
                  ...(overlap && {
                    identity: { anchor: "standard-upload-guard" },
                  }),
                  severity: { level: "low" },
                }
              : ordinary,
          );
        if (mixed) await save();
        async function* disconnected() {
          yield { type: "thread.started" as const, thread_id: "primary" };
          await reviewed.promise;
          // Standard may publish again after the lead submission was accepted.
          if (overlap) await save();
          yield {
            type: "error" as const,
            message:
              "Reconnecting... waiting for network (Connection failed: error sending request)",
          };
        }
        return {
          events: finishing ? completedEvents("primary") : disconnected(),
        };
      }
      return {
        ...codexWithStream(
          mixed && call
            ? async () => {
                await call("submit_lead_findings", { findings: [] });
                return { events: completedEvents("chain") };
              }
            : runStreamed,
        ),
        resumeThread: (id) => ({ id, runStreamed }),
      };
    };
    async function run() {
      const { runCli, stderr } = createCliTest(main);
      const args = resumeScanId
        ? ["scans", "resume", resumeScanId]
        : [
            "scan",
            repository,
            "--mode",
            "standard",
            "--output-dir",
            scanDir,
            ...inputs,
          ];
      const status = await runCli(args, {
        ...dependencies({ environment, currentDirectory: root }),
        runWorkbench: workbench,
        createSecurity: (config) =>
          new TestClient(config, {
            environment,
            prepareRuntime: async () => runtime,
            runWorkbench: (_, args, input) => workbench(args, input),
            requestLeadData: async () =>
              osvArchive(
                finishing && withdrawn
                  ? { ...codecAdvisory, withdrawn: "2026-08-01" }
                  : codecAdvisory,
              ),
            createCodex,
          }),
      });
      expect(status, stderr.text()).toBe(finishing ? 0 : 2);
      if (!finishing)
        expect(stderr.text()).toContain(`scans resume ${resumeScanId}`);
    }
    // The reviewer repeats the same submission after the first disconnect.
    // Standard rewrites its own draft each time.
    let identity: Finding["identity"] | undefined;
    for (let attempt = 0; attempt < 2; attempt++) {
      reviewed = Promise.withResolvers<void>();
      await run();
      const draft = await readJson<{
        findings: Pick<Finding, "identity" | "title">[];
      }>(join(scanDir, "findings.json"));
      const saved = draft.findings.find(
        (row) => row.title === lead.finding["title"],
      )!;
      identity ??= saved.identity;
      expect(saved.identity).toEqual(identity);
    }
    // The final reviewer omits the accepted lead, even with a new alert.
    finishing = true;
    await run();
    const result = await loadContract(scanDir, { pluginRoot: PLUGIN_ROOT });
    const { id, target } = result.manifest.scan;
    expect(resumeScanId).toBe(id);
    expect(result.manifest.scan["extensions"]).toMatchObject({
      leadReview: {
        status:
          failed || unverified
            ? "incomplete"
            : withdrawn
              ? "skipped"
              : "completed",
      },
    });
    expect(comparisons).toBe(overlap ? 1 : 0);
    expect(result.findings.findings).toHaveLength(
      kind === "dependency" || extra || unverified ? 2 : 1,
    );
    if (unverified) {
      expect(result.manifest.scan["extensions"]).toMatchObject({
        leadReview: { reason: "Could not check for duplicate lead findings." },
      });
      expect(result.findings.findings.map((row) => row.severity.level)).toEqual(
        ["low", "high"],
      );
      return;
    }
    if (extra)
      expect(result.findings.findings).toContainEqual(
        expect.objectContaining({
          title: ordinary["title"],
          codeEvidence: ordinary.codeEvidence,
        }),
      );
    const kept = result.findings.findings.find(
      (row) => row.title === lead.finding["title"],
    )!;
    expect(kept).toMatchObject(
      deriveFindingIdentity(id, target.targetId, kept.ruleId, identity!),
    );
    const citation = { ruleId: lead.ruleId };
    const { codeEvidence } = lead.finding;
    if (matched) {
      expect(kept.severity.level).toBe("high");
      expect(kept.provenance["originalSeverity"]).toMatchObject({
        level: "low",
      });
      expect(kept.provenance["corroboratingLeads"]).toMatchObject([
        { ...citation, codeEvidence },
      ]);
    } else {
      expect(kept).toMatchObject({
        codeEvidence,
        provenance: { lead: citation },
      });
      expect(kept.provenance["corroboratingLeads"]).toBeUndefined();
    }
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
        // Leave time to resume after the failed lookups below.
        clock += 60_000;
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
    const { root, environment, start, command } = await campaign(mode);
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
      model_instructions_file: join(root, "instructions.md"),
      experimental_compact_prompt_file: join(root, "compact.md"),
    };
    await writeJson(files.model_catalog_json, { models: [] });
    await writeFile(files.model_instructions_file, "Review source changes.");
    await writeFile(
      files.experimental_compact_prompt_file,
      "Summarize progress.",
    );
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
            model_instructions_file: "../instructions.md",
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
