import {
  withInstalledConsumer,
  compileConsumer,
  verifyInstalledCli,
  verifyScopedCli,
  runSmokeCommand as run,
  installedMcpServer,
  assertScriptLauncher,
  verifyInstalledPlugin,
} from "./smoke-published-package.mjs";
import assert from "node:assert/strict";
import { once } from "node:events";
import { createInterface } from "node:readline";
import { spawn, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync } from "node:fs";
import {
  chmod,
  cp,
  mkdir,
  readFile,
  readdir,
  realpath,
  stat,
  symlink,
  writeFile,
} from "node:fs/promises";
import { isAbsolute, join, resolve, sep } from "node:path";
import { pathToFileURL } from "node:url";
import { packageSmokeTimeouts } from "./package-smoke-timeouts.mjs";
import { smokeStackRun } from "./smoke-stack-run.mjs";
import { bundledPluginFiles, pluginContractFiles } from "./plugin-contract.mjs";

const {
  commandTimeoutMs: PACKAGE_SMOKE_TIMEOUT_MS,
  deepScanTimeoutMs: PACKAGE_SMOKE_DEEP_SCAN_TIMEOUT_MS,
} = packageSmokeTimeouts();
const packageRoot = resolve(import.meta.dirname, "..");
const readJson = async (file) => JSON.parse(await readFile(file, "utf8"));
const packageManifest = await readJson(join(packageRoot, "package.json"));
const pluginContract = await readJson(
  resolve(packageRoot, "../../plugins/codex-security/plugin-files.json"),
);
const jsonExport = ["--export-format", "json", "--output", "-"];

async function resolveArchive() {
  const args = process.argv.slice(2);
  if (args[0] === "--") args.shift();

  if (args.length > 1) {
    throw new Error("Usage: node scripts/smoke-package.mjs [npm-tarball]");
  }

  if (args.length === 1) return resolve(args[0]);

  const archiveDirectory = resolve(packageRoot, "../../dist");
  let entries;
  try {
    entries = await readdir(archiveDirectory, { withFileTypes: true });
  } catch (error) {
    if (error.code !== "ENOENT") throw error;
    throw new Error(
      "No packed npm tarball found. Run pnpm pack --pack-destination ../../dist first.",
      { cause: error },
    );
  }

  const archives = entries.filter(
    (entry) => entry.isFile() && entry.name.endsWith(".tgz"),
  );
  if (archives.length !== 1) {
    throw new Error(
      `Expected exactly one packed npm tarball in ${archiveDirectory}; found ${archives.length}.`,
    );
  }

  return join(archiveDirectory, archives[0].name);
}

async function smokeScanArchive(consumer, launcher) {
  if (
    process.platform !== "linux" ||
    process.versions.bun ||
    !existsSync("/usr/bin/git") ||
    !existsSync("/usr/bin/flock") ||
    !existsSync("/proc/self/fd")
  )
    return;
  const target = join(consumer, "mock-target");
  const bin = join(consumer, "mock-bin");
  await mkdir(target);
  await mkdir(bin);
  await symlink("/usr/bin/git", join(bin, "git"));
  const cli = (...args) =>
    run(process.execPath, [launcher, ...args], {
      cwd: target,
      capture: true,
      env: {
        HOME: consumer,
        PATH: bin,
        CODEX_SECURITY_STATE_DIR: join(consumer, "mock-state"),
      },
    });
  const mockScan = (...args) =>
    cli("scan", target, "--mock", "--json", ...args);
  const { scanDir } = JSON.parse(mockScan());
  const manifest = join(scanDir, "scan-manifest.json");
  const { scan } = await readJson(manifest);
  assert.equal(scan.status, "completed");
  const original = await readFile(join(scanDir, "findings.json"), "utf8");
  mockScan("--output-dir", scanDir, "--archive-existing");
  const replacement = await readJson(manifest);
  assert.notEqual(replacement.scan.id, scan.id);
  // The original ID must still resolve to the archived results.
  assert.equal(cli("export", "--scan", scan.id, ...jsonExport), original);
}

async function smokeNestedDeepScanWorker(installedRoot, consumer, sdk) {
  const codexCommand = sdk.resolveCodexCommand();
  assert.equal(
    isAbsolute(codexCommand.command),
    true,
    "The bundled Codex executable must resolve to an absolute path.",
  );

  const workerHome = join(consumer, "nested-worker-home");
  await mkdir(workerHome, { recursive: true, mode: 0o700 });
  const parentEnvironment = sdk.pluginExecutionEnvironment(process.execPath, {
    PATH: "",
    HOME: workerHome,
    USERPROFILE: workerHome,
    CODEX_HOME: workerHome,
    ...(process.env.SystemRoot === undefined
      ? {}
      : { SystemRoot: process.env.SystemRoot }),
    ...(process.env.WINDIR === undefined ? {} : { WINDIR: process.env.WINDIR }),
  });
  const pluginRoot = join(installedRoot, "_bundled_plugin");
  const server = await installedMcpServer(pluginRoot);
  assertScriptLauncher(server);
  const inherited = new Set([
    "PATH",
    "HOME",
    "USERPROFILE",
    "SystemRoot",
    "WINDIR",
    ...server.env_vars,
  ]);
  const workerEnvironment = Object.fromEntries(
    Object.entries(parentEnvironment).filter(
      ([name, value]) => value !== undefined && inherited.has(name),
    ),
  );
  assert.equal(
    workerEnvironment.CODEX_CLI_PATH,
    codexCommand.command,
    "The installed plugin must propagate the bundled Codex path into nested workers.",
  );

  await verifyInstalledPlugin(
    pluginRoot,
    {
      ...workerEnvironment,
      CODEX_MCP_NODE_PATH: process.execPath,
    },
    server,
  );
  const globalCodex = spawnSync("codex", ["--version"], {
    cwd: consumer,
    encoding: "utf8",
    env: workerEnvironment,
    windowsHide: true,
  });
  assert.equal(
    globalCodex.error?.code,
    "ENOENT",
    "Nested-worker smoke must not depend on a globally installed codex executable.",
  );
  const codexVersion = run(codexCommand.command, ["--version"], {
    cwd: consumer,
    env: workerEnvironment,
    capture: true,
  });
  assert.match(codexVersion, /^codex-cli\s+\d/u);

  const workerSdkBridge = join(consumer, "nested-worker-sdk.mjs");
  await writeFile(
    workerSdkBridge,
    'export { Codex } from "@openai/codex-sdk";\n',
  );
  const { Codex } = await import(pathToFileURL(workerSdkBridge).href);
  const controller = new AbortController();
  const timeout = setTimeout(
    () => controller.abort(new Error("The nested Codex worker did not start.")),
    PACKAGE_SMOKE_TIMEOUT_MS,
  );
  let started = false;
  try {
    const codex = new Codex({
      codexPathOverride: workerEnvironment.CODEX_CLI_PATH,
      env: workerEnvironment,
      baseUrl: "http://127.0.0.1:1/v1",
      apiKey: "synthetic-codex-security-package-smoke",
    });
    const { events } = await codex
      .startThread({
        threadSource: "security_scan",
        workingDirectory: workerHome,
        skipGitRepoCheck: true,
        sandboxMode: "read-only",
      })
      .runStreamed("Validate packaged nested worker startup.", {
        signal: controller.signal,
      });
    for await (const event of events) {
      if (event.type === "thread.started") {
        started = true;
        controller.abort();
        break;
      }
    }
  } finally {
    clearTimeout(timeout);
    controller.abort();
  }
  assert.equal(
    started,
    true,
    "The installed package must launch an actual nested Codex worker without codex on PATH.",
  );
}

const archive = await resolveArchive();
assert.equal(
  (await stat(archive)).isFile(),
  true,
  `Packed npm tarball is not a regular file: ${archive}.`,
);

const expectedPluginFiles = pluginContractFiles(pluginContract).sort();

const installArgs = [
  "--engine-strict",
  "--prefer-online",
  "--ignore-scripts",
  archive,
  `typescript@${packageManifest.devDependencies.typescript}`,
  `@types/node@${packageManifest.devDependencies["@types/node"]}`,
];
await withInstalledConsumer(installArgs, async (consumer, npm) => {
  const installedRoot = join(
    consumer,
    "node_modules",
    ...packageManifest.name.split("/"),
  );
  const installedManifest = await readJson(join(installedRoot, "package.json"));
  assert.equal(installedManifest.name, packageManifest.name);
  assert.equal(installedManifest.version, packageManifest.version);

  const installedPluginFiles = await bundledPluginFiles(
    join(installedRoot, "_bundled_plugin"),
  );
  assert.deepEqual(
    installedPluginFiles.filter((path) => path.endsWith(".node")),
    [],
    "The bundled plugin must run without native addons.",
  );
  assert.deepEqual(
    installedPluginFiles,
    expectedPluginFiles,
    "Installed npm package does not match the complete bundled-plugin contract.",
  );

  await compileConsumer(consumer, packageManifest.name);
  const { sdk, server } = await import(
    pathToFileURL(join(consumer, "consumer.js")).href
  );
  for (const name of [
    "CodexSecurity",
    "publishScan",
    "publishScanToCustom",
    "checkScanPublication",
    "deduplicateScan",
    "deduplicateRecords",
    "classifySeverity",
    "classifyScanSeverity",
    "classifyScanDirectorySeverity",
    "matchScanFindings",
    "securityPolicyDiff",
    "loadProjectConfig",
    "resolveProjectConfig",
    "prepareExternalPublication",
    "prepareNormalizedExternalPublication",
    "normalizeOpenGrepFindings",
    "readOpenGrepFindings",
  ]) {
    assert.equal(typeof sdk[name], "function", name);
  }

  assert.equal(typeof sdk.CodexSecurity.prototype.patch, "function");
  assert.equal(typeof sdk.CodexSecurity.prototype.generatePolicy, "function");
  const result = await sdk.matchScanFindings({ before: [], after: [] });
  assert.deepEqual(result.matches, []);
  assert.deepEqual(result.uncertain, []);
  const input = {
    scan: { mode: "deep", deep: { subagents_per_worker: 0 } },
    policy: { fail_on_severity: "high" },
  };
  const configPath = join(consumer, "scan.json");
  await writeFile(configPath, JSON.stringify(input));
  for (const project of [
    await sdk.loadProjectConfig(configPath),
    sdk.resolveProjectConfig(input),
  ]) {
    assert.equal(project.options.subagents, 0);
    assert.equal(project.options.failureSeverity, "high");
    assert.equal(project.sources["scan.deep.subagents_per_worker"], "project");
    assert.equal(project.sources["output.directory"], "default");
    assert.ok(Object.isFrozen(project.sources));
  }
  assert.equal(typeof server.SqliteFindingsStore, "function");
  const { OpenAiFindingEmbedder } = server;
  const finding = { description: "🔒 café 中文 ".repeat(1800) };
  const chunks = [];
  const embedder = new OpenAiFindingEmbedder(
    "synthetic",
    async (_url, init) => {
      const { model, dimensions, input } = JSON.parse(init.body);
      chunks.push(...input);
      return Response.json({
        model,
        data: input.map((_, index) => ({
          index,
          embedding: Array(dimensions).fill(1),
        })),
      });
    },
  );
  await embedder.embed([finding]);
  assert.deepEqual(
    chunks.map((chunk) => chunk.length),
    [8192, 813],
  );
  // Generated with js-tiktoken 1.0.21 using cl100k_base on JSON.stringify(finding).
  // The installed-package job runs in a clean checkout with no SDK build dependencies.
  assert.equal(
    createHash("sha256").update(JSON.stringify(chunks.flat())).digest("hex"),
    "ed8b5af712556ad433415337fcc69ea7a564c89f892855eea729c6d5c49bcf04",
    "Installed embedding token IDs differ from the upstream cl100k_base encoding.",
  );

  assert.equal(
    typeof installedManifest.bin?.["codex-security"],
    "string",
    "Installed package must declare the codex-security launcher.",
  );
  const launcher = resolve(
    installedRoot,
    installedManifest.bin["codex-security"],
  );
  assert.ok(
    launcher.startsWith(`${installedRoot}${sep}`),
    "Installed CLI launcher must remain inside its package.",
  );
  assert.equal(
    (await stat(launcher)).isFile(),
    true,
    "Installed package must contain its declared CLI launcher.",
  );

  // A response must arrive before EOF. Empty groups exercise the installed
  // launcher, transport and windowing without credentials or a model request.
  const live = spawn(
    process.execPath,
    [launcher, "review-events", "--live", "--batch-size", "2"],
    {
      cwd: consumer,
      stdio: ["pipe", "pipe", "inherit"],
      timeout: PACKAGE_SMOKE_TIMEOUT_MS,
    },
  );
  const exited = once(live, "close");
  const lines = createInterface({ input: live.stdout })[Symbol.asyncIterator]();
  const record = JSON.stringify({
    schemaVersion: 1,
    source: "example",
    groups: [],
  });
  try {
    live.stdin.write(record + "\n" + record + "\n");
    assert.deepEqual(JSON.parse((await lines.next()).value), {
      schemaVersion: 1,
      source: "example",
      groups: [],
      firstLine: 1,
      lastLine: 2,
    });
    live.stdin.end(record);
    assert.deepEqual(JSON.parse((await lines.next()).value), {
      schemaVersion: 1,
      source: "example",
      groups: [],
      firstLine: 3,
      lastLine: 3,
    });
    assert.equal((await lines.next()).done, true);
    assert.deepEqual(await exited, [0, null]);
  } finally {
    if (live.exitCode === null && live.signalCode === null) live.kill();
  }

  const installedEntry =
    process.platform === "win32"
      ? launcher
      : join(consumer, "node_modules", ".bin", "codex-security");
  const launchEnvironment = {
    ...process.env,
    NODE_OPTIONS: "--preserve-symlinks-main --no-experimental-detect-module",
    NODE_USE_ENV_PROXY: undefined,
  };
  for (const name of ["codex-security", "cs"]) {
    const help = await verifyInstalledCli(
      consumer,
      launchEnvironment,
      name,
      packageManifest.version,
    );
    assert.match(help, /\bpublish\b/u);
    assert.match(help, /\bdedupe\b/u);
    assert.match(help, /\bpolicy\b/u);
  }

  verifyScopedCli(consumer, npm, packageManifest.name, packageManifest.version);

  const preload = join(consumer, "unavailable-cwd.mjs");
  await writeFile(
    preload,
    [
      "const originalCwd = process.cwd;",
      'Object.defineProperty(process, "cwd", {',
      "  value() {",
      '    if (/[\\\\/]dist[\\\\/]cli\\.js:/u.test(new Error().stack ?? "")) {',
      '      throw new Error("working directory is unavailable");',
      "    }",
      "    return originalCwd.call(process);",
      "  },",
      "});\n",
    ].join("\n"),
  );
  const failed = spawnSync(
    process.execPath,
    ["--import", pathToFileURL(preload).href, installedEntry, "scan"],
    {
      cwd: consumer,
      env: launchEnvironment,
      encoding: "utf8",
      timeout: PACKAGE_SMOKE_TIMEOUT_MS,
      windowsHide: true,
    },
  );
  assert.equal(failed.status, 2, failed.stderr);
  assert.equal(failed.stdout, "");
  assert.equal(failed.stderr, "working directory is unavailable\n");

  function runLauncher(args, env, input) {
    return run(process.execPath, [launcher, ...args], {
      input,
      cwd: consumer,
      capture: true,
      env,
    });
  }

  // Exercise both installed actions with only an untrusted checkout shim.
  const checkout = join(consumer, "docker-fixture");
  const subdir = join(checkout, "app");
  await mkdir(join(checkout, ".git"), { recursive: true });
  await mkdir(subdir);
  const dockerShim = join(
    checkout,
    process.platform === "win32" ? "docker.exe" : "docker",
  );
  await writeFile(dockerShim, "#!/bin/sh\necho unexpected > executed\n", {
    mode: 0o755,
  });
  await writeFile(
    join(subdir, "plan.json"),
    JSON.stringify({
      source: "sha256:" + "0".repeat(64),
      checks: ["ok"],
      candidates: [{}],
    }),
  );
  for (const action of [["--demo"], ["--plan", "plan.json"]]) {
    const denied = spawnSync(
      process.execPath,
      [installedEntry, "optimize-container", ...action],
      {
        cwd: subdir,
        env: { ...launchEnvironment, PATH: checkout },
        encoding: "utf8",
      },
    );
    assert.equal(denied.status, 2);
    assert.match(denied.stderr, /Docker is unavailable on a trusted PATH/);
    await assert.rejects(stat(join(subdir, "executed")), { code: "ENOENT" });
  }

  const patch = JSON.parse(
    runLauncher(["patch", "--schema", "--json"], {
      ...process.env,
      PYTHON: join(consumer, "unavailable-python"),
    }),
  ).options.properties;
  assert.deepEqual(patch.mode.enum, ["standard", "multi-pass"]);
  assert.equal(patch.candidates.default, undefined);
  assert.equal(patch.allowNoPatch.default, false);
  assert.equal(
    runLauncher(["patch", "run", "skill"]).trim(),
    (
      await readFile(
        join(packageRoot, "docs/hosted-multi-pass-patch/SKILL.md"),
        "utf8",
      )
    ).trim(),
  );
  const { flow } = await import(
    pathToFileURL(join(installedRoot, "dist/multi-pass/prompts.js")).href
  );
  assert.equal(patch.maxRounds.default, flow.maxRounds);
  const promptSource = join(
    packageRoot,
    "../../plugins/codex-security/multi-pass/prompt",
  );
  for (const [role, file] of Object.entries({
    solver: "solver/latest",
    completeness: "reviewer/completeness_latest",
    behavior: "reviewer/behavior_latest",
    maintainability: "reviewer/maintainability_latest",
    judge: "review_agg/agentic_parallel",
  })) {
    const text = await readFile(
      join(installedRoot, "multi-pass/prompt", file + ".txt"),
      "utf8",
    );
    // Ship the original assets verbatim. Only the assembled solver and
    // judge instructions adapt the I/O contract to the CLI.
    assert.equal(
      text,
      await readFile(join(promptSource, file + ".txt"), "utf8"),
      role,
    );
    const instructions = flow.prompts[role];
    if (role === "solver") {
      assert.match(instructions, /^Repair the reported vulnerability/u);
      assert.match(instructions, /return the PR description in pr_desc_md/u);
      assert.doesNotMatch(instructions, /supplied output path/u);
    } else if (role === "judge") {
      assert.match(instructions, /^You are the final review aggregator/u);
      assert.match(instructions, /from finding in the execution context/u);
      assert.doesNotMatch(instructions, /inputs_directory/u);
    } else {
      assert.ok(instructions.startsWith(text.trim()), role);
    }
  }

  const policyHelp = runLauncher(["policy", "--help"]);
  assert.match(policyHelp, /SECURITY\.md/u);
  const policyTarget = join(consumer, "policy-target");
  await mkdir(policyTarget);
  const policyPreflight = JSON.parse(
    runLauncher(
      ["policy", policyTarget, "--auth", "chatgpt", "--dry-run", "--json"],
      {
        ...process.env,
        CODEX_SECURITY_STATE_DIR: join(consumer, "policy-state"),
      },
    ),
  );
  assert.equal(
    policyPreflight.targetPath,
    join(await realpath(policyTarget), "SECURITY.md"),
  );
  assert.equal(policyPreflight.dryRun, true);
  assert.deepEqual(await readdir(policyTarget), []);

  await smokeScanArchive(consumer, launcher);

  const starterPath = join(consumer, "codex-security.yaml");
  const starter = JSON.parse(runLauncher(["init", "--json"]));
  // Compare file identities across symlink aliases and Windows short names.
  const canonicalStarterPath = await realpath(starterPath);
  assert.equal(await realpath(starter.path), canonicalStarterPath);
  const nestedDirectory = join(consumer, "settings");
  await mkdir(nestedDirectory);
  const nestedPath = join(nestedDirectory, "security.json");
  runLauncher(["init", nestedPath, "--json"]);
  const nestedConfig = await readJson(nestedPath);
  assert.equal(
    await realpath(resolve(nestedDirectory, nestedConfig.$schema)),
    await realpath(
      join(installedRoot, "schemas", "project-config.schema.json"),
    ),
  );

  await writeFile(nestedPath, JSON.stringify({ scan: { mode: "deep" } }));
  const info = (args) =>
    JSON.parse(
      runLauncher(["info", ...args, "--json"], {
        ...process.env,
        CODEX_SECURITY_PROJECT_CONFIG: starterPath,
      }),
    ).configuration;
  const fromEnv = info([]);
  assert.equal(await realpath(fromEnv.path), canonicalStarterPath);
  assert.equal(fromEnv.settings.mode, "standard");
  assert.equal(fromEnv.sources["scan.mode"], "default");
  const explicit = info(["-c", nestedPath]);
  assert.equal(await realpath(explicit.path), await realpath(nestedPath));
  assert.equal(explicit.settings.mode, "deep");
  assert.equal(explicit.sources["scan.mode"], "project");

  const publicationScan = join(consumer, "publication-scan");
  await cp(
    join(installedRoot, "_bundled_plugin", "examples", "completed-scan"),
    publicationScan,
    { recursive: true },
  );
  if (process.platform !== "win32") await chmod(publicationScan, 0o700);
  function runFromScan(...args) {
    return run(process.execPath, args, {
      cwd: publicationScan,
      capture: true,
      env: { ...process.env, PATH: "" },
    });
  }
  const trackingIds = runFromScan(
    join(installedRoot, "_bundled_plugin", "mcp", "helpers.mjs"),
    "validate-tracking-source",
    publicationScan,
  );
  assert.equal(trackingIds, "csf_852f90d6e1177502ff113d4a\n");
  const findings = await readFile(
    join(publicationScan, "findings.json"),
    "utf8",
  );
  assert.equal(runFromScan(launcher, "export", ".", ...jsonExport), findings);
  const sdkExport = `
    import { exportArtifact } from "@openai/codex-security";
    await exportArtifact({ source: { directory: "." }, format: "json", output: "-" });
  `;
  assert.equal(
    runFromScan("--input-type=module", "--eval", sdkExport),
    findings,
  );
  if (process.platform === "linux" || process.platform === "darwin") {
    const project = (format, ...args) =>
      runFromScan(
        launcher,
        "export",
        ".",
        "--output",
        "-",
        "--export-format",
        format,
        ...args,
      );
    const id = trackingIds.trim();
    assert.ok(project("csv").includes(id));
    assert.equal(
      JSON.parse(project("sarif")).runs[0].results[0].properties.findingId,
      id,
    );
    const template = join(consumer, "avit.csv");
    // Docker excludes CSV files from the build context. Supply local defaults.
    const columns =
      "Application,Requested by,Purpose of application,Types of sensitive data,List of compliance programs,Technology stack details,Application team,URLs to test,Assigned to,Assignment group,Risk rating,CWE category,Vulnerability ID,Steps to reproduce,Technical details";
    const defaults = columns.split(",").fill("Example").join(",");
    await writeFile(template, `${columns}\n${defaults}\n`);
    assert.ok(
      project("servicenow-avit", "--avit-template", template).includes(id),
    );
  }
  assert.match(runLauncher(["publish", "scan", "--help"]), /--skip-existing/u);
  const missingHistory = spawnSync(
    process.execPath,
    [
      launcher,
      "publish",
      "check",
      publicationScan,
      "--to",
      "linear",
      "--linear-team",
      "team-example",
      "--json",
    ],
    {
      cwd: consumer,
      encoding: "utf8",
      env: {
        ...process.env,
        CODEX_SECURITY_LINEAR_API_KEY: "",
        CODEX_SECURITY_STATE_DIR: join(consumer, "publication-state"),
      },
      timeout: PACKAGE_SMOKE_TIMEOUT_MS,
      windowsHide: true,
    },
  );
  assert.equal(missingHistory.status, 2, missingHistory.stderr);
  assert.match(missingHistory.stderr, /scan-history database does not exist/u);
  await assert.rejects(stat(join(consumer, "publication-state")), {
    code: "ENOENT",
  });

  const networkGuard = join(consumer, "reject-publication-network.cjs");
  await writeFile(
    networkGuard,
    'globalThis.fetch = async () => { throw new Error("Publication dry runs must not make network requests."); };\n',
  );
  const directPublicationText = run(
    process.execPath,
    [
      "--require",
      networkGuard,
      launcher,
      "publish",
      "scan",
      publicationScan,
      "--to",
      "linear",
      "--linear-team",
      "team-example",
      "--project",
      "project-example",
      "--linear-api-key",
      "lin_api_SYNTHETIC_INSTALLED_OVERRIDE",
      "--linear-assignee",
      "security@example.test",
      "--dry-run",
      "--json",
    ],
    {
      cwd: consumer,
      capture: true,
      env: {
        ...process.env,
        CODEX_SECURITY_STATE_DIR: join(consumer, "publication-state"),
        CODEX_SECURITY_LINEAR_API_KEY: "lin_api_SYNTHETIC_INSTALLED_ENV",
      },
    },
  );
  const publication = JSON.parse(directPublicationText);
  assert.equal(publication.scanId, "scan_example_001");
  assert.equal(publication.uploadId, publication.scanId);
  assert.deepEqual(publication.destination, {
    type: "linear",
    teamId: "team-example",
    projectId: "project-example",
  });
  assert.equal(publication.dryRun, true);
  assert.equal(publication.counts.findings, 1);
  assert.equal(publication.counts.created, 0);
  assert.match(publication.issues[0].title, /^\[Codex Security\]\[HIGH\] /u);
  assert.doesNotMatch(
    directPublicationText,
    /lin_api_|security@example\.test/u,
  );

  function runSmokeScript(script, args, options) {
    run(process.execPath, [join(packageRoot, "scripts", script), ...args], {
      cwd: consumer,
      ...options,
    });
  }

  let credentialLockState = join(consumer, "credential-lock-state");
  if (process.platform === "win32" && !process.versions.bun) {
    // Exercise a long SQLite guard while the canonical home fits the ACL tools' path limit.
    const state = join(await realpath(consumer), "credential-lock-state");
    const padding = Math.max(0, 240 - join(state, "codex-home").length - 1);
    credentialLockState = join(state, "x".repeat(padding));
  }
  runSmokeScript("fixtures/credential-lock.mjs", [
    pathToFileURL(join(installedRoot, "dist", "runtime.js")).href,
    credentialLockState,
  ]);

  runSmokeScript("fixtures/package-behavior.mjs", [installedRoot, consumer]);
  runSmokeScript("smoke-hosted-package.mjs", [installedRoot]);
  runSmokeScript("smoke-hosted-remediation.mjs", [installedRoot]);
  await smokeStackRun({ installedRoot, launcher, consumer, run });
  await smokeNestedDeepScanWorker(installedRoot, consumer, sdk);

  if (process.platform === "darwin" && process.arch === "arm64") {
    runSmokeScript("fixtures/package-review-items.mjs", [installedRoot], {
      env: { ...process.env, CODEX_MCP_NODE_PATH: process.execPath },
    });
  }

  runSmokeScript("fixtures/package-deep-scan.mjs", [installedRoot], {
    timeout: PACKAGE_SMOKE_DEEP_SCAN_TIMEOUT_MS,
  });

  console.log(
    `Validated installed ${packageManifest.name}@${packageManifest.version}: public import, NodeNext types, CLI, SDK lifecycle, credential locking, hosted scans, ${expectedPluginFiles.length} bundled plugin files, MCP initialization, bundled Codex version, and a nested worker without global codex.`,
  );
});
