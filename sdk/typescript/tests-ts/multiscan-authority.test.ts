import { afterEach, expect, test } from "bun:test";
import { Database } from "bun:sqlite";
import {
  chmod,
  cp,
  mkdir,
  readFile,
  rename,
  rm,
  symlink,
  writeFile,
} from "node:fs/promises";
import { join, toNamespacedPath } from "node:path";
import { PLUGIN_ROOT as pluginRoot } from "./plugin-root.js";
import {
  loadContract,
  loadContractWithScanDirectory,
} from "../src/contract.js";
import {
  client,
  commit,
  git,
  repository,
  registeredCampaignResult,
  results,
  writeRepositoryTask,
  type MultiscanOptions,
} from "./support/multiscan.js";
import { reseal } from "./support/sealed-scan.js";
import { readJson, writeJson } from "./support/json.js";
import { scanRequestDigest, workflowDigest } from "../src/finding-workflow.js";
import { readRegisteredScanAuthority } from "../src/saved-scan-bootstrap.js";
import { runMultiscan } from "../src/multiscan.js";
import type { ScanOptions } from "../src/api.js";
import type { CodexSecurityConfig } from "../src/config.js";
import { TestClient, mockWorkbench } from "./support/api-client.js";
import { rejecting } from "./support/errors.js";
import { scanRuntimeDependencies } from "./support/api-events.js";
import { useTestDirectory } from "./support/temporary-directories.js";

const temporaryDirectory = useTestDirectory(afterEach, "multiscan-authority-");

test("campaign recovery distinguishes invalid registrations from unavailable history", async () => {
  const root = await temporaryDirectory();
  const read = () =>
    readRegisteredScanAuthority("out", {
      CODEX_SECURITY_STATE_DIR: root,
    });
  const db = new Database(join(root, "workbench.sqlite3"));
  try {
    db.run(
      "CREATE TABLE scans (scan_dir TEXT, id TEXT PRIMARY KEY, target_path TEXT, target_revision TEXT, status TEXT, seal_manifest_digest TEXT)",
    );
    db.run(
      "INSERT INTO scans VALUES ('out', NULL, 'repo', 'rev', 'running', NULL)",
    );
    expect(await read()).toBeUndefined();
    db.run("ALTER TABLE scans ADD COLUMN recipe_json TEXT");
    db.run("UPDATE scans SET recipe_json = '{}'");
    // A SQLite rowid table permits NULL in a TEXT PRIMARY KEY.
    await expect(read()).rejects.toThrow(
      "Invalid saved bulk scan registration",
    );
    db.run("UPDATE scans SET id = 'scan', status = 'unknown'");
    await expect(read()).rejects.toThrow(
      "Invalid saved bulk scan registration",
    );
    db.run("UPDATE scans SET status = 'failed', recipe_json = NULL");
    expect(await read()).toBeUndefined();
    db.run("UPDATE scans SET recipe_json = '[]'");
    await expect(read()).rejects.toThrow("Invalid saved bulk scan recipe");
    db.run(
      `UPDATE scans SET status = 'running', recipe_json = '{"extra":true}'`,
    );
    expect(await read()).toMatchObject({
      id: "scan",
      status: "running",
      seal_manifest_digest: null,
      recipe: { extra: true },
    });
    db.run(
      "UPDATE scans SET status = 'complete', seal_manifest_digest = 'sealed'",
    );
    expect(await read()).toMatchObject({
      status: "complete",
      seal_manifest_digest: "sealed",
    });
  } finally {
    db.close();
  }
});

async function fixture(
  outcome: "empty" | "interrupted" | "findings" = "empty",
) {
  const root = await temporaryDirectory();
  const { path: source, revision } = await repository(root, "source");
  const state = join(root, "state");
  const environment = { ...process.env, CODEX_SECURITY_STATE_DIR: state };
  const databasePath = join(state, "workbench.sqlite3");
  const inputPath = join(root, "repositories.csv");
  const outputDir = join(root, "campaign");
  const ledger = join(outputDir, "results.jsonl");
  const scanDir = join(outputDir, "artifacts/repo/attempt-1");
  const manifestPath = join(outputDir, "manifest.json");
  const writeRevision = (revision: string) =>
    writeRepositoryTask(inputPath, "repo", { path: source, revision });
  await writeRevision(revision);
  let runs = 0;
  const options: MultiscanOptions = {
    inputPath,
    outputDir,
    workers: 1,
    mode: "standard",
    maxAttempts: 1,
    environment,
    scanPrompt: "Original requested instructions.",
    config: { pluginPath: pluginRoot },
    createSecurity: (config) =>
      client(async (checkout, scan = {}) => {
        runs++;
        return registeredCampaignResult(
          environment,
          config,
          checkout,
          scan,
          outcome,
        );
      }),
  };
  const run = () => runMultiscan(options);
  async function expectCompleted(skipped = 0) {
    expect(await run()).toMatchObject({ completed: 1, skipped });
  }
  async function amendReceipt(fields: Record<string, unknown>) {
    const receipt = (await results(ledger)).at(-1)!;
    await writeFile(ledger, JSON.stringify({ ...receipt, ...fields }) + "\n");
  }
  return {
    root,
    source,
    databasePath,
    manifestPath,
    scanDir,
    ledger,
    writeRevision,
    amendReceipt,
    options,
    run,
    expectCompleted,
    runs: () => runs,
  };
}

test("a new campaign skips only the recorded attempts of a deleted one", async () => {
  const campaign = await fixture();
  const { options, ledger, root } = campaign;
  const artifacts = join(options.outputDir, "artifacts", "repo");
  const moved = join(root, "moved");
  for (const attempt of [1, 2, 3]) {
    await campaign.expectCompleted();
    expect(await results(ledger)).toMatchObject([
      { attempt, outputDir: join(artifacts, `attempt-${attempt}`) },
    ]);
    await campaign.expectCompleted(1);
    if (attempt === 1 && process.platform === "win32") {
      using db = new Database(campaign.databasePath);
      db.run("UPDATE scans SET scan_dir=? WHERE scan_dir=?", [
        toNamespacedPath(campaign.scanDir),
        campaign.scanDir,
      ]);
    }
    if (attempt === 2) await rename(options.outputDir, moved);
    else await rm(options.outputDir, { recursive: true });
  }

  // A crash after registration can leave an empty directory and no receipt.
  await rename(moved, options.outputDir);
  const second = join(artifacts, "attempt-2");
  for (const empty of [false, true]) {
    if (empty) {
      await rm(second, { recursive: true });
      await mkdir(second);
    }
    await rm(ledger);
    expect(await runMultiscan({ ...options, maxAttempts: 2 })).toMatchObject({
      completed: 0,
      failed: 1,
    });
    expect(await results(ledger)).toMatchObject([
      { attempt: 2, error: expect.stringContaining("--recover") },
    ]);
  }
  expect(campaign.runs()).toBe(3);
});

test("a new campaign ignores inaccessible attempts from other repositories", async () => {
  const { options, root, expectCompleted } = await fixture();
  await expectCompleted();
  await rm(options.outputDir, { recursive: true });
  const other = await repository(root, "other");
  await writeRepositoryTask(options.inputPath, "other", other);
  const artifacts = join(options.outputDir, "artifacts");
  await mkdir(artifacts, { recursive: true });
  const old = join(artifacts, "repo");
  await symlink(old, old, "junction");
  await expectCompleted();
});

test("concurrent campaigns retain independent invocation authority during reuse and recovery", async () => {
  const ambientState = process.env["CODEX_SECURITY_STATE_DIR"];
  const campaigns = await Promise.all([fixture(), fixture()]);
  const runBoth = async (skipped: number) => {
    await Promise.all(
      campaigns.map(({ expectCompleted }) => expectCompleted(skipped)),
    );
    expect(campaigns.map(({ runs }) => runs())).toEqual([1, 1]);
    expect(process.env["CODEX_SECURITY_STATE_DIR"]).toBe(ambientState);
  };
  await runBoth(0);
  await runBoth(1);
  let recovered = 0;
  for (const { ledger, options, scanDir } of campaigns) {
    const [receipt] = await results(ledger);
    await writeFile(ledger, "");
    options.recoverScan = async (path, { scanId }) => {
      recovered++;
      expect(path).toBe(scanDir);
      expect(receipt?.["scanId"]).toBe(scanId);
      return { alreadyCompleted: true, cost: null };
    };
  }
  await runBoth(0);
  expect(recovered).toBe(2);
});

function registration(databasePath: string, scanDir: string) {
  using database = new Database(databasePath, {
    readonly: process.platform !== "darwin",
    readwrite: process.platform === "darwin",
    create: false,
  });
  database.exec("PRAGMA query_only = ON");
  return database
    .query("SELECT id,target_revision FROM scans WHERE scan_dir=?")
    .get(scanDir) as { id: string; target_revision: string };
}

for (const registerOnly of [false, true]) {
  test.each([false, true])(
    `registered task recovery binds its revision with running=${registerOnly} retargeted=%p`,
    async (retargeted) => {
      const {
        run,
        source,
        writeRevision,
        options,
        databasePath,
        scanDir,
        manifestPath,
        amendReceipt,
      } = await fixture(registerOnly ? "interrupted" : "empty");
      expect(await run()).toMatchObject({
        completed: registerOnly ? 0 : 1,
        failed: registerOnly ? 1 : 0,
      });
      const registered = registration(databasePath, scanDir);
      let revision = registered.target_revision;
      if (retargeted) {
        await writeFile(
          join(source, "src/app.ts"),
          "export const value = 2;\n",
        );
        revision = commit(source);
        expect(revision).not.toBe(registered.target_revision);
        await writeRevision(revision);
        const campaign = await readJson<{ tasks: { revision: string }[] }>(
          manifestPath,
        );
        campaign.tasks[0]!.revision = revision;
        await writeJson(manifestPath, campaign);
      }
      await amendReceipt({
        revision,
        status: "failed",
        error: "Synthetic interruption after registration or completion.",
      });
      let recovered = 0;
      options.recoverScan = async (path, { scanId }) => {
        recovered++;
        expect(path).toBe(scanDir);
        expect(scanId).toBe(registered.id);
        if (!registerOnly) return { alreadyCompleted: true, cost: null };
        return undefined;
      };
      const freshRevisions: string[] = [];
      options.createSecurity = () =>
        client(async (checkout) => {
          freshRevisions.push(git(checkout, "rev-parse", "HEAD"));
          throw new Error(
            "Synthetic stop after preparing the requested fresh revision.",
          );
        });
      const needsFresh = retargeted || registerOnly;
      const outcome = await run();
      expect(recovered).toBe(retargeted ? 0 : 1);
      expect(freshRevisions).toEqual(needsFresh ? [revision] : []);
      expect(outcome).toMatchObject({
        completed: needsFresh ? 0 : 1,
        failed: needsFresh ? 1 : 0,
      });
    },
  );
}

test("a receipt cannot apply another scan mode's failure policy", async () => {
  const { options, run, amendReceipt, scanDir } = await fixture("findings");
  options.scanOptionsByMode = { deep: { failureSeverity: "high" } };
  expect(await run()).toMatchObject({ policyFailed: false });
  expect(await readJson(join(scanDir, "findings.json"))).toMatchObject({
    findings: [{ severity: { level: "high" } }],
  });
  await amendReceipt({ policyFailed: true });
  expect(await run()).toMatchObject({
    completed: 1,
    skipped: 1,
    policyFailed: false,
  });
});

test("a cleaned checkout preserves normalized campaign exclusions", async () => {
  const { options, expectCompleted, runs } = await fixture();
  options.scanOptionsByMode = {
    standard: { excludePaths: ["./vendor/", "vendor"] },
  };
  await expectCompleted();
  await expectCompleted(1);
  expect(runs()).toBe(1);
});

test("registered campaign reuses equivalent staged knowledge sources", async () => {
  const { root, options, run, expectCompleted, runs } = await fixture();
  const knowledge = join(root, "knowledge");
  await mkdir(knowledge);
  const document = join(knowledge, "context.md");
  await writeFile(document, "Original staged context.");
  options.knowledgeBasePaths = [knowledge];
  await expectCompleted();
  options.knowledgeBasePaths = [document, document];
  await expectCompleted(1);
  expect(runs()).toBe(1);
  await writeFile(document, "Changed staged context.");
  await expect(run()).rejects.toThrow("manifest does not match");
  expect(runs()).toBe(1);
});

function configurationDigest({
  scanOptionsByMode: scanOptions,
  config,
}: MultiscanOptions) {
  return workflowDigest({
    scanOptions,
    codex: config.codexOverrides,
    pluginPath: config.pluginPath,
    pythonPath: config.pythonPath,
  });
}

test.each(["prompt", "configuration", "legacy"] as const)(
  "registered campaign requires explicit recovery to replace unverified %s settings",
  async (kind) => {
    const campaign = await fixture();
    const { options, ledger, manifestPath } = campaign;
    await campaign.expectCompleted();
    if (kind === "legacy") {
      using database = new Database(campaign.databasePath);
      database.run(
        "UPDATE scans SET recipe_json = json_remove(recipe_json, '$.scanRequestDigest')",
      );
    } else {
      const manifest = await readJson<Record<string, unknown>>(manifestPath);
      if (kind === "prompt") {
        options.scanPrompt = "Different requested instructions.";
        manifest["scanPrompt"] = options.scanPrompt;
      } else {
        options.config.codexOverrides = { analytics: { enabled: false } };
        manifest["configurationDigest"] = configurationDigest(options);
      }
      await writeJson(manifestPath, manifest);
    }
    const receipt = await readFile(ledger);
    await expect(campaign.run()).rejects.toThrow("--recover");
    expect(campaign.runs()).toBe(1);
    expect(await readFile(ledger)).toEqual(receipt);
    options.recoverScan = rejecting(
      "Unverified settings must not reach recovery.",
    );
    await campaign.expectCompleted();
    expect(campaign.runs()).toBe(2);
  },
);

for (const kind of ["scan ID", "manifest seal"] as const) {
  test.each([false, true])(
    `an unregistered ${kind} cannot authorize reuse (recover=%p)`,
    async (recover) => {
      const { options, amendReceipt, expectCompleted, runs, scanDir } =
        await fixture();
      await expectCompleted();
      if (kind === "scan ID") await amendReceipt({ scanId: "different-scan" });
      else {
        const path = join(scanDir, "scan-manifest.json");
        const scan = await readJson<{ scan: Record<string, unknown> }>(path);
        scan.scan["extensions"] = { syntheticChanged: true };
        await writeJson(path, scan);
        // The bundle is still internally sealed, but no longer the registered manifest bytes.
        await loadContract(scanDir, { pluginRoot });
      }
      if (recover)
        options.recoverScan = rejecting(
          "Unverified results must not reach recovery.",
        );
      await expectCompleted();
      expect(runs()).toBe(2);
    },
  );
}

test.skipIf(process.platform === "win32")(
  "a cleaned checkout preserves physical scope identity",
  async () => {
    const {
      source,
      writeRevision,
      options,
      expectCompleted,
      run,
      runs,
      manifestPath,
    } = await fixture();
    for (const name of ["child", "src"]) {
      const dir = join(source, "nested", name);
      await mkdir(dir, { recursive: true });
      await writeFile(join(dir, "file.ts"), "export {};\n");
    }
    await symlink("nested/child", join(source, "alias"));
    await writeRevision(commit(source));
    delete options.scanPrompt;
    options.scanOptionsByMode = { standard: { target: ["alias/../src"] } };
    await expectCompleted();
    await expectCompleted(1);
    options.scanOptionsByMode.standard = { target: ["src"] };
    const manifest = await readJson<Record<string, unknown>>(manifestPath);
    manifest["configurationDigest"] = configurationDigest(options);
    await writeJson(manifestPath, manifest);
    await expect(run()).rejects.toThrow("--recover");
    expect(runs()).toBe(1);
    options.recoverScan = async () => undefined;
    await expectCompleted();
    expect(runs()).toBe(2);
  },
);

test("a saved batch reservation can be reused with a smaller or absent invocation budget", async () => {
  const { options, expectCompleted, runs } = await fixture();
  options.maxTotalCostUsd = 6;
  await expectCompleted();
  options.maxTotalCostUsd = 3;
  await expectCompleted(1);
  delete options.maxTotalCostUsd;
  await expectCompleted(1);
  expect(runs()).toBe(1);
});

test.each([
  [undefined, false],
  [6, false],
  [6, true],
] as const)(
  "SDK registration records the same complete request identity used by campaign reuse (budget: %s, alias: %s)",
  async (maxCostUsd, alias) => {
    const root = await temporaryDirectory();
    const repository = join(root, "repository"),
      home = join(root, "home"),
      outputDir = join(root, "scan");
    for (const path of [repository, home, outputDir])
      await mkdir(path, { mode: 0o700 });
    const config: CodexSecurityConfig = {
      pluginPath: pluginRoot,
      codexOverrides: {
        analytics: { enabled: false },
        shell_environment_policy: { inherit: "none" },
      },
    };
    const options: ScanOptions = {
      outputDir,
      mode: "standard",
      maxCostUsd,
      scanPrompt: "Supplied discovery instructions.",
      validationPrompt: "Supplied verification instructions.",
      postScanPrompt: "Supplied reporting instructions.",
    };
    if (alias) {
      const src = join(repository, "src");
      await mkdir(src);
      await symlink(src, join(repository, "alias"), "junction");
      options.target = ["alias"];
      options.excludePaths = ["alias/skip"];
    }
    let recipe: Record<string, unknown> | undefined;
    const client = new TestClient(config, {
      environment: {
        CODEX_HOME: home,
        CODEX_SECURITY_STATE_DIR: join(root, "state"),
      },
      ...scanRuntimeDependencies(home, outputDir),
      runWorkbench: async (_runtime, args, input) => {
        if (args[0] === "register-cli-scan") recipe = JSON.parse(input!).recipe;
        return mockWorkbench(args, input);
      },
      createCodex: async () => ({
        startThread: () => ({
          id: null,
          runStreamed: rejecting("synthetic stop after registration"),
        }),
      }),
    });
    try {
      await expect(client.run(repository, options)).rejects.toThrow(
        "synthetic stop after registration",
      );
      if (alias)
        expect(recipe?.["excludePaths"]).toEqual(["alias/skip", "src/skip"]);
      const target = alias
        ? { paths: [join(repository, "alias")] }
        : "repository";
      expect(recipe?.["scanRequestDigest"]).toBe(
        workflowDigest({ config, options: { ...options, target } }),
      );
      expect(recipe?.["maxCostUsd"]).toBe(maxCostUsd);
      if (maxCostUsd === undefined)
        expect(recipe).not.toHaveProperty("scanRequestMaxCostUsd");
      else expect(recipe?.["scanRequestMaxCostUsd"]).toBe(maxCostUsd);
      expect(recipe?.["scanRequestDigest"]).not.toBe(
        scanRequestDigest(
          config,
          {
            ...options,
            validationPrompt: "Different verification instructions.",
          },
          repository,
        ),
      );
    } finally {
      await client.close();
    }
  },
);

test.each([
  "duplicate-resolved",
  "active-id",
  "active-candidate",
  "nested-legacy",
  "reachability-legacy",
  "duplicate-legacy-catalog",
  "partial",
  "failed",
  "canceled",
  "interrupted",
] as const)("checks sealed recovery coverage for %s", async (kind) => {
  const root = await temporaryDirectory();
  const scanDir = join(root, "scan");
  await cp(join(pluginRoot, "examples/legacy-completed-scan"), scanDir, {
    recursive: true,
  });
  await chmod(scanDir, 0o700);
  const read = (name: string) =>
    readJson<ReturnType<typeof JSON.parse>>(join(scanDir, name + ".json"));
  const manifest = await read("scan-manifest"),
    coverage = await read("coverage"),
    findings = await read("findings");
  coverage.completeness = "partial";
  if (kind === "duplicate-resolved")
    coverage.resolvedDeferred = [
      { id: "task", reason: "Closed once." },
      { id: "task", reason: "Closed twice." },
    ];
  else if (kind === "active-id" || kind === "active-candidate") {
    coverage.resolvedDeferred = [{ id: "task", reason: "Closed." }];
    coverage.deferred = [
      {
        id: kind === "active-id" ? "task" : "other-task",
        ...(kind === "active-candidate" ? { candidateId: "task" } : {}),
        reason: "Still open.",
      },
    ];
  } else if (kind === "nested-legacy")
    findings.findings[0].attackPath = {
      dataFlow: { summary: "Saved path", evidenceRefs: ["missing-evidence"] },
    };
  else if (kind === "reachability-legacy")
    findings.findings[0].attackPath = {
      reachability: {
        summary: "Saved reachability",
        evidence_refs: ["missing-evidence"],
      },
    };
  else if (kind === "duplicate-legacy-catalog") {
    findings.findings[0].code_evidence = [
      { id: "same", code: "a()" },
      { id: "same", code: "b()" },
    ];
    findings.findings[0].root_cause = {
      summary: "Saved cause",
      evidence_refs: ["same", "missing"],
    };
  } else {
    manifest.scan.status = kind === "partial" ? "completed" : kind;
    coverage.deferred = [
      { id: "still-open", reason: "Retained work after stop." },
    ];
    coverage.surfaces[0].disposition = "needs_follow_up";
  }
  await writeJson(join(scanDir, "coverage.json"), coverage);
  await writeJson(join(scanDir, "findings.json"), findings);
  await reseal(scanDir, manifest);
  const before = await readFile(join(scanDir, "findings.json"));
  const loaded = loadContractWithScanDirectory(scanDir, {
    pluginRoot,
    validateRecoveryCoverage: true,
  });
  if (
    kind === "duplicate-resolved" ||
    kind === "active-id" ||
    kind === "active-candidate"
  ) {
    await expect(loaded).rejects.toThrow(/resolved deferred|still active/);
  } else await loaded;
  expect(await readFile(join(scanDir, "findings.json"))).toEqual(before);
});
