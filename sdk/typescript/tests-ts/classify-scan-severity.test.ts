import { codexWithRun, jsonCodex } from "./support/codex.js";
import { sha256 } from "./support/finding-identity.js";
import { reseal, writePublicationFindings } from "./support/sealed-scan.js";
import { readJson, writeJson } from "./support/json.js";
import { spawnSync } from "node:child_process";
import {
  chmod,
  mkdir,
  readFile,
  realpath,
  rename,
  rm,
  symlink,
  writeFile,
} from "node:fs/promises";
import { delimiter, dirname, join } from "node:path";
import { afterEach, expect, test } from "bun:test";
import {
  classifyScanDirectorySeverity,
  type ClassifyScanSeverityOptions,
  classifyScanSeverityInternal,
  readScanSeverityClassification,
} from "../src/classify-scan-severity.js";
import { classifySeverity } from "../src/classify-severity.js";
import { Database } from "bun:sqlite";
import { loadContract } from "../src/contract.js";
import { workflowDigest } from "../src/finding-workflow.js";
import { defaultSeverityRubric } from "../src/default-severity-rubric.js";
import type { JsonObject } from "../src/config.js";
import type { Finding, FindingsDocument } from "../src/models.js";
import {
  prepareScanPublication,
  type PrepareScanPublicationOptions,
} from "../src/publication.js";
import { publishScanInternal } from "../src/publish.js";
import { resolvePluginPython, runWorkbench } from "../src/runtime.js";
import { copyCompletedScanFixture, PLUGIN_ROOT } from "./plugin-root.js";
import {
  completeFixtureScans,
  registerFixtureScans,
  copyRegisteredDraft,
} from "./support/workbench-fixtures.js";
import { scanRegistrationArguments } from "./support/workbench-command.js";
import { createApiTestFixtures } from "./support/temporary-directories.js";

const { temporaryDirectory, cleanup } = createApiTestFixtures(
  "classify-scan-",
  false,
);
const destination = { destination: "linear", teamId: "team-example" } as const;
afterEach(cleanup);

async function writeScanArtifacts(root: string, scanId = "scan_example_001") {
  const scanDirectory = join(root, "scan");
  await copyCompletedScanFixture(scanDirectory);
  if (process.platform !== "win32") await chmod(scanDirectory, 0o700);
  const findings = await writePublicationFindings(scanDirectory, scanId, 2);
  const rubricPath = join(root, "policy.md");
  await writeFile(
    rubricPath,
    "Assign Medium to bounded harm. Exclude administrative records.",
  );
  return { root, scanDirectory, rubricPath, findings, scanId };
}

async function fixture(scanId?: string, sharedEnvironment?: NodeJS.ProcessEnv) {
  const root = await temporaryDirectory();
  const artifacts = await writeScanArtifacts(root, scanId);
  const { scanDirectory, findings } = artifacts;
  const environment: NodeJS.ProcessEnv = sharedEnvironment ?? {
    ...process.env,
    CODEX_SECURITY_STATE_DIR: join(root, "state"),
  };
  return {
    ...artifacts,
    environment,
    query(sql: string) {
      using database = new Database(
        join(environment["CODEX_SECURITY_STATE_DIR"]!, "workbench.sqlite3"),
      );
      database.run("PRAGMA foreign_keys = ON");
      return database.query<Record<string, unknown>, []>(sql).all();
    },
    classify: (options: ClassifyScanSeverityOptions) =>
      classifyScanDirectorySeverity(scanDirectory, { environment, ...options }),
    preparePublication: (
      options: Pick<
        PrepareScanPublicationOptions,
        "findingIds" | "classification"
      > = {},
    ) =>
      prepareScanPublication(scanDirectory, {
        ...destination,
        environment,
        ...options,
      }),
    readClassification: (id: string, env = environment) =>
      readScanSeverityClassification(
        scanDirectory,
        id,
        findings,
        undefined,
        env,
      ),
  };
}

async function savedFixture() {
  const root = await temporaryDirectory();
  const repository = join(root, "repository");
  const caller = join(root, "caller");
  const scanDirectory = join(root, "scan");
  for (const directory of [repository, caller, scanDirectory])
    await mkdir(directory, { mode: 0o700 });
  const environment = {
    PATH: process.env["PATH"],
    SystemRoot: process.env["SystemRoot"],
    HOME: root,
    USERPROFILE: root,
    CODEX_HOME: join(root, "codex"),
    CODEX_SECURITY_STATE_DIR: join(root, "state"),
    CODEX_SECURITY_NO_UPDATE_NOTICE: "1",
  };
  const python = await resolvePluginPython({ environment });
  const workbench = { environment, python, pluginRoot: PLUGIN_ROOT };
  const registered = await runWorkbench(
    workbench,
    scanRegistrationArguments(repository, scanDirectory),
  );
  const scanId = registered["scanId"] as string;
  const artifacts = await writeScanArtifacts(root, scanId);
  const path = join(scanDirectory, "scan-manifest.json");
  const manifest = await readJson<{
    scan: {
      artifacts?: unknown;
      target: { kind: string; revision?: string };
    };
  }>(path);
  delete manifest.scan.artifacts;
  manifest.scan.target.kind = "directory_snapshot";
  delete manifest.scan.target.revision;
  await writeJson(path, manifest);
  await runWorkbench(workbench, ["complete-scan", "--scan-id", scanId]);
  return { ...artifacts, environment, repository, caller, python };
}

function assessment(finding: Finding, excluded = false) {
  return {
    findingId: finding.findingId,
    decision: excluded ? "excluded" : "assessed",
    level: excluded ? null : "medium",
    rubricLabel: excluded ? null : "MEDIUM",
    rationale: excluded
      ? "Administrative record"
      : "Only bounded impact is established.",
    confidence: "high",
    reviewTrigger: null,
  };
}
function classifier(finding: Finding, excluded = false) {
  return jsonCodex(() => assessment(finding, excluded));
}

test("classifies and reads a saved scan with an embedded NUL in its ID without Python", async () => {
  const prefix = await fixture("imported");
  const { environment, root, scanId, classify, readClassification } =
    await fixture("imported\0scan", prefix.environment);
  const withoutPython = {
    ...environment,
    PATH: dirname(Bun.which("node")!),
    PYTHON: join(root, "missing-python"),
  };
  const { scanId: classifiedScanId, ...classification } = await classify({
    environment: withoutPython,
    codex: recordingClassifier().codex,
  });
  expect(classifiedScanId).toBe(scanId);
  expect(await readClassification(scanId, withoutPython)).toEqual(
    classification,
  );
  expect(
    await prefix.readClassification("imported", withoutPython),
  ).toBeUndefined();
});

test("latest chooses the newest registered scan in the selected checkout while exact and prefix retain the earlier findings", async () => {
  const {
    scanId,
    scanDirectory,
    repository,
    caller,
    environment,
    python,
    rubricPath,
  } = await savedFixture();
  const root = await temporaryDirectory();
  const entries = await registerFixtureScans(python, environment, [
    { target: repository, scanDir: join(root, "latest") },
    { target: caller, scanDir: join(root, "foreign") },
  ]);
  for (const { scanId, scanDir } of entries)
    await copyRegisteredDraft(scanDir, scanId);
  await completeFixtureScans(python, environment, entries);
  const latest = entries[0]!;
  for (const [selector, id, dir, cwd] of [
    [scanId, scanId, scanDirectory, caller],
    [scanId.slice(0, 8), scanId, scanDirectory, caller],
    ["latest", latest.scanId, latest.scanDir, repository],
  ] as const) {
    const original = await loadContract(dir, { pluginRoot: PLUGIN_ROOT });
    const result = await classifyScanSeverityInternal(
      selector,
      {
        environment: { ...environment, PYTHON: python },
        rubricPath,
        codex: recordingClassifier().codex,
      },
      { currentDirectory: () => cwd },
    );
    expect(result.scanId).toBe(id);
    expect(result.assessments.map((a) => a.findingId)).toEqual(
      original.findings.findings.map((f) => f.findingId),
    );
    expect(await loadContract(dir, { pluginRoot: PLUGIN_ROOT })).toEqual(
      original,
    );
  }
});

test("saved scan artifacts cannot redirect knowledge-base reads", async () => {
  const { scanDirectory, root, rubricPath, classify } = await fixture();
  const alias = join(scanDirectory, "documents");
  await symlink(root, alias, "junction");
  await expect(
    classify({
      findingIds: [],
      rubricPath,
      knowledgeBasePaths: [join(alias, "policy.md")],
    }),
  ).rejects.toThrow(/symbolic link|directory link/i);
});

test("classifying a saved scan ID checks document links in its source directory", async () => {
  const { environment, repository, root, scanId } = await savedFixture();
  await symlink(root, join(repository, "documents"), "junction");
  const classify = (directory: string) =>
    classifyScanSeverityInternal(scanId, {
      environment,
      findingIds: [],
      rubricPath: join(directory, "documents", "policy.md"),
    });
  await expect(classify(repository)).rejects.toThrow(
    /symbolic link|directory link/i,
  );
  const moved = join(root, "moved");
  await rename(repository, moved);
  await expect(classify(moved)).rejects.toThrow("canonical path");
  await mkdir(repository);
  await expect(classify(moved)).rejects.toThrow("canonical path");
});

async function placeUntrustedNode(directory: string, marker: string) {
  const windows = process.platform === "win32";
  await writeFile(
    join(directory, windows ? "node.exe" : "node"),
    windows
      ? "invalid executable"
      : '#!/bin/sh\nprintf called > "$NODE_MARKER"\nexit 91\n',
    { mode: 0o700 },
  );
  return {
    PATH: [directory, dirname(Bun.which("node")!)].join(delimiter),
    NODE_MARKER: marker,
  };
}
test("severity helpers skip Node executables in the caller's enclosing checkout", async () => {
  const { root, environment, scanDirectory } = await fixture();
  const repository = join(root, "repository");
  const bin = join(repository, "bin");
  const cwd = join(repository, "nested");
  await mkdir(bin, { recursive: true });
  await mkdir(cwd);
  await mkdir(join(repository, ".git"));
  const marker = join(root, "untrusted-node-ran");
  const untrusted = await placeUntrustedNode(bin, marker);
  const entryPoint = new URL(
    "../src/classify-scan-severity.ts",
    import.meta.url,
  );
  const result = spawnSync(
    process.execPath,
    [
      "--eval",
      `import { classifyScanDirectorySeverity } from ${JSON.stringify(entryPoint.href)};
await classifyScanDirectorySeverity(${JSON.stringify(scanDirectory)}, { environment: process.env, findingIds: [] });`,
    ],
    {
      cwd,
      encoding: "utf8",
      env: { ...environment, ...untrusted },
    },
  );
  expect(result.status, result.stderr).toBe(0);
  await expect(readFile(marker)).rejects.toMatchObject({ code: "ENOENT" });
});

test.skipIf(process.platform === "win32")(
  "saved severity lookup from the CLI rejects a linked target Python before probing",
  async () => {
    const f = await savedFixture();
    const marker = join(f.root, "python-probed");
    const executable = join(f.repository, "python3");
    await writeFile(
      executable,
      `#!/bin/sh\nprintf probed > '${marker.replaceAll("'", "'\\''")}'\nprintf "codex-security-python-ok\\n"\n`,
      { mode: 0o700 },
    );
    const python = join(f.root, "linked-python");
    await symlink(executable, python);
    const environment = { ...f.environment, PYTHON: python };
    const cli = new URL("../src/cli.ts", import.meta.url);
    const result = spawnSync(
      process.execPath,
      [
        "--eval",
        `const { main } = await import(${JSON.stringify(cli.href)});
process.exitCode = await main(["classify-severity", "--scan", ${JSON.stringify(f.scanId.slice(0, 8))}, "--json"]);`,
      ],
      { cwd: f.caller, encoding: "utf8", env: environment },
    );
    await expect(readFile(marker)).rejects.toMatchObject({
      code: "ENOENT",
    });
    expect(result.status, result.stderr).toBe(2);
    expect(result.stderr).toContain(
      "PYTHON interpreter is unavailable or unusable",
    );
    await expect(
      readFile(join(f.scanDirectory, "severity-classification.json")),
    ).rejects.toMatchObject({ code: "ENOENT" });
  },
);

test("resolves latest and permits a missing checkout when assessing a saved scan", async () => {
  const f = await savedFixture();
  const options = {
    environment: f.environment,
    rubricPath: await realpath(f.rubricPath),
    codex: recordingClassifier().codex,
  };
  const latest = await classifyScanSeverityInternal("latest", options, {
    currentDirectory: () => f.repository,
  });
  expect(latest.scanId).toBe(f.scanId);
  await rm(f.repository, { recursive: true });
  const result = await classifyScanSeverityInternal(
    f.scanId,
    { ...options, reprocess: true },
    { currentDirectory: () => f.caller },
  );
  expect(result.assessments).toEqual(latest.assessments);
  await expect(
    classifyScanSeverityInternal(f.scanId, {
      ...options,
      expectedScanId: "another-scan",
    }),
  ).rejects.toThrow("does not match expectedScanId");
});

test("saved severity protects repository and caller tools across concurrent lookups", async () => {
  const results = await Promise.allSettled(
    (["repository", "caller"] as const).map(async (location) => {
      const f = await savedFixture();
      const marker = join(f.root, "node-probed");
      const untrusted = await placeUntrustedNode(f[location], marker);
      const environment = Object.freeze({
        ...f.environment,
        PYTHON: f.python,
        ...untrusted,
      });
      const result = await classifyScanSeverityInternal(
        location === "repository" ? f.scanId.slice(0, 8) : f.scanId,
        {
          codex: recordingClassifier().codex,
          environment,
          expectedScanId: f.scanId,
        },
        { currentDirectory: () => f.caller },
      );
      expect(result.scanId).toBe(f.scanId);
      expect(result.assessments).toHaveLength(f.findings.length);
      await expect(readFile(marker)).rejects.toMatchObject({ code: "ENOENT" });
    }),
  );
  for (const result of results)
    if (result.status === "rejected") throw result.reason;
});

function recordingClassifier() {
  const calls: string[] = [];
  const control = { failOn: "", failOnRun: 1, excluded: false };
  const codex = codexWithRun(async (prompt: string) => {
    const { finding } = JSON.parse(prompt.split("\n\n").at(-1)!) as {
      finding: Finding;
    };
    calls.push(finding.findingId);
    if (
      finding.findingId === control.failOn &&
      calls.filter((id) => id === finding.findingId).length ===
        control.failOnRun
    )
      throw new Error("Interrupted model call");
    return {
      finalResponse: JSON.stringify(assessment(finding, control.excluded)),
    };
  });
  return { codex, calls, control };
}

test("checkpoints each finding, resumes missing work, and reprocesses only the selection", async () => {
  const { findings, classify, preparePublication, readClassification, query } =
    await fixture();
  const { codex, calls, control } = recordingClassifier();
  const options = { codex };
  control.failOn = findings[1]!.findingId;
  control.failOnRun = 3;
  await expect(classify(options)).rejects.toThrow("Interrupted model call");
  expect(
    query("SELECT finding_id FROM scan_severity_assessments").map(
      (row) => row["finding_id"],
    ),
  ).toEqual([findings[0]!.findingId]);
  await expect(preparePublication()).rejects.toThrow("incomplete");
  control.failOn = "";
  calls.length = 0;
  const complete = await classify(options);
  expect(calls).toEqual(Array(3).fill(findings[1]!.findingId));
  expect(complete.assessments).toHaveLength(2);
  const { scanId: _scanId, ...assessment } = complete;
  expect(await readClassification(complete.scanId)).toEqual(assessment);
  const assessmentRows = () =>
    query("SELECT * FROM scan_severity_assessments ORDER BY finding_id");
  const rows = assessmentRows();
  calls.length = 0;
  expect((await classify(options)).assessments).toEqual(complete.assessments);
  expect(calls).toEqual([]);
  expect(assessmentRows()).toEqual(rows);

  control.excluded = true;
  const selected = {
    ...options,
    findingIds: [findings[0]!.findingId],
    reprocess: true,
  };
  const revised = await classify(selected);
  expect(calls).toEqual(Array(3).fill(findings[0]!.findingId));
  expect(revised.assessments[0]!.decision).toBe("excluded");
  const revisedRows = assessmentRows();
  expect(revisedRows).toHaveLength(2);
  expect(
    revisedRows.find((row) => row["finding_id"] === findings[1]!.findingId),
  ).toEqual(rows.find((row) => row["finding_id"] === findings[1]!.findingId));
  calls.length = 0;
  expect((await classify(options)).assessments[0]!.decision).toBe("excluded");
  expect(calls).toEqual([]);
  expect((await preparePublication()).issues).toHaveLength(1);

  control.failOn = findings[0]!.findingId;
  control.failOnRun = 2;
  await expect(classify(selected)).rejects.toThrow("Interrupted model call");
  // A failed forced vote retains the previous decision for inspection but
  // invalidates its scan-local run count for retry.
  expect(assessmentRows()).toEqual(
    revisedRows.map((row) =>
      row["finding_id"] === findings[0]!.findingId
        ? { ...row, classification_runs: null }
        : row,
    ),
  );
  await expect(preparePublication()).rejects.toThrow("incomplete");
});

test("concurrent assessments of recurring findings stay associated with their own scans", async () => {
  const first = await fixture();
  const second = await fixture("scan_example_002", first.environment);
  expect(first.findings[0]!.findingId).toBe(second.findings[0]!.findingId);
  const firstModel = recordingClassifier();
  const secondModel = recordingClassifier();
  secondModel.control.excluded = true;
  const [firstResult, secondResult] = await Promise.all([
    first.classify({
      rubricPath: first.rubricPath,
      codex: firstModel.codex,
    }),
    second.classify({
      rubricPath: second.rubricPath,
      codex: secondModel.codex,
    }),
  ]);
  for (const [scan, result] of [
    [first, firstResult],
    [second, secondResult],
  ] as const) {
    const { scanId, ...classification } = result;
    expect(await scan.readClassification(scanId, first.environment)).toEqual(
      classification,
    );
  }
  expect(
    (await first.preparePublication()).issues.map((issue) => issue.priority),
  ).toEqual([3, 3]);
  expect((await second.preparePublication()).issues).toEqual([]);
  for (const [f, model] of [
    [first, firstModel],
    [second, secondModel],
  ] as const) {
    expect(model.calls).toHaveLength(6);
    model.calls.length = 0;
    await f.classify({ rubricPath: f.rubricPath, codex: model.codex });
    expect(model.calls).toEqual([]);
  }
});

test("migration leaves unindexed legacy assessments incomplete until reclassified", async () => {
  const first = await fixture();
  const second = await fixture("scan_example_002", first.environment);
  const { query } = first;
  const { scanId, ...classification } = await first.classify({
    codex: recordingClassifier().codex,
  });
  query("DROP TABLE scan_severity_assessments");
  query(
    "ALTER TABLE scan_severity_classifications DROP COLUMN rubric_binding_json",
  );
  for (const table of [
    "finding_severity_assessments",
    "scan_severity_classifications",
  ]) {
    query(`ALTER TABLE ${table} DROP COLUMN classification_runs`);
  }
  query("DELETE FROM schema_migrations WHERE version IN (43, 52, 60)");
  expect(await first.readClassification(scanId)).toEqual({
    ...classification,
    classificationRuns: undefined,
    rubricRevision: undefined,
    rubricSha256: workflowDigest([defaultSeverityRubric]),
  });
  expect(
    query("SELECT version FROM schema_migrations WHERE version = 43"),
  ).toEqual([]);
  await second.classify({
    codex: recordingClassifier().codex,
  });
  await expect(first.readClassification(scanId)).rejects.toThrow("incomplete");
  expect(
    (
      await first.classify({
        codex: recordingClassifier().codex,
      })
    ).assessments,
  ).toEqual(classification.assessments);
  expect(
    query("SELECT version FROM schema_migrations WHERE version = 43"),
  ).toEqual([{ version: 43 }]);
});

test("changed rubric, context, or evidence invalidates matching checkpoints", async () => {
  const {
    root,
    scanDirectory,
    rubricPath,
    findings,
    classify,
    preparePublication,
    query,
  } = await fixture();
  const { codex, calls } = recordingClassifier();
  const options = { rubricPath, codex };
  await classify(options);
  const originalFindings = query("SELECT * FROM findings ORDER BY id");
  calls.length = 0;
  await writeFile(rubricPath, "Assign Medium to bounded metadata reads.");
  await classify(options);
  expect(calls).toHaveLength(6);
  const context = join(root, "context.md");
  await writeFile(context, "The system contains operational counters.");
  const withContext = { ...options, knowledgeBasePaths: [context] };
  await classify(withContext);
  calls.length = 0;
  await writeFile(context, "The counters include protected metadata.");
  await classify(withContext);
  expect(calls).toHaveLength(6);

  const findingPath = join(scanDirectory, "findings.json");
  const document = await readJson<FindingsDocument>(findingPath);
  document.findings[0]!.summary = "Additional evidence about the same finding.";
  await writeJson(findingPath, document);
  await reseal(scanDirectory);
  await expect(preparePublication()).rejects.toThrow("does not match");
  calls.length = 0;
  await classify(withContext);
  expect(calls).toEqual(Array(3).fill(findings[0]!.findingId));
  expect(query("SELECT * FROM findings ORDER BY id")).toEqual(originalFindings);
});

test("classification refuses to store workflow state inside sealed scan artifacts", async () => {
  const { environment, scanDirectory, classify } = await fixture();
  await expect(
    classify({
      environment: {
        ...environment,
        CODEX_SECURITY_STATE_DIR: join(scanDirectory, "state"),
      },
    }),
  ).rejects.toThrow("outside");
});

test("publishes a saved assessment only until the selection is emptied", async () => {
  const {
    environment,
    scanDirectory,
    rubricPath,
    findings,
    scanId,
    classify,
    preparePublication,
  } = await fixture();
  const before = await loadContract(scanDirectory, { pluginRoot: PLUGIN_ROOT });
  const classification = await classify({
    findingIds: [findings[1]!.findingId],
    rubricPath,
    codex: classifier(findings[1]!),
  });
  expect(classification.scanId).toBe(scanId);
  expect(classification.assessments).toHaveLength(1);
  const result = await publishScanInternal(
    scanDirectory,
    {
      ...destination,
      dryRun: true,
    },
    { environment },
  );
  expect(result.issues).toHaveLength(1);
  expect(result.issues![0]).toMatchObject({
    findingId: findings[1]!.findingId,
    priority: 3,
  });
  expect(result.issues![0]!.title).toContain("[MEDIUM]");
  expect(result.issues![0]!.description).toContain("**Severity:** HIGH");
  expect(result.issues![0]!.description).toContain(
    "Only bounded impact is established.",
  );
  expect(
    await loadContract(scanDirectory, { pluginRoot: PLUGIN_ROOT }),
  ).toEqual(before);
  await expect(
    preparePublication({ findingIds: [findings[0]!.findingId] }),
  ).rejects.toThrow("missing from");
  await classify({ findingIds: [] });
  expect((await preparePublication()).issues).toEqual([]);
});

test("publication accepts in-memory assessments and exact ID selections", async () => {
  const { rubricPath, findings, preparePublication } = await fixture();
  const classification = await classifySeverity([findings[0]!], {
    rubricPath,
    codex: classifier(findings[0]!),
  });
  const prepared = await preparePublication({ classification });
  expect(prepared.issues).toHaveLength(1);
  expect(prepared.issues[0]!.priority).toBe(3);
  expect(
    (await preparePublication({ findingIds: [findings[1]!.findingId] }))
      .issues[0]!.priority,
  ).toBe(2);
  expect((await preparePublication()).issues).toHaveLength(2);
  await expect(
    preparePublication({ findingIds: ["not-in-scan"] }),
  ).rejects.toThrow("belong");
});

test("failed or canceled reassessment leaves the last successful assessment intact", async () => {
  const { scanDirectory, rubricPath, findings, classify } = await fixture();
  await classify({
    codex: recordingClassifier().codex,
  });
  const path = join(scanDirectory, "severity-classification.json");
  const before = await readFile(path);
  await expect(
    classify({
      rubricPath,
      codex: classifier({ ...findings[0]!, findingId: "wrong" }),
    }),
  ).rejects.toThrow("invalid assessment");
  expect(await readFile(path)).toEqual(before);
  const controller = new AbortController();
  const stop = new Error("stop");
  const codex = jsonCodex(() => {
    controller.abort(stop);
    return assessment(findings[0]!);
  });
  await expect(
    classify({
      rubricPath,
      codex,
      signal: controller.signal,
    }),
  ).rejects.toBe(stop);
  expect(await readFile(path)).toEqual(before);
});

test("publication reads SQLite even when the JSON export is modified or symlinked", async () => {
  const { root, scanDirectory, findings, classify, preparePublication } =
    await fixture();
  await classify({ codex: recordingClassifier().codex });
  const path = join(scanDirectory, "severity-classification.json");
  await writeFile(path, "tampered");
  const priorities = async () =>
    (await preparePublication()).issues.map((issue) => issue.priority);
  expect(await priorities()).toEqual([3, 3]);
  const stale = await classifySeverity(
    [{ ...findings[0]!, summary: "Different report" }],
    { codex: classifier(findings[0]!) },
  );
  await expect(preparePublication({ classification: stale })).rejects.toThrow(
    "does not match",
  );
  await rm(path);
  const external = join(root, "outside.json");
  await writeFile(external, "external file");
  await symlink(external, path);
  expect(await priorities()).toEqual([3, 3]);
  await classify({
    codex: recordingClassifier().codex,
  });
  expect(await readFile(external, "utf8")).toBe("external file");
});

test.each(["list-scans", "get-scan"])(
  "forwards cancellation to a pending %s and propagates its error",
  async (method) => {
    const controller = new AbortController();
    const aborted = new Error("History request canceled");
    const operation = classifyScanSeverityInternal(
      "latest",
      { signal: controller.signal },
      {
        async runWorkbench(args, _input, signal): Promise<JsonObject> {
          if (args[0] !== method)
            return { scans: [{ scanId: "scan-example" }] };
          await Promise.resolve();
          controller.abort("Classification canceled");
          if (!signal?.aborted)
            throw new Error("History request still running");
          throw aborted;
        },
      },
    );
    await expect(operation).rejects.toBe(aborted);
  },
);
test("migrates existing databases without changing findings and reads older state without writes", async () => {
  const { classify, preparePublication, query } = await fixture();
  await classify({
    codex: recordingClassifier().codex,
  });
  const original = query("SELECT * FROM findings ORDER BY id");
  query("DROP TABLE scan_severity_assessments");
  query("DROP TABLE finding_severity_assessments");
  query("DROP TABLE scan_severity_classifications");
  query("DELETE FROM schema_migrations WHERE version IN (41, 43, 52, 60)");
  expect((await preparePublication()).issues).toHaveLength(2);
  expect(
    query("SELECT version FROM schema_migrations WHERE version = 41"),
  ).toEqual([]);
  await classify({
    codex: recordingClassifier().codex,
  });
  expect(
    query("SELECT version FROM schema_migrations WHERE version = 41"),
  ).toEqual([{ version: 41 }]);
  expect(query("SELECT * FROM findings ORDER BY id")).toEqual(original);
});

test("default rubric replaces legacy inherited assessments and respects custom policy changes", async () => {
  const { rubricPath, scanId, classify, readClassification, query } =
    await fixture();
  const { codex, calls } = recordingClassifier();
  const options = { codex };
  await classify(options);
  // Recreate the provenance emitted by the former no-rubric inheritance path.
  for (const table of [
    "scan_severity_assessments",
    "finding_severity_assessments",
  ]) {
    query(
      `UPDATE ${table} SET rubric_sha256 = NULL, source = 'existing-severity', level = 'high', rubric_label = NULL, confidence = NULL`,
    );
  }
  query(
    "UPDATE scan_severity_classifications SET rubric_sha256 = NULL, rubric_binding_json = NULL",
  );
  const legacy = await readClassification(scanId);
  expect(legacy?.assessments.map((a) => a.source)).toEqual([
    "existing-severity",
    "existing-severity",
  ]);
  calls.length = 0;
  const result = await classify(options);
  expect(calls).toHaveLength(6);
  expect(result.rubricSha256).toBe(sha256(defaultSeverityRubric));
  expect(result.rubricRevision).toBe(1);
  expect(result.assessments).toMatchObject([
    { source: "rubric", level: "medium" },
    { source: "rubric", level: "medium" },
  ]);
  expect(await readClassification(scanId)).toMatchObject({
    rubricSha256: result.rubricSha256,
    rubricRevision: result.rubricRevision,
  });
  calls.length = 0;
  query("UPDATE scan_severity_classifications SET rubric_binding_json = NULL");
  expect((await classify(options)).assessments).toEqual(result.assessments);
  expect(calls).toHaveLength(0);
  const custom = await classify({
    ...options,
    rubricPath,
  });
  expect(calls).toHaveLength(6);
  expect(custom.rubricSha256).not.toBe(result.rubricSha256);
  calls.length = 0;
  expect((await classify(options)).rubricSha256).toBe(result.rubricSha256);
  expect(calls).toHaveLength(6);
});

test("saved assessments bind their run count and invalidate changed or unrecorded counts", async () => {
  const { scanId, findings, classify, readClassification, query } =
    await fixture();
  const { codex, calls, control } = recordingClassifier();
  for (const [classificationRuns, expectedCalls] of [
    [1, 2],
    [1, 0],
    [10, 20],
  ]) {
    calls.length = 0;
    const result = await classify({
      codex,
      classificationRuns,
    });
    expect(calls).toHaveLength(expectedCalls!);
    expect(result.classificationRuns).toBe(classificationRuns);
    const saved = await readClassification(scanId);
    expect(saved?.classificationRuns).toBe(classificationRuns);
  }
  for (const table of [
    "scan_severity_classifications",
    "scan_severity_assessments",
    "finding_severity_assessments",
  ]) {
    query(`UPDATE ${table} SET classification_runs = NULL`);
  }
  expect(
    (await readClassification(scanId))?.classificationRuns,
  ).toBeUndefined();
  calls.length = 0;
  await classify({ codex });
  expect(calls).toHaveLength(6);
  expect((await readClassification(scanId))?.classificationRuns).toBe(3);
  calls.length = 0;
  control.failOn = findings[1]!.findingId;
  await expect(
    classify({
      codex,
      classificationRuns: 1,
    }),
  ).rejects.toThrow("Interrupted model call");
  await expect(readClassification(scanId)).rejects.toThrow("incomplete");
  calls.length = 0;
  control.failOn = "";
  await classify({
    codex,
    classificationRuns: 1,
  });
  expect(calls).toEqual([findings[1]!.findingId]);
});

test("a late review cannot replace a saved assessment of changed evidence", async () => {
  const { scanDirectory, findings, classify, preparePublication } =
    await fixture();
  const finding = findings[0]!;
  const path = join(scanDirectory, "findings.json");
  const options = { classificationRuns: 1, codex: recordingClassifier().codex };
  const late = codexWithRun(async () => {
    const document = await readJson<FindingsDocument>(path);
    document.findings[0]!.summary = "Updated evidence for the same finding.";
    await writeJson(path, document);
    await reseal(scanDirectory);
    await classify(options);
    return { finalResponse: JSON.stringify(assessment(finding, true)) };
  });

  await expect(
    classify({ ...options, findingIds: [finding.findingId], codex: late }),
  ).rejects.toThrow("Severity evidence changed");
  await preparePublication();
  const retry = recordingClassifier();
  await classify({ ...options, codex: retry.codex });
  expect(retry.calls).toEqual([]);
});

test.each([0, 1])(
  "a late refresh cannot replace a newer review selecting finding %i",
  async (selection) => {
    const { findings, classify, scanDirectory, preparePublication } =
      await fixture();
    const first = findings[0]!;
    const selected = findings[selection]!;
    const options = { classificationRuns: 1, reprocess: true };
    const late = codexWithRun(async () => {
      await classify({
        ...options,
        findingIds: [selected.findingId],
        codex: classifier(selected),
      });
      return { finalResponse: JSON.stringify(assessment(first, true)) };
    });
    await expect(
      classify({ ...options, findingIds: [first.findingId], codex: late }),
    ).rejects.toThrow("superseded");
    const saved = await readJson(
      join(scanDirectory, "severity-classification.json"),
    );
    expect(saved).toMatchObject({
      assessments: [{ findingId: selected.findingId, decision: "assessed" }],
    });
    expect((await preparePublication()).issues).toMatchObject([
      { findingId: selected.findingId, priority: 3 },
    ]);
  },
);

test("retrying an interrupted reprocess keeps only refreshed assessments", async () => {
  const { classify, readClassification, scanId, findings } = await fixture();
  const { codex, control, calls } = recordingClassifier();
  const options = { codex, classificationRuns: 1 };
  await classify(options);
  calls.length = 0;
  control.excluded = true;
  control.failOn = findings[1]!.findingId;
  await expect(classify({ ...options, reprocess: true })).rejects.toThrow(
    "Interrupted model call",
  );
  await expect(readClassification(scanId)).rejects.toThrow("incomplete");
  calls.length = 0;
  control.failOn = "";
  const { assessments } = await classify(options);
  expect(calls).toEqual([findings[1]!.findingId]);
  expect(assessments.map(({ decision }) => decision)).toEqual([
    "excluded",
    "excluded",
  ]);
  expect((await readClassification(scanId))!.assessments).toEqual(assessments);
});

test("retrying a failed result write needs no new model calls", async () => {
  const { classify, readClassification, scanId, scanDirectory } =
    await fixture();
  const { codex, calls } = recordingClassifier();
  const options = { codex, classificationRuns: 1 };
  const path = join(scanDirectory, "severity-classification.json");
  await mkdir(path);
  await expect(classify(options)).rejects.toThrow();
  expect(calls).toHaveLength(2);
  await expect(readClassification(scanId)).rejects.toThrow("incomplete");
  calls.length = 0;
  await rm(path, { recursive: true });
  const result = await classify(options);
  expect(calls).toHaveLength(0);
  expect(await readJson(path)).toEqual(result);
  expect((await readClassification(scanId))!.assessments).toEqual(
    result.assessments,
  );
});
