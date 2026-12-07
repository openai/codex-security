import { Database } from "bun:sqlite";
import { afterEach, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import {
  mkdir,
  readFile,
  realpath,
  rename,
  rm,
  symlink,
  writeFile,
} from "node:fs/promises";
import { delimiter, dirname, join } from "node:path";
import { setImmediate as nextTurn } from "node:timers/promises";
import {
  classifyScanDirectorySeverity,
  type ClassifyScanSeverityOptions,
  classifyScanSeverityInternal,
  readScanSeverityClassification,
} from "../src/classify-scan-severity.js";
import { classifySeverity } from "../src/classify-severity.js";
import { loadContract } from "../src/contract.js";
import { defaultSeverityRubric } from "../src/default-severity-rubric.js";
import {
  prepareScanPublication,
  type PrepareScanPublicationOptions,
} from "../src/publication.js";
import { publishScanInternal } from "../src/publish.js";
import { resolvePluginPython } from "../src/runtime.js";
import { PLUGIN_ROOT } from "./plugin-root.js";
import {
  assessment,
  severityModel,
  severityInput,
} from "./support/severity-model.js";
import { jsonCodex } from "./support/codex.js";
import { sha256 } from "./support/finding-identity.js";
import {
  completeFixtureScans,
  registerFixtureScans,
  copyRegisteredDraft,
} from "./support/workbench-fixtures.js";
import { readJson, writeJson } from "./support/json.js";
import type { FindingsDocument } from "../src/models.js";
import { copyPublicationScan } from "./support/publication-history.js";
import { reseal } from "./support/sealed-scan.js";
import { createApiTestFixtures } from "./support/temporary-directories.js";

const { temporaryDirectory, cleanup } = createApiTestFixtures(
  "classify-scan-",
  false,
);
afterEach(cleanup);
const destination = { destination: "linear", teamId: "team-example" } as const;
const policy = "Assign Medium to bounded harm. Exclude administrative records.";
const rationale = "Only bounded impact is established.";
const runFailure = "Interrupted model call";
const exportPath = (dir: string) => join(dir, "severity-classification.json");
const seal = (scanDirectory: string) =>
  loadContract(scanDirectory, { pluginRoot: PLUGIN_ROOT });

function model() {
  const control = { failAt: -1, excluded: false };
  const { codex, calls } = severityModel((ordinal, id) => {
    if (ordinal === control.failAt) throw new Error(runFailure);
    return assessment(id, control.excluded ? null : "medium");
  });
  const called = () =>
    calls.splice(0).map((call) => severityInput(call).finding.findingId);
  return { called, control, codex };
}

async function fixture(newId?: string, sharedEnvironment?: NodeJS.ProcessEnv) {
  const root = await temporaryDirectory();
  const scanDirectory = join(root, "scan");
  const scanId = newId ?? "scan_example_001";
  const findings = await copyPublicationScan(scanDirectory, scanId, 2);
  const rubricPath = join(root, "policy.md");
  await writeFile(rubricPath, policy);
  const environment = sharedEnvironment ?? {
    ...process.env,
    CODEX_SECURITY_STATE_DIR: join(root, "state"),
  };
  const db = join(
    environment["CODEX_SECURITY_STATE_DIR"]!,
    "workbench.sqlite3",
  );
  const { called, control, codex } = model();
  return {
    root,
    scanDirectory,
    scanId,
    rubricPath,
    findings,
    environment,
    called,
    control,
    codex,
    ids: [findings[0]!.findingId, findings[1]!.findingId] as [string, string],
    path: exportPath(scanDirectory),
    query(sql: string) {
      using database = new Database(db, { readwrite: true, create: false });
      database.run("PRAGMA foreign_keys = ON");
      return database.query<Record<string, unknown>, []>(sql).all();
    },
    classify: (options: ClassifyScanSeverityOptions = {}) =>
      classifyScanDirectorySeverity(scanDirectory, {
        environment,
        codex,
        ...options,
      }),
    publish: (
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
    read: (env: NodeJS.ProcessEnv = environment) =>
      readScanSeverityClassification(
        scanDirectory,
        scanId,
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
  for (const path of [repository, caller]) await mkdir(path, { mode: 0o700 });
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
  const record = async (...entries: { target: string; scanDir: string }[]) => {
    const scans = await registerFixtureScans(python, environment, entries);
    for (const { scanDir, scanId } of scans)
      await copyRegisteredDraft(scanDir, scanId);
    await completeFixtureScans(python, environment, scans);
    return Promise.all(
      scans.map(async ({ scanDir, scanId }) => ({
        id: scanId,
        dir: scanDir,
        findings: (
          await readJson<FindingsDocument>(join(scanDir, "findings.json"))
        ).findings,
      })),
    );
  };
  const [first] = await record({
    target: repository,
    scanDir: join(root, "first"),
  });
  const rubricPath = join(root, "policy.md");
  await writeFile(rubricPath, policy);
  return {
    root,
    repository,
    caller,
    environment,
    python,
    record,
    first: first!,
    rubricPath,
  };
}

test("saved classifications distinguish embedded NUL and prefix IDs without Python", async () => {
  const prefix = await fixture("imported");
  const embedded = await fixture("imported\0scan", prefix.environment);
  const environment = {
    ...prefix.environment,
    PATH: dirname(Bun.which("node")!),
    PYTHON: join(prefix.root, "missing-python"),
  };
  const { scanId, ...classification } = await embedded.classify({
    environment,
  });
  expect(scanId).toBe("imported\0scan");
  expect(await prefix.read(environment)).toBeUndefined();
  expect(await embedded.read(environment)).toEqual(classification);
});

test("saved scan artifacts cannot redirect knowledge-base reads", async () => {
  const f = await fixture();
  const alias = join(f.scanDirectory, "documents");
  await symlink(f.root, alias, "junction");
  await expect(
    f.classify({
      findingIds: [],
      rubricPath: f.rubricPath,
      knowledgeBasePaths: [join(alias, "policy.md")],
    }),
  ).rejects.toThrow(/symbolic link|directory link/i);
  expect(existsSync(f.path)).toBe(false);
});

test("a rubric link inside a saved source is refused before and after the source moves", async () => {
  const { environment, repository, root, first } = await savedFixture();
  await symlink(root, join(repository, "documents"), "junction");
  const classify = (dir: string) =>
    classifyScanSeverityInternal(first.id, {
      environment,
      findingIds: [],
      rubricPath: join(dir, "documents", "policy.md"),
    });
  await expect(classify(repository)).rejects.toThrow(
    /symbolic link|directory link/i,
  );
  const moved = join(root, "moved");
  await rename(repository, moved);
  await expect(classify(moved)).rejects.toThrow("canonical path");
  await mkdir(repository);
  await expect(classify(moved)).rejects.toThrow("canonical path");
  expect(existsSync(exportPath(first.dir))).toBe(false);
});

async function untrustedNode(directory: string, marker: string) {
  const windows = process.platform === "win32";
  await writeFile(
    join(directory, windows ? "node.exe" : "node"),
    windows
      ? "synthetic invalid executable"
      : '#!/bin/sh\nprintf called > "$NODE_MARKER"\nexit 91\n',
    { mode: 0o700 },
  );
  return {
    PATH: [directory, dirname(Bun.which("node")!)].join(delimiter),
    NODE_MARKER: marker,
  };
}

function fromCaller(cwd: string, env: NodeJS.ProcessEnv, source: string) {
  return spawnSync(process.execPath, ["--eval", source], {
    cwd,
    env,
    encoding: "utf8",
  });
}

test("severity helpers skip Node in the enclosing checkout of a nested caller", async () => {
  const f = await fixture();
  const repository = join(f.root, "repository");
  const bin = join(repository, "bin"),
    cwd = join(repository, "nested");
  await mkdir(bin, { recursive: true });
  await mkdir(cwd);
  await mkdir(join(repository, ".git"));
  const marker = join(f.root, "untrusted-node-ran");
  const env = { ...f.environment, ...(await untrustedNode(bin, marker)) };
  const module = new URL("../src/classify-scan-severity.ts", import.meta.url)
    .href;
  const result = fromCaller(
    cwd,
    env,
    `import {classifyScanDirectorySeverity} from ${JSON.stringify(module)};
 await classifyScanDirectorySeverity(${JSON.stringify(f.scanDirectory)}, {findingIds: []});`,
  );
  expect(result.status, result.stderr).toBe(0);
  expect(existsSync(marker)).toBe(false);
  expect(await f.read()).toMatchObject({ assessments: [] });
});

test.skipIf(process.platform === "win32")(
  "saved lookup rejects direct and linked target Python before probing",
  async () => {
    const { root, repository, caller, environment, first } =
      await savedFixture();
    const marker = join(root, "python-probed"),
      executable = join(repository, "python3"),
      link = join(root, "linked-python");
    await writeFile(
      executable,
      `#!/bin/sh\nprintf probed > '${marker.replaceAll("'", "'\\''")}'\nprintf "codex-security-python-ok\\n"\n`,
      { mode: 0o700 },
    );
    await symlink(executable, link);
    const message = "PYTHON interpreter is unavailable or unusable";
    await expect(
      classifyScanSeverityInternal(
        first.id,
        { environment: { ...environment, PYTHON: executable } },
        { currentDirectory: () => caller },
      ),
    ).rejects.toThrow(message);
    const cli = new URL("../src/cli.ts", import.meta.url).href;
    const args = [
      "classify-severity",
      "--scan",
      first.id.slice(0, 8),
      "--json",
    ];
    const result = fromCaller(
      caller,
      { ...environment, PYTHON: link },
      `const {main}=await import(${JSON.stringify(cli)});
 process.exitCode=await main(${JSON.stringify(args)});`,
    );
    expect(result.status, result.stderr).toBe(2);
    expect(result.stderr).toContain(message);
    expect(existsSync(marker)).toBe(false);
    expect(existsSync(exportPath(first.dir))).toBe(false);
  },
);

test("concurrent saved classifications protect both the target and caller from Node probes", async () => {
  const results = await Promise.allSettled(
    (["repository", "caller"] as const).map(async (location) => {
      const f = await savedFixture();
      const marker = join(f.root, "node-probed");
      const env = {
        ...f.environment,
        PYTHON: f.python,
        ...(await untrustedNode(f[location], marker)),
      };
      const result = await classifyScanSeverityInternal(
        f.first.id,
        { codex: model().codex, environment: env },
        { currentDirectory: () => f.caller },
      );
      expect(result.scanId).toBe(f.first.id);
      expect(result.assessments.map((a) => a.findingId)).toEqual(
        f.first.findings.map((f) => f.findingId),
      );
      expect(existsSync(marker)).toBe(false);
    }),
  );
  for (const result of results)
    if (result.status === "rejected") throw result.reason;
});

test("ID and prefix select an older scan while latest stays in its checkout despite a newer scan elsewhere", async () => {
  const {
    root,
    first,
    record,
    repository,
    caller,
    environment,
    python,
    rubricPath,
  } = await savedFixture();
  const [latest, foreign] = await record(
    { target: repository, scanDir: join(root, "latest") },
    { target: caller, scanDir: join(root, "foreign") },
  );
  const options = {
    environment: Object.freeze({ ...environment, PYTHON: python }),
    rubricPath: await realpath(rubricPath),
    codex: model().codex,
  };
  await expect(
    classifyScanSeverityInternal(first.id, {
      ...options,
      expectedScanId: latest!.id,
    }),
  ).rejects.toThrow("does not match expectedScanId");
  expect(existsSync(exportPath(first.dir))).toBe(false);
  const check = async (selector: string, scan: typeof first, cwd: string) => {
    const before = await seal(scan.dir);
    const result = await classifyScanSeverityInternal(
      selector,
      { ...options, expectedScanId: scan.id },
      { currentDirectory: () => cwd },
    );
    expect(result.scanId).toBe(scan.id);
    expect(result.assessments.map((a) => a.findingId)).toEqual(
      scan.findings.map((f) => f.findingId),
    );
    expect(await seal(scan.dir)).toEqual(before);
  };
  await check(first.id, first, caller);
  await check(first.id.slice(0, 8), first, caller);
  await check("latest", latest!, repository);
  await rm(repository, { recursive: true });
  await check(first.id, first, caller);
  expect(existsSync(exportPath(foreign!.dir))).toBe(false);
});

test.each([
  ["exact ID", "scan-example", ["get-scan"]],
  ["latest listing", "latest", ["list-scans"]],
  ["latest scan", "latest", ["list-scans", "get-scan"]],
] as const)(
  "cancels the pending %s lookup and preserves its terminal error",
  async (_, selector, sequence) => {
    const controller = new AbortController();
    const reason = new Error("Classification canceled");
    const cancelled = new Error("History request aborted", { cause: reason });
    cancelled.name = "AbortError";
    const calls: string[] = [];
    const operation = classifyScanSeverityInternal(
      selector,
      { signal: controller.signal },
      {
        runWorkbench: async (args, _input, signal) => {
          calls.push(args[0]!);
          if (calls.length < sequence.length)
            return { scans: [{ scanId: "scan-example" }] };
          await nextTurn();
          controller.abort(reason);
          expect(signal).toBe(controller.signal);
          expect(signal?.reason).toBe(reason);
          await nextTurn();
          throw cancelled;
        },
      },
    );
    await expect(operation).rejects.toBe(cancelled);
    expect(calls).toEqual([...sequence]);
  },
);

test("classification rejects another expected ID and state inside sealed artifacts", async () => {
  const f = await fixture();
  await expect(f.classify({ expectedScanId: "another" })).rejects.toThrow(
    "do not match",
  );
  const path = join(f.scanDirectory, "state");
  await expect(
    f.classify({
      environment: { ...f.environment, CODEX_SECURITY_STATE_DIR: path },
    }),
  ).rejects.toThrow("outside");
  expect(f.called()).toEqual([]);
  expect(existsSync(f.path)).toBe(false);
  expect(existsSync(path)).toBe(false);
});

const assessments =
  "SELECT * FROM scan_severity_assessments ORDER BY finding_id";
const findings = "SELECT * FROM findings ORDER BY id";
const assessmentTables = [
  "scan_severity_assessments",
  "finding_severity_assessments",
];
const classificationTables = [
  ...assessmentTables,
  "scan_severity_classifications",
];

test("resume reuses completed votes and a failed selected reprocess preserves the previous assessment", async () => {
  const f = await fixture();
  const [first, second] = f.ids;
  f.control.failAt = 6;
  await expect(f.classify()).rejects.toThrow(runFailure);
  expect(f.called()).toEqual([first, first, first, second, second, second]);
  expect(f.query(assessments)).toMatchObject([
    { finding_id: first, level: "medium" },
  ]);
  await expect(f.publish()).rejects.toThrow("incomplete");
  expect(existsSync(f.path)).toBe(false);
  f.control.failAt = -1;
  const { scanId, ...complete } = await f.classify();
  expect(scanId).toBe(f.scanId);
  expect(f.called()).toEqual([second, second, second]);
  expect(complete.assessments.map((a) => a.findingId)).toEqual(f.ids);
  expect(await f.read()).toEqual(complete);
  const rows = f.query(assessments);
  expect((await f.classify()).assessments).toEqual(complete.assessments);
  expect(f.called()).toEqual([]);
  expect(f.query(assessments)).toEqual(rows);

  f.control.excluded = true;
  const selected = { findingIds: [first], reprocess: true };
  const revised = await f.classify(selected);
  expect(f.called()).toEqual([first, first, first]);
  expect(revised.assessments).toMatchObject([
    { findingId: first, decision: "excluded" },
  ]);
  const after = f.query(assessments);
  expect(after).toHaveLength(2);
  expect(after).toContainEqual(
    rows.find((row) => row["finding_id"] === second)!,
  );
  expect((await f.classify()).assessments).toEqual([
    revised.assessments[0]!,
    complete.assessments[1]!,
  ]);
  expect(f.called()).toEqual([]);
  expect((await f.publish()).issues).toMatchObject([
    { findingId: second, priority: 3 },
  ]);
  const bytes = await readFile(f.path);
  f.control.failAt = 2;
  await expect(f.classify(selected)).rejects.toThrow(runFailure);
  expect(f.called()).toEqual([first, first]);
  expect(f.query(assessments)).toEqual(after);
  expect(await readFile(f.path)).toEqual(bytes);
});

test.each([
  ["concurrent with shared rubric", true, policy],
  [
    "concurrent with different rubrics",
    true,
    "Exclude administrative findings.",
  ],
  ["sequential with shared rubric", false, policy],
] as const)(
  "keeps recurring findings bound to each scan (%s)",
  async (_, concurrent, secondPolicy) => {
    const a = await fixture(),
      b = await fixture("scan_example_002", a.environment);
    expect(b.ids).toEqual(a.ids);
    b.control.excluded = true;
    await writeFile(b.rubricPath, secondPolicy);
    const classify = (f: typeof a) => f.classify({ rubricPath: f.rubricPath });
    const [first, second] = concurrent
      ? await Promise.all([classify(a), classify(b)])
      : [await classify(a), await classify(b)];
    for (const [scan, result] of [
      [a, first],
      [b, second],
    ] as const) {
      const { scanId, ...saved } = result;
      expect(scan.called()).toHaveLength(6);
      expect(scanId).toBe(scan.scanId);
      expect(saved.assessments.map((s) => s.occurrenceId)).toEqual(
        scan.findings.map((f) => f.occurrenceId),
      );
      expect(await scan.read()).toEqual(saved);
    }
    expect((await a.publish()).issues).toMatchObject(
      a.ids.map((findingId) => ({ findingId, priority: 3 })),
    );
    expect((await b.publish()).issues).toEqual([]);
    expect((await classify(a)).assessments).toEqual(first.assessments);
    expect((await classify(b)).assessments).toEqual(second.assessments);
    expect(a.called()).toEqual([]);
    expect(b.called()).toEqual([]);
  },
);

test("unindexed legacy assessments remain readable before migration and require new provenance afterward", async () => {
  const first = await fixture(),
    second = await fixture("scan_example_002", first.environment);
  const { query } = first;
  const migration = "SELECT version FROM schema_migrations WHERE version = 43";
  const { scanId: _id, ...classification } = await first.classify();
  query("DROP TABLE scan_severity_assessments");
  query(
    "ALTER TABLE scan_severity_classifications DROP COLUMN rubric_binding_json",
  );
  for (const table of [
    "finding_severity_assessments",
    "scan_severity_classifications",
  ])
    query(`ALTER TABLE ${table} DROP COLUMN classification_runs`);
  query("DELETE FROM schema_migrations WHERE version IN (43, 52, 60)");
  expect(await first.read()).toEqual({
    ...classification,
    classificationRuns: undefined,
    rubricRevision: undefined,
    rubricSha256: sha256(JSON.stringify([defaultSeverityRubric])),
  });
  expect(query(migration)).toEqual([]);
  await second.classify();
  await expect(first.read()).rejects.toThrow("incomplete");
  expect((await first.classify()).assessments).toEqual(
    classification.assessments,
  );
  expect(query(migration)).toEqual([{ version: 43 }]);
});

test("publication reads a pre-classification database and migration preserves indexed findings", async () => {
  const f = await fixture();
  const migration = "SELECT version FROM schema_migrations WHERE version = 41";
  await f.classify();
  const rows = f.query(findings);
  expect(rows.map((row) => row["id"])).toEqual([...f.ids].sort());
  for (const table of classificationTables) f.query(`DROP TABLE ${table}`);
  f.query("DELETE FROM schema_migrations WHERE version IN (41, 43, 52, 60)");
  expect((await f.publish()).issues).toMatchObject(
    f.ids.map((findingId) => ({ findingId, priority: 2 })),
  );
  expect(f.query(migration)).toEqual([]);
  await f.classify();
  expect(f.query(migration)).toEqual([{ version: 41 }]);
  expect(f.query(findings)).toEqual(rows);
});

test("changes to policy and context invalidate both votes and changed evidence invalidates its own vote", async () => {
  const f = await fixture();
  const context = join(f.root, "context.md");
  const options = { rubricPath: f.rubricPath };
  const withContext = { ...options, knowledgeBasePaths: [context] };
  await f.classify(options);
  const rows = f.query(findings);
  const both = f.called();
  expect(both).toEqual([
    ...Array(3).fill(f.ids[0]),
    ...Array(3).fill(f.ids[1]),
  ]);
  const policy = "Assign Medium to bounded metadata reads.";
  await writeFile(f.rubricPath, policy);
  expect(await f.classify(options)).toMatchObject({
    rubricSha256: sha256(policy),
    knowledgeBaseSha256: null,
  });
  expect(f.called()).toEqual(both);
  for (const text of [
    "The system contains operational counters.",
    "The counters include protected metadata.",
  ]) {
    await writeFile(context, text);
    expect(await f.classify(withContext)).toMatchObject({
      rubricSha256: sha256(policy),
      knowledgeBaseSha256: sha256(JSON.stringify([text])),
    });
    expect(f.called()).toEqual(both);
  }
  const path = join(f.scanDirectory, "findings.json");
  const document = await readJson<FindingsDocument>(path);
  document.findings[0]!.summary = "Additional evidence about the same finding.";
  await writeJson(path, document);
  await reseal(f.scanDirectory);
  await expect(f.publish()).rejects.toThrow("does not match");
  await f.classify(withContext);
  expect(f.called()).toEqual(Array(3).fill(f.ids[0]));
  expect(f.query(findings)).toEqual(rows);
});

test("Linear preserves sealed severity and publishes only the classified selection with its new priority", async () => {
  const f = await fixture();
  const [first, second] = f.ids;
  const original = await seal(f.scanDirectory);
  const classified = await f.classify({
    findingIds: [second],
    rubricPath: f.rubricPath,
  });
  expect(classified).toMatchObject({
    scanId: f.scanId,
    assessments: [{ findingId: second, level: "medium" }],
  });
  const result = await publishScanInternal(
    f.scanDirectory,
    { ...destination, dryRun: true },
    { environment: f.environment },
  );
  expect(result.issues).toMatchObject([
    {
      findingId: second,
      priority: 3,
      title: expect.stringContaining("[MEDIUM]"),
    },
  ]);
  expect(result.issues![0]!.description).toContain("**Severity:** HIGH");
  expect(result.issues![0]!.description).toContain(rationale);
  await expect(f.publish({ findingIds: [first] })).rejects.toThrow(
    "missing from",
  );
  const classification = await classifySeverity([f.findings[0]!], {
    rubricPath: f.rubricPath,
    codex: f.codex,
  });
  expect((await f.publish({ classification })).issues).toMatchObject([
    { findingId: first, priority: 3 },
  ]);
  const stale = await classifySeverity(
    [{ ...f.findings[0]!, summary: "Different report" }],
    { codex: f.codex },
  );
  await expect(f.publish({ classification: stale })).rejects.toThrow(
    "does not match",
  );
  expect(await seal(f.scanDirectory)).toEqual(original);
});

test("publication selects original severities before classification and omits exclusions and empty selections", async () => {
  const f = await fixture();
  const [first, second] = f.ids;
  expect((await f.publish()).issues).toMatchObject(
    f.ids.map((findingId) => ({ findingId, priority: 2 })),
  );
  expect((await f.publish({ findingIds: [second] })).issues).toMatchObject([
    { findingId: second, priority: 2 },
  ]);
  await expect(f.publish({ findingIds: ["foreign"] })).rejects.toThrow(
    "belong",
  );
  f.control.excluded = true;
  await f.classify({ findingIds: [first], rubricPath: f.rubricPath });
  expect((await f.publish()).issues).toEqual([]);
  await f.classify({ findingIds: [] });
  expect((await f.publish()).issues).toEqual([]);
});

test("an invalid or canceled revision preserves the successful JSON export", async () => {
  const f = await fixture();
  await f.classify();
  const bytes = await readFile(f.path);
  const options = { rubricPath: f.rubricPath };
  await expect(
    f.classify({
      ...options,
      codex: jsonCodex(() => assessment("wrong", "medium")),
    }),
  ).rejects.toThrow("invalid assessment");
  expect(await readFile(f.path)).toEqual(bytes);
  const stop = new AbortController();
  const reason = new Error("Stop revising");
  const codex = jsonCodex(() => {
    stop.abort(reason);
    return assessment(f.ids[0], null);
  });
  await expect(
    f.classify({ ...options, codex, signal: stop.signal }),
  ).rejects.toBe(reason);
  expect(await readFile(f.path)).toEqual(bytes);
});

test("SQLite wins over a forged export and reclassification replaces a symlink without touching its target", async () => {
  const f = await fixture();
  const result = await f.classify();
  const expected = f.ids.map((findingId) => ({ findingId, priority: 3 }));
  await writeFile(f.path, JSON.stringify({ ...result, scanId: "other-scan" }));
  expect((await f.publish()).issues).toMatchObject(expected);
  await rm(f.path);
  const external = join(f.root, "outside.json");
  const forged = JSON.stringify({ ...result, assessments: [] });
  await writeFile(external, forged);
  await symlink(external, f.path);
  expect((await f.publish()).issues).toMatchObject(expected);
  const revised = await f.classify();
  expect(JSON.parse(await readFile(f.path, "utf8"))).toEqual(revised);
  expect(await readFile(external, "utf8")).toBe(forged);
});

test("the bundled policy replaces inherited severity and reuses matching legacy checkpoints", async () => {
  const f = await fixture();
  await f.classify();
  for (const table of assessmentTables)
    f.query(
      `UPDATE ${table} SET rubric_sha256 = NULL, source = 'existing-severity', level = 'high', rubric_label = NULL, confidence = NULL`,
    );
  f.query(
    "UPDATE scan_severity_classifications SET rubric_sha256 = NULL, rubric_binding_json = NULL",
  );
  expect((await f.read())?.assessments).toMatchObject(
    f.ids.map((findingId) => ({
      findingId,
      source: "existing-severity",
      level: "high",
    })),
  );
  f.called();
  const { scanId: _id, ...result } = await f.classify();
  expect(f.called()).toHaveLength(6);
  expect(result).toMatchObject({
    rubricSha256: sha256(defaultSeverityRubric),
    rubricRevision: 1,
    assessments: f.ids.map((findingId) => ({
      findingId,
      source: "rubric",
      level: "medium",
    })),
  });
  expect(await f.read()).toEqual(result);
  f.query(
    "UPDATE scan_severity_classifications SET rubric_binding_json = NULL",
  );
  expect((await f.classify()).assessments).toEqual(result.assessments);
  expect(f.called()).toEqual([]);
  const custom = await f.classify({ rubricPath: f.rubricPath });
  expect(f.called()).toHaveLength(6);
  expect(custom.rubricSha256).toBe(sha256(policy));
  expect((await f.classify()).rubricSha256).toBe(sha256(defaultSeverityRubric));
  expect(f.called()).toHaveLength(6);
});

test("saved votes bind the run count and resume only missing work when it changes", async () => {
  const f = await fixture();
  for (const [classificationRuns, expected] of [
    [3, 6],
    [3, 0],
    [1, 2],
    [1, 0],
    [10, 20],
    [3, 6],
  ] as const) {
    const result = await f.classify({ classificationRuns });
    expect(f.called()).toHaveLength(expected);
    expect(result.classificationRuns).toBe(classificationRuns);
    expect((await f.read())?.classificationRuns).toBe(classificationRuns);
  }
  for (const table of classificationTables)
    f.query(`UPDATE ${table} SET classification_runs = NULL`);
  const legacy = await f.read();
  expect(legacy).toBeDefined();
  expect(legacy?.classificationRuns).toBeUndefined();
  await f.classify();
  expect(f.called()).toHaveLength(6);
  expect(
    f.query("SELECT classification_runs FROM scan_severity_classifications"),
  ).toEqual([{ classification_runs: 3 }]);
  f.control.failAt = 2;
  const once = { classificationRuns: 1 };
  await expect(f.classify(once)).rejects.toThrow(runFailure);
  expect(f.called()).toEqual(f.ids);
  await expect(f.read()).rejects.toThrow("incomplete");
  await f.classify(once);
  expect(f.called()).toEqual([f.ids[1]]);
});
