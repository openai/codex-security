import { Database } from "bun:sqlite";
import { execFileSync } from "node:child_process";
import {
  mkdir,
  readFile,
  rename,
  rm,
  stat,
  symlink,
  writeFile,
} from "node:fs/promises";
import * as filesystem from "node:fs/promises";
import { writeJson } from "./support/json.js";
import { basename, delimiter, join } from "node:path";
import { afterEach, expect, spyOn, test, mock } from "bun:test";
import { loadContract } from "../src/contract.js";

import { parseImportedFindings } from "../src/findings-import.js";
import {
  importScan,
  type ImportScanOptions,
  type ImportScanDependencies,
} from "../src/import-scan.js";
import type { FindingsDocument } from "../src/models.js";
import { ScanResult } from "../src/result.js";
import { runWorkbench } from "../src/runtime.js";
import { VERSION } from "../src/version.js";
import { legacyFindings, PLUGIN_ROOT } from "./plugin-root.js";
import { runTestInSubprocess } from "./support/test-subprocess.js";
import { createApiTestFixtures } from "./support/temporary-directories.js";
import { rejecting } from "./support/errors.js";
import { TestClient } from "./support/api-client.js";

const { temporaryDirectories: roots, cleanup } = createApiTestFixtures();
afterEach(cleanup);

const description =
  'An imported report with a comma, a "quoted value", and Unicode: café �.\n\n' +
  "A final line describes the reported impact.";
const sourceOccurrenceIds = [
  "occ_000000000000000000000001",
  "occ_000000000000000000000002",
];
const csvColumns =
  "occurrence_id,finding_id,title,summary,severity,confidence,status,close_reason,note,remediation,path,start_line,end_line".split(
    ",",
  );

function csvSource(paths = ["src/extract.ts", "src/extract.ts"]): string {
  const rows = paths.map((path, index) => [
    `occ_${String(index + 1).padStart(24, "0")}`,
    `csf_${String(index + 1).padStart(24, "0")}`,
    "Reported archive extraction issue",
    description,
    "high",
    "high",
    "open",
    "",
    "",
    "Validate archive entry destinations.",
    path,
    "41",
    "44",
  ]);
  return (
    [csvColumns, ...rows]
      .map((row) =>
        row.map((value) => `"${value.replaceAll('"', '""')}"`).join(","),
      )
      .join("\r\n") + "\r\n"
  );
}

async function fixture(format: "csv" | "json" = "csv") {
  const root = await roots.create("import-scan-test-");
  const stateDirectory = join(root, "state");
  const environment = {
    PATH: process.env["PATH"],
    SystemRoot: process.env["SystemRoot"],
    CODEX_HOME: join(root, "codex-home"),
    CODEX_SECURITY_STATE_DIR: stateDirectory,
  };
  let source = csvSource();
  if (format === "json") {
    const example = await legacyFindings();
    const finding = example.findings[0]!;
    source = JSON.stringify({
      ...example,
      findings: sourceOccurrenceIds.map((occurrenceId) => ({
        ...finding,
        occurrenceId,
        summary: description,
      })),
    });
  }
  const sourcePath = join(root, `findings.${format}`);
  await writeFile(sourcePath, source);
  const options: ImportScanOptions = {
    sourcePath,
    format,
    config: { pluginPath: PLUGIN_ROOT },
  };
  const workbenchOptions = {
    pluginRoot: PLUGIN_ROOT,
    environment,
  };
  const dependencies = {
    environment,
  };
  const run = (
    patch: Partial<ImportScanOptions> = {},
    overrides: ImportScanDependencies = {},
  ) => importScan({ ...options, ...patch }, { ...dependencies, ...overrides });
  const save = async (patch: Partial<ImportScanOptions> = {}) =>
    completed(await run(patch));
  const saved = async (id: string) =>
    (await runWorkbench(workbenchOptions, ["get-scan", "--scan-id", id]))[
      "scan"
    ];
  return {
    root,
    source,
    sourcePath,
    options,
    workbenchOptions,
    dependencies,
    stateDirectory,
    run,
    save,
    saved,
  };
}
function completed(result: Awaited<ReturnType<typeof importScan>>): ScanResult {
  if (!(result instanceof ScanResult)) throw new Error("Expected a saved scan");
  return result;
}

function storedScans(context: Awaited<ReturnType<typeof fixture>>) {
  using database = new Database(
    join(context.stateDirectory, "workbench.sqlite3"),
    { readwrite: true, create: false },
  );
  database.exec("PRAGMA query_only = ON");
  const scans = database
    .query<
      { id: string; status: string; target_path: string; scan_dir: string },
      []
    >(
      "SELECT id, status, target_path, scan_dir FROM scans ORDER BY created_at, id",
    )
    .all();
  const occurrences = database.query<{ summary: string }, [string]>(
    "SELECT summary FROM finding_occurrences WHERE scan_id = ?",
  );
  return scans.map((scan) => {
    const summaries = occurrences.all(scan.id).map((row) => row.summary);
    return { ...scan, occurrence_count: summaries.length, summaries };
  });
}

const reload = (scanDir: string) =>
  loadContract(scanDir, { pluginRoot: PLUGIN_ROOT });
const missing = (path: string) =>
  expect(stat(path)).rejects.toMatchObject({ code: "ENOENT" });

test("incompatible plugins cannot retain sources or archive existing output", async () => {
  const { root, run, stateDirectory, dependencies } = await fixture();
  const pluginPath = join(root, "old-plugin");
  const outputDir = await roots.create("import-existing-output-");
  await mkdir(join(pluginPath, ".codex-plugin"), { recursive: true });
  await writeJson(join(pluginPath, ".codex-plugin", "plugin.json"), {
    name: "codex-security",
    version: "0.1.95",
  });
  await mkdir(join(pluginPath, "mcp"));
  const calls = join(root, "calls");
  await writeFile(
    join(pluginPath, "mcp", "helpers.mjs"),
    `import {appendFileSync} from 'node:fs';
     appendFileSync(${JSON.stringify(calls)}, process.argv.slice(2).join(' ') + '\\n');
     console.error("Usage: launch_codex_security_mcp --helper ...");
     process.exitCode = 2;`,
  );
  if (process.platform !== "win32") {
    await writeFile(join(outputDir, "node"), "#!/bin/sh\nexit 1\n", {
      mode: 0o700,
    });
    dependencies.environment.PATH = [outputDir, process.env["PATH"]].join(
      delimiter,
    );
  }
  await writeFile(join(outputDir, "existing"), "old results");
  await expect(
    run({ config: { pluginPath }, outputDir, archiveExisting: true }),
  ).rejects.toThrow(/workbench-cli.*Update the custom plugin.*bundled plugin/);
  expect(await readFile(calls, "utf8")).toBe("workbench-cli --help\n");
  expect(await readFile(join(outputDir, "existing"), "utf8")).toBe(
    "old results",
  );
  await missing(stateDirectory);
});

const linkDirectory = (path: string, alias: string) =>
  symlink(path, alias, process.platform === "win32" ? "junction" : "dir");
const isolated = (name: string) =>
  runTestInSubprocess(import.meta.path, name, {});

test.each(["completed", "failed", "interrupted", "preview"] as const)(
  "scratch cleanup failure preserves the %s import outcome",
  async (outcome) => {
    if (
      isolated(
        `scratch cleanup failure preserves the ${outcome} import outcome`,
      )
    )
      return;
    const context = await fixture();
    const controller = new AbortController();
    const primaryError = new Error(
      `--import-failure ${"detail ".repeat(20_000)}final cause`,
    );
    const warnings: string[] = [];
    const originalRm = filesystem.rm;
    using _removing = spyOn(filesystem, "rm").mockImplementation(
      async (path, options) => {
        if (basename(String(path)).startsWith("codex-security-import-")) {
          roots.track(String(path));
          throw new Error("Synthetic scratch cleanup failure");
        }
        return await originalRm(path, options);
      },
    );
    const operation = context.run(
      {
        dryRun: outcome === "preview",
        signal: controller.signal,
      },
      {
        onWarning: async (message) => {
          warnings.push(message);
          throw new Error("Synthetic warning observer failure");
        },
        runWorkbench: async (options, args, input) => {
          if (args[0] === "prepare-scan-completion" && outcome === "failed")
            throw primaryError;
          const result = await runWorkbench(options, args, input);
          if (args[0] === "register-cli-scan" && outcome === "interrupted")
            controller.abort(primaryError);
          return result;
        },
      },
    );
    if (outcome === "failed")
      await expect(operation).rejects.toBe(primaryError);
    else if (outcome === "interrupted") {
      await expect(operation).rejects.toMatchObject({
        name: "ScanInterruptedError",
        cause: primaryError,
      });
    } else if (outcome === "preview") {
      expect(await operation).toMatchObject({
        dryRun: true,
        findingCount: 2,
      });
    } else {
      const result = completed(await operation);
      expect(result.findings.findings).toHaveLength(2);
      expect(
        (await loadContract(result.scanDir, { pluginRoot: PLUGIN_ROOT }))
          .manifest.scan.id,
      ).toBe(result.manifest.scan.id);
    }
    expect(warnings).toHaveLength(1);
    expect(warnings[0]).toContain("Synthetic scratch cleanup failure");
    if (outcome === "preview") {
      await missing(context.stateDirectory);
    } else {
      const scans = storedScans(context);
      expect(scans).toHaveLength(1);
      expect(scans[0]!.status).toBe(
        outcome === "completed" ? "complete" : "failed",
      );
      if (outcome === "completed") expect(scans[0]!.occurrence_count).toBe(2);
      if (outcome === "failed")
        expect(await context.saved(scans[0]!.id)).toMatchObject({
          failureMessage: primaryError.message,
        });
    }
  },
);

test("an interrupted source write leaves the same import retryable", async () => {
  if (isolated("an interrupted source write leaves the same import retryable"))
    return;
  const context = await fixture();
  const controller = new AbortController();
  const reason = new Error("Interrupted after a partial write");
  const write = filesystem.writeFile;
  {
    using _writing = spyOn(filesystem, "writeFile").mockImplementation(
      async (...args) => {
        if (basename(String(args[0])) !== "source.csv") return write(...args);
        await write(args[0], "partial", args[2]);
        controller.abort(reason);
        throw reason;
      },
    );
    const remove = filesystem.rm;
    using _cleanup = spyOn(filesystem, "rm").mockImplementation(
      async (...args) => {
        await remove(...args);
        if (basename(String(args[0])).startsWith(".import-"))
          throw new Error("Staging cleanup failed");
      },
    );
    const onWarning = mock((_message: string) => {});
    await expect(
      context.run({ signal: controller.signal }, { onWarning }),
    ).rejects.toMatchObject({
      name: "ScanInterruptedError",
      cause: reason,
    });
    expect(onWarning).toHaveBeenCalledTimes(1);
    expect(onWarning.mock.calls[0]![0]).toContain("Staging cleanup failed");
  }
  await context.save();
  const retained = join(storedScans(context)[0]!.target_path, "source.csv");
  expect(await readFile(retained, "utf8")).toBe(context.source);
  expect(
    await filesystem.readdir(join(context.stateDirectory, "imports")),
  ).toHaveLength(1);
});

const permissionsTest =
  "imports keep the source, drafts, and completed files private in an existing output directory";
test.skipIf(process.platform === "win32")(permissionsTest, async () => {
  if (isolated(permissionsTest)) return;
  const context = await fixture();
  const outputDir = join(context.root, "results");
  const mode = async (path: string) => (await stat(path)).mode & 0o777;
  const source = "artifacts/import/source.csv";
  const checkDraft = mock(async () => {
    for (const name of ["findings.json", "scan-manifest.json", source])
      expect(await mode(join(outputDir, name))).toBe(0o600);
  });
  const previous = process.umask(0o022);
  try {
    await mkdir(outputDir, { mode: 0o755 });
    const result = await context.run(
      { outputDir },
      {
        runWorkbench: async (options, args, input) => {
          if (args[0] === "prepare-scan-completion") await checkDraft();
          return runWorkbench(options, args, input);
        },
      },
    );
    completed(result);
    expect(checkDraft).toHaveBeenCalledTimes(1);
    await checkDraft();
  } finally {
    process.umask(previous);
  }
  const retained = join(storedScans(context)[0]!.target_path, "source.csv");
  expect(await mode(retained)).toBe(0o600);
  expect(await readFile(join(outputDir, source), "utf8")).toBe(context.source);
  expect(await mode(outputDir)).toBe(0o755);
  for (const name of ["artifacts", "artifacts/import"])
    expect(await mode(join(outputDir, name))).toBe(0o700);
});

test.each(["csv", "json"] as const)(
  "%s import seals every source occurrence and indexes a separate dataset scan",
  async (format) => {
    const context = await fixture(format);
    const result = await context.save();
    const sourceRef = `artifacts/import/source.${format}`;
    const { findings, manifest, review } = await reload(result.scanDir);
    expect(result.findings).toEqual(findings);
    const rows = findings.findings;
    expect(rows).toHaveLength(2);
    expect(rows[0]!.findingId).not.toBe(rows[1]!.findingId);
    expect(rows[0]!.occurrenceId).not.toBe(rows[1]!.occurrenceId);
    expect(rows[0]!.locations).toEqual(rows[1]!.locations);
    const originalIds =
      format === "csv"
        ? ["csf_000000000000000000000001", "csf_000000000000000000000002"]
        : (JSON.parse(context.source) as FindingsDocument).findings.map(
            (row) => row.findingId,
          );
    for (const [index, sourceOccurrenceId] of sourceOccurrenceIds.entries()) {
      expect(rows).toContainEqual(
        expect.objectContaining({
          summary: description,
          extensions: expect.objectContaining({
            import: expect.objectContaining({
              format,
              sourceFindingId: originalIds[index],
              sourceOccurrenceId,
            }),
          }),
        }),
      );
    }
    expect(rows[0]!.locations[0]).toMatchObject({ startLine: 41, endLine: 44 });
    expect(manifest.scan).toMatchObject({
      id: result.manifest.scan.id,
      status: "completed",
      target: { kind: "directory_snapshot" },
      scope: { runtimeStatus: "imported" },
      extensions: { import: { format, sourceRef, findingCount: 2 } },
    });
    expect(review).toEqual({ excludedPaths: [], deferredCount: 0 });
    const artifacts = manifest.scan.artifacts.map((a) => a.path);
    expect(artifacts).not.toContain("coverage.json");
    expect(artifacts.filter((p) => p === sourceRef)).toHaveLength(1);
    expect(result.turnResult["imported"]).toBe(true);
    expect(result.threadId).toBe("");
    expect(await readFile(result.reportPath, "utf8")).toContain(
      "no security analysis was performed",
    );
    const id = manifest.scan.id;
    expect(await context.saved(id)).toMatchObject({
      lifecycle: {
        status: "completed",
        mode: "import",
        surface: "cli",
        packageVersion: VERSION,
      },
    });
    const recipe = await runWorkbench(context.workbenchOptions, [
      "get-scan-recipe",
      "--scan-id",
      id,
    ]);
    const retained = (
      recipe["recipe"] as { import: { format: string; sourcePath: string } }
    ).import;
    expect(retained.format).toBe(format);
    expect(
      retained.sourcePath.startsWith(join(context.stateDirectory, "imports")),
    ).toBe(true);
    const stored = storedScans(context);
    expect(stored).toMatchObject([
      { id, status: "complete", summaries: [description, description] },
    ]);
    expect(join(stored[0]!.target_path, `source.${format}`)).toBe(
      retained.sourcePath,
    );
    for (const path of [
      context.sourcePath,
      join(result.scanDir, sourceRef),
      retained.sourcePath,
    ])
      expect(await readFile(path, "utf8")).toBe(context.source);
    await writeFile(retained.sourcePath, "changed");
    await expect(context.run()).rejects.toThrow(
      "retained import source has changed",
    );
    expect(await readFile(retained.sourcePath, "utf8")).toBe("changed");
    await rm(retained.sourcePath);
    await symlink(context.sourcePath, retained.sourcePath, "file");
    await expect(context.run()).rejects.toThrow("must be a regular file");
    expect(storedScans(context)).toEqual(stored);
  },
);
test("CSV import retains literal fields without replaying source decisions", async () => {
  const paths = [
    "\u00A0",
    "\u2028",
    "\u2029",
    "src/a\u2028b.py",
    "src/a\u2029b.py",
  ];
  const context = await fixture();
  const source =
    "\uFEFF" +
    csvSource(paths)
      .replaceAll('"title"', '"candidate_id","title"')
      .replaceAll('"Reported archive extraction issue"', '"\uFEFF","\uFEFF"')
      .replaceAll('"open","",""', '"closed","false_positive"," \uFEFF "');
  await writeFile(context.options.sourcePath, source);
  const { scanDir } = await context.save();
  const loaded = await reload(scanDir);
  expect(
    loaded.findings.findings
      .map((finding) => finding.locations[0]!.path)
      .sort(),
  ).toEqual(paths.sort());
  for (const finding of loaded.findings.findings) {
    expect(finding.title).toBe("\uFEFF");
    expect(finding.extensions?.["candidateId"]).toBe("\uFEFF");
    expect(finding.validation).toMatchObject({
      method: "Source-reported CSV import metadata",
      status: "closed",
      summary: expect.stringContaining(
        "Source close reason: false_positive\nSource note:  \uFEFF ",
      ),
    });
  }
  using database = new Database(
    join(context.stateDirectory, "workbench.sqlite3"),
    { readwrite: true, create: false },
  );
  database.exec("PRAGMA query_only = ON");
  expect(
    database
      .query(
        "SELECT (SELECT COUNT(*) FROM finding_decisions) AS decisions, (SELECT COUNT(*) FROM finding_triage) AS triage",
      )
      .get(),
  ).toEqual({ decisions: 0, triage: 0 });
  expect(await readFile(context.options.sourcePath, "utf8")).toBe(source);
});

test("an empty import claims no analyzed surface and requires its unchanged sealed source", async () => {
  const context = await fixture();
  const source = csvColumns.join(",") + "\n";
  await writeFile(context.sourcePath, source);
  const { scanDir, manifestPath, manifest, review, findings } =
    await context.save();
  const sourceRef = "artifacts/import/source.csv";
  expect(manifest.scan).toMatchObject({
    status: "completed",
    extensions: { import: { sourceRef, findingCount: 0 } },
  });
  expect(findings.findings).toEqual([]);
  expect(review).toEqual({ excludedPaths: [], deferredCount: 0 });
  const sarif = await Bun.file(join(scanDir, "exports/results.sarif")).json();
  expect(sarif.runs[0].results).toEqual([]);
  expect(sarif.runs[0].invocations).toMatchObject([
    {
      executionSuccessful: true,
      toolExecutionNotifications: [
        { level: "warning", message: { text: manifest.scan.scope.summary } },
      ],
    },
  ]);
  expect(storedScans(context)).toMatchObject([
    { status: "complete", occurrence_count: 0 },
  ]);
  const sourcePath = join(scanDir, sourceRef);
  const unlisted = structuredClone(manifest);
  unlisted.scan.artifacts = manifest.scan.artifacts.filter(
    (a) => a.path !== sourceRef,
  );
  await writeJson(manifestPath, unlisted);
  await expect(reload(scanDir)).rejects.toThrow(
    "Import source is missing from sealed artifacts",
  );
  await writeJson(manifestPath, manifest);
  expect(await readFile(sourcePath, "utf8")).toBe(source);
  await reload(scanDir);
  await writeFile(sourcePath, source + "\n");
  await expect(reload(scanDir)).rejects.toThrow("sealed artifact changed");
  await rm(sourcePath);
  await expect(reload(scanDir)).rejects.toThrow(
    "expected a file inside the scan directory",
  );
});

test.each(["csv", "json"] as const)(
  "previews %s saved by Windows PowerShell without persisting it",
  async (format) => {
    const { run, source, sourcePath, stateDirectory } = await fixture(format);
    const little = Buffer.from("\uFEFF" + source, "utf16le");
    for (const bytes of [little, Buffer.from(little).swap16()]) {
      await writeFile(sourcePath, bytes);
      expect(await run({ dryRun: true })).toMatchObject({
        format,
        findingCount: 2,
      });
    }
    await missing(stateDirectory);
  },
);

test("preview validates the actual UTF-8 source before any workbench access", async () => {
  const { run, source, sourcePath, stateDirectory } = await fixture();
  const bytes = Buffer.from("\uFEFF" + source);
  const unexpected = rejecting("Unexpected persistence");
  const check = (dryRun = true) =>
    run({ dryRun }, { runWorkbench: unexpected });
  await writeFile(sourcePath, bytes);
  expect(await check()).toEqual({
    dryRun: true,
    inputPath: sourcePath,
    format: "csv",
    findingCount: 2,
  });
  bytes[bytes.indexOf("café")] = 0xff;
  await writeFile(sourcePath, bytes);
  await expect(check(false)).rejects.toThrow(TypeError);
  expect(await readFile(sourcePath)).toEqual(bytes);
  await writeFile(sourcePath, "not,a,findings,header\n");
  await expect(check()).rejects.toThrow("export columns");
  await missing(stateDirectory);
});

test("rejects nonregular sources and linked ancestors before persistence", async () => {
  const { root, run, sourcePath, stateDirectory } = await fixture();
  const alias = join(root, "alias");
  await linkDirectory(root, alias);
  await expect(
    run({ sourcePath: join(alias, basename(sourcePath)) }),
  ).rejects.toThrow("must not traverse directory links");
  const link = join(root, "link");
  await symlink(sourcePath, link, "file");
  const nonregular = [link, root];
  if (process.platform !== "win32") {
    const pipe = join(root, "pipe");
    execFileSync("mkfifo", [pipe]);
    nonregular.push(pipe);
  }
  for (const sourcePath of nonregular)
    await expect(run({ sourcePath })).rejects.toThrow("must be a regular file");
  await missing(stateDirectory);
});
test.each(["regular file", "symbolic link"])(
  "import rejects a source replaced with a %s before reading",
  async (replacement) => {
    if (
      isolated(
        `import rejects a source replaced with a ${replacement} before reading`,
      )
    )
      return;
    const context = await fixture("json");
    const originalOpen = filesystem.open;
    let replaced = false;
    const observeRead = mock(rejecting("Read a replaced source"));
    using _opening = spyOn(filesystem, "open").mockImplementation(
      async (...args: Parameters<typeof filesystem.open>) => {
        if (String(args[0]) !== context.options.sourcePath) {
          return await originalOpen(...args);
        }
        const previous = join(context.root, "previous.json");
        await rename(context.options.sourcePath, previous);
        if (replacement === "symbolic link") {
          await symlink(previous, context.options.sourcePath, "file");
        } else {
          await writeFile(context.options.sourcePath, context.source);
        }
        replaced = true;
        const file = await originalOpen(...args);
        spyOn(file, "readFile").mockImplementation(observeRead);
        return file;
      },
    );
    await expect(context.run()).rejects.toThrow();
    expect(replaced).toBe(true);
    expect(observeRead).not.toHaveBeenCalled();
    await missing(context.stateDirectory);
  },
);

const evidence = {
  id: "source",
  label: "Imported source",
  path: "src/extract.ts",
  startLine: 41,
  code: "extract(entry)",
  explanation: "The entry reaches archive extraction.",
};

test.each([
  ["legacy root cause", { root_cause: "Legacy root cause detail." }],
  [
    "dangling evidence reference",
    {
      rootCause: {
        summary: "Archive entry extraction.",
        evidenceRefs: ["missing"],
      },
    },
  ],
  ["duplicate evidence ID", { codeEvidence: [evidence, evidence] }],
  [
    "unsafe secondary location",
    {
      locations: [
        { path: "src/extract.ts", startLine: 41 },
        { path: "../outside.ts", startLine: 1 },
      ],
    },
  ],
  [
    "unsafe evidence path",
    { codeEvidence: [{ ...evidence, path: "../outside.ts" }] },
  ],
] as const)(
  "validates %s against the current draft contract before any writes",
  async (label, details) => {
    const { root, run, source, sourcePath, stateDirectory } =
      await fixture("json");
    const document = JSON.parse(source) as FindingsDocument;
    Object.assign(document.findings[0]!, details);
    const input = JSON.stringify(document);
    await writeFile(sourcePath, input);
    expect(
      await parseImportedFindings(input, "json", PLUGIN_ROOT),
    ).toHaveLength(2);
    const outputDir = join(root, "output");
    const unexpected = rejecting("Unexpected persistence");
    await expect(
      run(
        { outputDir, dryRun: label === "legacy root cause" },
        { runWorkbench: unexpected },
      ),
    ).rejects.toThrow("current scan-draft finding");
    await missing(stateDirectory);
    await missing(outputDir);
    expect(await readFile(sourcePath, "utf8")).toBe(input);
  },
);

test("archival preserves active Workbench state through parent and directory links", async () => {
  const context = await fixture();
  const { root, dependencies } = context;
  const storage = join(root, "storage");
  const state = join(storage, "state");
  dependencies.environment.CODEX_SECURITY_STATE_DIR = state;
  const first = await context.save({ outputDir: join(root, "previous") });

  const repository = join(root, "repository");
  await mkdir(repository);
  await writeFile(join(repository, "example.ts"), "export const value = 1;\n");
  const results = join(root, "results");
  await mkdir(results, { mode: 0o700 });
  const linked = join(results, "state");
  await linkDirectory(state, linked);
  await linkDirectory(storage, join(results, "storage"));
  await linkDirectory(root, join(root, "alias"));
  const alias = join(root, "alias", "results");
  const database = await filesystem.realpath(join(state, "workbench.sqlite3"));

  for (const [outputDir, configured] of [
    [state, state],
    [storage, state],
    [storage, linked],
    [results, linked],
    [results, join(alias, "state")],
    [results, join(alias, "storage", "state")],
  ] as const) {
    await using client = new TestClient(context.options.config!, {
      environment: {
        ...dependencies.environment,
        CODEX_SECURITY_STATE_DIR: configured,
      },
      runWorkbench,
    });
    await expect(
      client.run(repository, { mock: true, outputDir, archiveExisting: true }),
    ).rejects.toThrow("workbench state or active database");
    expect(
      await filesystem.realpath(join(configured, "workbench.sqlite3")),
    ).toBe(database);
  }
  const scanId = first.manifest.scan.id;
  expect(await context.saved(scanId)).toMatchObject({ scanId });
  expect((await reload(first.scanDir)).findings).toEqual(first.findings);
});

test("registration rejects a missing parent and active scan without moving the prior output", async () => {
  const context = await fixture();
  const outputDir = join(context.root, "results");
  const first = await context.save({ outputDir });
  const options = { outputDir, archiveExisting: true };
  const manifest = await readFile(first.manifestPath, "utf8");
  await expect(context.run({ outputDir })).rejects.toThrow("not empty");
  await expect(
    context.run({
      ...options,
      parentScanId: "00000000-0000-4000-8000-000000000001",
    }),
  ).rejects.toThrow("scan not found");
  {
    using database = new Database(
      join(context.stateDirectory, "workbench.sqlite3"),
    );
    database.run("UPDATE scans SET status='running'");
  }
  await expect(context.run(options)).rejects.toThrow("running scan");
  expect(await readFile(first.manifestPath, "utf8")).toBe(manifest);
  expect(storedScans(context)).toMatchObject([
    { scan_dir: first.scanDir, status: "running" },
  ]);
});

test.each([false, true])(
  "archival preserves the previously indexed findings when registration commits (lost reply=%p)",
  async (lost) => {
    const context = await fixture();
    const outputDir = join(context.root, "results");
    const first = await context.save({ outputDir });
    const previous = await readFile(first.manifestPath, "utf8");
    const error = new Error("Lost registration reply");
    const operation = context.run(
      { outputDir, archiveExisting: true },
      {
        runWorkbench: async (options, args, input) => {
          const result = await runWorkbench(options, args, input);
          if (lost && args[0] === "register-cli-scan") throw error;
          return result;
        },
      },
    );
    if (lost) {
      await expect(operation).rejects.toBe(error);
      await missing(first.manifestPath);
    } else {
      const next = completed(await operation);
      expect(next.scanDir).toBe(first.scanDir);
      expect(next.manifest.scan.id).not.toBe(first.manifest.scan.id);
    }
    const scans = storedScans(context);
    expect(scans).toHaveLength(2);
    const archived = scans.find((s) => s.id === first.manifest.scan.id)!;
    expect(archived.status).toBe("complete");
    if (lost)
      expect(scans.find((s) => s.scan_dir === outputDir)?.status).toBe(
        "failed",
      );
    expect(archived.scan_dir).not.toBe(first.scanDir);
    expect(archived.occurrence_count).toBe(2);
    expect(
      await readFile(join(archived.scan_dir, "scan-manifest.json"), "utf8"),
    ).toBe(previous);
    expect((await reload(archived.scan_dir)).findings).toEqual(first.findings);
  },
);
