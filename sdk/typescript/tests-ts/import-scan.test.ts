import { Database } from "bun:sqlite";
import { execFileSync } from "node:child_process";
import {
  mkdir,
  mkdtemp,
  readFile,
  realpath,
  rename,
  rm,
  stat,
  symlink,
  writeFile,
} from "node:fs/promises";
import * as filesystem from "node:fs/promises";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import { afterEach, expect, spyOn, test, mock } from "bun:test";
import { loadContract } from "../src/contract.js";
import { ScanInterruptedError } from "../src/errors.js";
import { parseImportedFindings } from "../src/findings-import.js";
import { importScan, type ImportScanOptions } from "../src/import-scan.js";
import type { FindingsDocument } from "../src/models.js";
import { ScanResult } from "../src/result.js";
import { runWorkbench } from "../src/runtime.js";
import { VERSION } from "../src/version.js";
import { PLUGIN_ROOT } from "./plugin-root.js";
import { useTestPython } from "./support/python.js";
import { runTestInSubprocess } from "./support/test-subprocess.js";
import { createApiTestFixtures } from "./support/temporary-directories.js";
import { rejecting } from "./support/errors.js";
import { TestClient } from "./support/api-client.js";

const pythonExecutable = useTestPython();

const { temporaryDirectories: roots, cleanup } = createApiTestFixtures();
afterEach(cleanup);

const description =
  'An imported report with a comma, a "quoted value", and Unicode: café �.\n\n' +
  "The full second paragraph must survive importing and indexing.\n" +
  "A final line describes the reported impact.";
const sourceOccurrenceIds = [
  "occ_000000000000000000000001",
  "occ_000000000000000000000002",
];
const csvColumns = [
  "occurrence_id",
  "finding_id",
  "title",
  "summary",
  "severity",
  "confidence",
  "status",
  "close_reason",
  "note",
  "remediation",
  "path",
  "start_line",
  "end_line",
];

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
  const root = await mkdtemp(
    join(await realpath(tmpdir()), "import-scan-test-"),
  );
  roots.track(root);
  const python = pythonExecutable();
  expect(python).not.toBeNull();
  const stateDirectory = join(root, "state");
  const environment = {
    PATH: process.env["PATH"],
    SystemRoot: process.env["SystemRoot"],
    CODEX_HOME: join(root, "codex-home"),
    CODEX_SECURITY_STATE_DIR: stateDirectory,
  };
  let source = csvSource();
  if (format === "json") {
    const example = JSON.parse(
      await readFile(
        join(PLUGIN_ROOT, "examples", "legacy-completed-scan", "findings.json"),
        "utf8",
      ),
    ) as FindingsDocument;
    const finding = example.findings[0]!;
    // Existing source reports may predate completion evidence requirements.
    delete finding.codeEvidence;
    delete finding.rootCause;
    delete finding.attackPath;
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
    config: { pluginPath: PLUGIN_ROOT, pythonPath: python! },
  };
  return {
    root,
    stateDirectory,
    dependencies: {
      environment,
      // Import persistence uses real Python; runtime tests cover interpreter discovery.
      resolvePluginPython: async () => python!,
    },
    source,
    options,
    workbenchOptions: { python: python!, pluginRoot: PLUGIN_ROOT, environment },
  };
}

function completed(result: Awaited<ReturnType<typeof importScan>>): ScanResult {
  expect(result).toBeInstanceOf(ScanResult);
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

test.each(["completed", "failed", "interrupted", "preview"] as const)(
  "scratch cleanup failure preserves the %s import outcome",
  async (outcome) => {
    if (
      runTestInSubprocess(
        import.meta.path,
        `scratch cleanup failure preserves the ${outcome} import outcome`,
        { PYTHON: pythonExecutable() ?? undefined },
      )
    )
      return;
    const context = await fixture();
    const controller = new AbortController();
    const primaryError = new Error("Synthetic import failure");
    const warnings: string[] = [];
    const originalRm = filesystem.rm;
    const removing = spyOn(filesystem, "rm").mockImplementation(
      async (path, options) => {
        if (basename(String(path)).startsWith("codex-security-import-")) {
          roots.track(String(path));
          throw new Error("Synthetic scratch cleanup failure");
        }
        return await originalRm(path, options);
      },
    );
    try {
      const operation = importScan(
        {
          ...context.options,
          dryRun: outcome === "preview",
          signal: controller.signal,
        },
        {
          ...context.dependencies,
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
        await expect(stat(context.stateDirectory)).rejects.toMatchObject({
          code: "ENOENT",
        });
      } else {
        const scans = storedScans(context);
        expect(scans).toHaveLength(1);
        expect(scans[0]!.status).toBe(
          outcome === "completed" ? "complete" : "failed",
        );
        if (outcome === "completed") expect(scans[0]!.occurrence_count).toBe(2);
      }
    } finally {
      removing.mockRestore();
    }
  },
);

test("a rejected import registration keeps existing output in place", async () => {
  const context = await fixture();
  const outputDir = join(context.root, "scan");
  await mkdir(outputDir, { mode: 0o700 });
  await writeFile(join(outputDir, "previous.txt"), "previous scan\n");
  await expect(
    importScan(
      { ...context.options, outputDir, archiveExisting: true },
      {
        ...context.dependencies,
        runWorkbench: async () => {
          throw new Error("fixture registration rejected");
        },
      },
    ),
  ).rejects.toThrow("fixture registration rejected");
  expect(await readFile(join(outputDir, "previous.txt"), "utf8")).toBe(
    "previous scan\n",
  );
});

test.each(["csv", "json"] as const)(
  "%s import seals every source occurrence and indexes a separate dataset scan",
  async (format) => {
    const context = await fixture(format);
    const result = completed(
      await importScan(context.options, context.dependencies),
    );
    expect(result.findings.findings).toHaveLength(2);
    expect(
      new Set(result.findings.findings.map((finding) => finding.findingId))
        .size,
    ).toBe(2);
    expect(
      new Set(result.findings.findings.map((finding) => finding.occurrenceId))
        .size,
    ).toBe(2);
    for (const finding of result.findings.findings) {
      expect(finding.summary).toBe(description);
      expect(finding.codeEvidence).toBeUndefined();
      expect(finding.rootCause).toBeUndefined();
      expect(finding.attackPath).toBeUndefined();
      expect(finding.locations[0]).toMatchObject({
        startLine: 41,
        endLine: 44,
      });
      expect(finding.extensions?.["import"]).toMatchObject({ format });
    }
    const expectedFindingIds =
      format === "csv"
        ? ["csf_000000000000000000000001", "csf_000000000000000000000002"]
        : (JSON.parse(context.source) as FindingsDocument).findings.map(
            (finding) => finding.findingId,
          );
    expect(
      result.findings.findings
        .map(
          (finding) =>
            (finding.extensions?.["import"] as { sourceFindingId: string })
              .sourceFindingId,
        )
        .sort(),
    ).toEqual(expectedFindingIds.sort());
    expect(
      result.findings.findings
        .map(
          (finding) =>
            (finding.extensions?.["import"] as { sourceOccurrenceId: string })
              .sourceOccurrenceId,
        )
        .sort(),
    ).toEqual(sourceOccurrenceIds);
    expect(result.findings.findings[0]!.locations).toEqual(
      result.findings.findings[1]!.locations,
    );
    expect(result.manifest.scan.status).toBe("completed");
    expect(result.manifest.scan.artifacts.length).toBeGreaterThan(0);
    expect(result.manifest.scan.target.kind).toBe("directory_snapshot");
    expect(result.manifest.scan.scope.runtimeStatus).toBe("imported");
    expect(result.review).not.toHaveProperty("status");
    expect(result.review).toEqual({ excludedPaths: [] });
    expect(
      result.manifest.scan.artifacts.map((artifact) => artifact.path),
    ).not.toContain("coverage.json");
    expect(result.turnResult["imported"]).toBe(true);
    expect(result.threadId).toBe("");
    expect(await readFile(result.reportPath, "utf8")).toContain(
      "no security analysis was performed",
    );
    expect(
      await loadContract(result.scanDir, { pluginRoot: PLUGIN_ROOT }),
    ).toEqual({
      manifest: result.manifest,
      findings: result.findings,
      review: result.review,
      mode: result.mode,
    });
    const sourceRef = `artifacts/import/source.${format}`;
    expect(result.manifest.scan["extensions"]).toMatchObject({
      import: { format, sourceRef, findingCount: 2 },
    });
    expect(
      result.manifest.scan.artifacts.filter(
        (artifact) => artifact.path === sourceRef,
      ),
    ).toHaveLength(1);
    expect(await readFile(join(result.scanDir, sourceRef), "utf8")).toBe(
      context.source,
    );
    expect(await readFile(context.options.sourcePath, "utf8")).toBe(
      context.source,
    );
    const [stored] = storedScans(context);
    expect(stored).toMatchObject({
      id: result.manifest.scan.id,
      status: "complete",
      occurrence_count: 2,
      summaries: [description, description],
    });
    expect(stored!.target_path).not.toBe(process.cwd());
    expect(stored!.target_path).not.toBe(context.root);
    const saved = await runWorkbench(context.workbenchOptions, [
      "get-scan",
      "--scan-id",
      result.manifest.scan.id,
    ]);
    expect(saved["scan"]).toMatchObject({
      lifecycle: {
        mode: "import",
        surface: "cli",
        packageVersion: VERSION,
        status: "completed",
      },
    });
    const recipe = await runWorkbench(context.workbenchOptions, [
      "get-scan-recipe",
      "--scan-id",
      result.manifest.scan.id,
    ]);
    const imported = (
      recipe["recipe"] as { import: { format: string; sourcePath: string } }
    ).import;
    expect(imported.format).toBe(format);
    expect(imported.sourcePath).not.toBe(context.options.sourcePath);
    expect(await readFile(imported.sourcePath, "utf8")).toBe(context.source);
  },
);

test("CSV import seals and reloads non-whitespace byte order marks in required text", async () => {
  const context = await fixture();
  const title = "\uFEFF";
  const source = context.source.replaceAll(
    "Reported archive extraction issue",
    title,
  );
  await writeFile(context.options.sourcePath, source);
  expect(
    await importScan(
      { ...context.options, dryRun: true },
      context.dependencies,
    ),
  ).toMatchObject({ findingCount: 2 });
  const result = completed(
    await importScan(context.options, context.dependencies),
  );
  const loaded = await loadContract(result.scanDir, {
    pluginRoot: PLUGIN_ROOT,
  });
  expect(loaded.findings.findings.map((finding) => finding.title)).toEqual([
    title,
    title,
  ]);
  expect(await readFile(context.options.sourcePath, "utf8")).toBe(source);
});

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
      .replaceAll(
        '"Reported archive extraction issue"',
        '"\uFEFF","Reported archive extraction issue"',
      )
      .replaceAll('"open","",""', '"closed","false_positive"," \uFEFF "');
  await writeFile(context.options.sourcePath, source);
  const result = completed(
    await importScan(context.options, context.dependencies),
  );
  const loaded = await loadContract(result.scanDir, {
    pluginRoot: PLUGIN_ROOT,
  });
  expect(
    loaded.findings.findings
      .map((finding) => finding.locations[0]!.path)
      .sort(),
  ).toEqual(paths.sort());
  for (const finding of loaded.findings.findings) {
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

test.each(["csv", "json"] as const)(
  "empty %s imports preserve source integrity without claiming an analyzed surface",
  async (format) => {
    const context = await fixture(format);
    const source =
      format === "csv"
        ? `${csvColumns.join(",")}\n`
        : JSON.stringify({ findings: [] });
    await writeFile(context.options.sourcePath, source);
    const result = completed(
      await importScan(context.options, context.dependencies),
    );
    expect(result.manifest.scan.status).toBe("completed");
    expect(result.findings.findings).toEqual([]);
    expect(result.review).toEqual({ excludedPaths: [] });
    const sourceRef = `artifacts/import/source.${format}`;
    expect(result.manifest.scan["extensions"]).toMatchObject({
      import: { format, sourceRef, findingCount: 0 },
    });
    expect(
      result.manifest.scan.artifacts.filter(
        (artifact) => artifact.path === sourceRef,
      ),
    ).toHaveLength(1);
    const retainedSource = join(result.scanDir, sourceRef);
    expect(await readFile(retainedSource, "utf8")).toBe(source);
    expect(storedScans(context)[0]).toMatchObject({
      status: "complete",
      occurrence_count: 0,
    });
    const manifestPath = join(result.scanDir, "scan-manifest.json");
    const manifestText = await readFile(manifestPath, "utf8");
    await writeFile(
      manifestPath,
      JSON.stringify({
        ...result.manifest,
        scan: {
          ...result.manifest.scan,
          artifacts: result.manifest.scan.artifacts.filter(
            (artifact) => artifact.path !== sourceRef,
          ),
        },
      }),
    );
    await expect(
      loadContract(result.scanDir, { pluginRoot: PLUGIN_ROOT }),
    ).rejects.toThrow("Import source is missing from sealed artifacts");
    await writeFile(manifestPath, manifestText);
    await writeFile(retainedSource, `${source}\n`);
    await expect(
      loadContract(result.scanDir, { pluginRoot: PLUGIN_ROOT }),
    ).rejects.toThrow("sealed artifact changed");
    await writeFile(retainedSource, source);
    await loadContract(result.scanDir, { pluginRoot: PLUGIN_ROOT });
    await rm(retainedSource);
    await expect(
      loadContract(result.scanDir, { pluginRoot: PLUGIN_ROOT }),
    ).rejects.toThrow("expected a file inside the scan directory");
  },
);

test.each(["csv", "json"] as const)(
  "%s import rejects invalid UTF-8 before persistence and preserves valid text",
  async (format) => {
    const context = await fixture(format);
    const source = Buffer.from(`\uFEFF${context.source}`);
    await writeFile(context.options.sourcePath, source);
    const workbench = mock(runWorkbench);
    const dependencies = { ...context.dependencies, runWorkbench: workbench };
    expect(
      await importScan({ ...context.options, dryRun: true }, dependencies),
    ).toMatchObject({ findingCount: 2 });
    source[source.indexOf(Buffer.from("café"))] = 0xff;
    await writeFile(context.options.sourcePath, source);
    for (const dryRun of [false, true]) {
      await expect(
        importScan({ ...context.options, dryRun }, dependencies),
      ).rejects.toThrow(TypeError);
    }
    expect(workbench).not.toHaveBeenCalled();
    expect(await readFile(context.options.sourcePath)).toEqual(source);
  },
);

test.each(["csv", "json"] as const)(
  "%s import rejects a symlinked source before persistence",
  async (format) => {
    const context = await fixture(format);
    const linked = join(context.root, `linked.${format}`);
    await symlink(context.options.sourcePath, linked, "file");
    for (const dryRun of [false, true]) {
      await expect(
        importScan(
          { ...context.options, sourcePath: linked, dryRun },
          context.dependencies,
        ),
      ).rejects.toThrow("Import source must be a regular file");
      await expect(stat(context.stateDirectory)).rejects.toMatchObject({
        code: "ENOENT",
      });
    }
  },
);

test.each(["csv", "json"] as const)(
  "%s import rejects directory links before persistence",
  async (format) => {
    const context = await fixture(format);
    const repository = join(context.root, "repository");
    await mkdir(repository);
    const linked = join(repository, "reports");
    await symlink(
      context.root,
      linked,
      process.platform === "win32" ? "junction" : "dir",
    );
    for (const dryRun of [false, true]) {
      await expect(
        importScan(
          {
            ...context.options,
            sourcePath: join(linked, `findings.${format}`),
            dryRun,
          },
          context.dependencies,
        ),
      ).rejects.toThrow("Import source must not traverse directory links");
      await expect(stat(context.stateDirectory)).rejects.toMatchObject({
        code: "ENOENT",
      });
    }
  },
);

test.each(process.platform === "win32" ? ["directory"] : ["directory", "FIFO"])(
  "import rejects a %s source before persistence",
  async (kind) => {
    const context = await fixture();
    await rm(context.options.sourcePath);
    if (kind === "directory") await mkdir(context.options.sourcePath);
    else execFileSync("mkfifo", [context.options.sourcePath]);
    await expect(
      importScan(context.options, context.dependencies),
    ).rejects.toThrow("Import source must be a regular file");
    await expect(stat(context.stateDirectory)).rejects.toMatchObject({
      code: "ENOENT",
    });
  },
);

test.each(["regular file", "symbolic link"])(
  "import rejects a source replaced with a %s before reading",
  async (replacement) => {
    if (
      runTestInSubprocess(
        import.meta.path,
        `import rejects a source replaced with a ${replacement} before reading`,
        { PYTHON: pythonExecutable() ?? undefined },
      )
    )
      return;
    const context = await fixture("json");
    const originalOpen = filesystem.open;
    let replaced = false;
    const observeRead = mock(rejecting("Read a replaced source"));
    let restoreRead: (() => void) | undefined;
    const opening = spyOn(filesystem, "open").mockImplementation(
      async (...args: Parameters<typeof filesystem.open>) => {
        if (String(args[0]) !== context.options.sourcePath) {
          return await originalOpen(...args);
        }
        opening.mockRestore();
        const previous = join(context.root, "previous.json");
        await rename(context.options.sourcePath, previous);
        if (replacement === "symbolic link") {
          await symlink(previous, context.options.sourcePath, "file");
        } else {
          await writeFile(context.options.sourcePath, context.source);
        }
        replaced = true;
        const file = await originalOpen(...args);
        const reading = spyOn(file, "readFile").mockImplementation(observeRead);
        restoreRead = () => reading.mockRestore();
        return file;
      },
    );
    try {
      await expect(
        importScan(context.options, context.dependencies),
      ).rejects.toThrow();
      expect(replaced).toBe(true);
      expect(observeRead).not.toHaveBeenCalled();
      await expect(stat(context.stateDirectory)).rejects.toMatchObject({
        code: "ENOENT",
      });
    } finally {
      restoreRead?.();
      opening.mockRestore();
    }
  },
);

test("reimporting the retained source preserves finding identities with new scan occurrences", async () => {
  const context = await fixture();
  const first = completed(
    await importScan(context.options, context.dependencies),
  );
  const recipe = await runWorkbench(context.workbenchOptions, [
    "get-scan-recipe",
    "--scan-id",
    first.manifest.scan.id,
  ]);
  const imported = (recipe["recipe"] as { import: { sourcePath: string } })
    .import;
  await rm(context.options.sourcePath);
  const second = completed(
    await importScan(
      {
        ...context.options,
        sourcePath: imported.sourcePath,
        parentScanId: first.manifest.scan.id,
      },
      context.dependencies,
    ),
  );
  expect(second.manifest.scan.id).not.toBe(first.manifest.scan.id);
  expect(second.manifest.scan.target.targetId).toBe(
    first.manifest.scan.target.targetId,
  );
  expect(second.findings.findings.map((finding) => finding.findingId)).toEqual(
    first.findings.findings.map((finding) => finding.findingId),
  );
  const previousOccurrences = new Set(
    first.findings.findings.map((finding) => finding.occurrenceId),
  );
  expect(
    second.findings.findings.every(
      (finding) => !previousOccurrences.has(finding.occurrenceId),
    ),
  ).toBe(true);
  expect(storedScans(context).map((scan) => scan.occurrence_count)).toEqual([
    2, 2,
  ]);
});

const evidence = {
  id: "source",
  label: "Imported source",
  path: "src/extract.ts",
  startLine: 41,
  code: "extract(entry)",
  explanation: "The entry reaches archive extraction.",
};
for (const dryRun of [false, true]) {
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
    `rejects %s before import persistence (dryRun: ${dryRun})`,
    async (_name, details) => {
      const context = await fixture("json");
      const document = JSON.parse(context.source) as FindingsDocument;
      Object.assign(document.findings[0]!, details);
      const source = JSON.stringify(document);
      await writeFile(context.options.sourcePath, source);
      // Historical report readers still accept the supplied artifact.
      expect(
        await parseImportedFindings(source, "json", PLUGIN_ROOT),
      ).toHaveLength(2);
      const persist = mock(runWorkbench);
      const resolvePython = mock(context.dependencies.resolvePluginPython);
      const outputDir = join(context.root, "output");
      await expect(
        importScan(
          { ...context.options, dryRun, outputDir },
          {
            ...context.dependencies,
            runWorkbench: persist,
            resolvePluginPython: resolvePython,
          },
        ),
      ).rejects.toThrow("current scan-draft finding");
      expect(persist).not.toHaveBeenCalled();
      expect(resolvePython).not.toHaveBeenCalled();
      for (const directory of [context.stateDirectory, outputDir]) {
        await expect(stat(directory)).rejects.toMatchObject({ code: "ENOENT" });
      }
      expect(await readFile(context.options.sourcePath, "utf8")).toBe(source);
    },
  );
}

test("dry run validates source rows without creating database state or invoking the workbench", async () => {
  const context = await fixture();
  const unexpected = rejecting("Dry run invoked scan persistence");
  const result = await importScan(
    { ...context.options, dryRun: true },
    {
      ...context.dependencies,
      runWorkbench: unexpected,
      resolvePluginPython: unexpected,
    },
  );
  expect(result).toEqual({
    dryRun: true,
    inputPath: context.options.sourcePath,
    format: "csv",
    findingCount: 2,
  });
  await expect(stat(context.stateDirectory)).rejects.toMatchObject({
    code: "ENOENT",
  });
  await writeFile(context.options.sourcePath, "not,a,findings,header\n");
  await expect(
    importScan(
      { ...context.options, dryRun: true },
      {
        ...context.dependencies,
        runWorkbench: unexpected,
      },
    ),
  ).rejects.toThrow();
  await expect(stat(context.stateDirectory)).rejects.toMatchObject({
    code: "ENOENT",
  });
});

test("imports archive prior output without replacing its saved findings", async () => {
  const context = await fixture();
  const options = {
    ...context.options,
    outputDir: join(context.root, "results"),
  };
  const first = completed(await importScan(options, context.dependencies));
  const originalManifest = await readFile(first.manifestPath, "utf8");
  await expect(importScan(options, context.dependencies)).rejects.toThrow();
  expect(await readFile(first.manifestPath, "utf8")).toBe(originalManifest);
  const second = completed(
    await importScan(
      { ...options, archiveExisting: true },
      context.dependencies,
    ),
  );
  const scans = storedScans(context);
  expect(scans).toHaveLength(2);
  const archived = scans.find((scan) => scan.id === first.manifest.scan.id)!;
  expect(archived.scan_dir).not.toBe(second.scanDir);
  expect(archived.occurrence_count).toBe(2);
  expect(
    await readFile(join(archived.scan_dir, "scan-manifest.json"), "utf8"),
  ).toBe(originalManifest);
  expect(
    (await loadContract(archived.scan_dir, { pluginRoot: PLUGIN_ROOT }))
      .findings.findings,
  ).toHaveLength(2);
});

test.each(["root", "child", "linked", "inverse", "aliased", "aliased-child"])(
  "archival preserves the active workbench at a %s state path",
  async (layout) => {
    const context = await fixture();
    const outputDir = join(context.root, "results");
    await mkdir(outputDir, { mode: 0o700 });
    let stateDirectory =
      layout === "root"
        ? outputDir
        : layout === "inverse"
          ? context.stateDirectory
          : join(outputDir, "state");
    if (layout === "linked" || layout.startsWith("aliased")) {
      await mkdir(context.stateDirectory, { mode: 0o700 });
      await symlink(
        context.stateDirectory,
        stateDirectory,
        process.platform === "win32" ? "junction" : "dir",
      );
    }
    if (layout.startsWith("aliased")) {
      const alias = join(context.root, "alias");
      await symlink(
        context.root,
        alias,
        process.platform === "win32" ? "junction" : "dir",
      );
      stateDirectory = join(alias, "results", "state");
      if (layout === "aliased-child")
        stateDirectory = join(stateDirectory, "child");
    }
    if (layout === "inverse") {
      const inside = join(outputDir, "state");
      await mkdir(inside, { mode: 0o700 });
      await symlink(
        inside,
        stateDirectory,
        process.platform === "win32" ? "junction" : "dir",
      );
    }
    context.dependencies.environment.CODEX_SECURITY_STATE_DIR = stateDirectory;
    const first = completed(
      await importScan(
        {
          ...context.options,
          outputDir: join(context.root, "previous"),
        },
        context.dependencies,
      ),
    );
    const repository = join(context.root, "repository");
    await mkdir(repository);
    await writeFile(
      join(repository, "example.ts"),
      "export const value = 1;\n",
    );
    const client = new TestClient(context.options.config!, {
      ...context.dependencies,
      runWorkbench,
    });
    try {
      await expect(
        client.run(repository, {
          mock: true,
          outputDir,
          archiveExisting: true,
        }),
      ).rejects.toThrow("workbench state or active database");
      const saved = await runWorkbench(context.workbenchOptions, [
        "get-scan",
        "--scan-id",
        first.manifest.scan.id,
      ]);
      expect((saved["scan"] as { scanId: string }).scanId).toBe(
        first.manifest.scan.id,
      );
      expect(await readFile(first.manifestPath, "utf8")).toContain(
        first.manifest.scan.id,
      );
    } finally {
      await client.close();
    }
  },
);

test.each(["active scan", "missing parent"])(
  "registration preserves output when rejecting %s",
  async (reason) => {
    const context = await fixture();
    const options = {
      ...context.options,
      outputDir: join(context.root, "results"),
    };
    const first = completed(await importScan(options, context.dependencies));
    const manifest = await readFile(first.manifestPath, "utf8");
    if (reason === "active scan") {
      using database = new Database(
        join(context.stateDirectory, "workbench.sqlite3"),
      );
      database.run("UPDATE scans SET status='running'");
    }
    await expect(
      importScan(
        {
          ...options,
          archiveExisting: true,
          ...(reason === "missing parent"
            ? { parentScanId: "00000000-0000-4000-8000-000000000001" }
            : {}),
        },
        context.dependencies,
      ),
    ).rejects.toThrow(
      reason === "active scan" ? "running scan" : "scan not found",
    );
    expect(await readFile(first.manifestPath, "utf8")).toBe(manifest);
    expect(storedScans(context)).toMatchObject([{ scan_dir: first.scanDir }]);
  },
);

test("registration preserves archived output when its response is lost after commit", async () => {
  const context = await fixture();
  const options = {
    ...context.options,
    outputDir: join(context.root, "results"),
  };
  const first = completed(await importScan(options, context.dependencies));
  const manifest = await readFile(first.manifestPath, "utf8");
  const loseRegistrationReply: typeof runWorkbench = async (
    options,
    args,
    input,
  ) => {
    const result = await runWorkbench(options, args, input);
    if (args[0] === "register-cli-scan")
      throw new Error("Synthetic response lost after commit");
    return result;
  };
  await expect(
    importScan(
      { ...options, archiveExisting: true },
      { ...context.dependencies, runWorkbench: loseRegistrationReply },
    ),
  ).rejects.toThrow("Synthetic response lost after commit");
  const scans = storedScans(context);
  expect(scans).toHaveLength(2);
  const archived = scans.find((scan) => scan.id === first.manifest.scan.id)!;
  expect(archived.scan_dir).not.toBe(first.scanDir);
  expect(
    await readFile(join(archived.scan_dir, "scan-manifest.json"), "utf8"),
  ).toBe(manifest);
  expect(
    await stat(join(first.scanDir, "scan-manifest.json")).catch(() => null),
  ).toBeNull();
});

test.each(["failure", "abort"] as const)(
  "an import %s after registration leaves a terminal saved scan",
  async (mode) => {
    const context = await fixture();
    const controller = new AbortController();
    const failureMessage = `--synthetic-import-completion-failure ${"detail ".repeat(20_000)}final cause`;
    const run: typeof runWorkbench = async (options, args, input) => {
      if (args[0] === "prepare-scan-completion" && mode === "failure") {
        throw new Error(failureMessage);
      }
      const result = await runWorkbench(options, args, input);
      if (args[0] === "register-cli-scan" && mode === "abort")
        controller.abort();
      return result;
    };
    const operation = importScan(
      { ...context.options, signal: controller.signal },
      {
        ...context.dependencies,
        runWorkbench: run,
      },
    );
    if (mode === "abort")
      await expect(operation).rejects.toBeInstanceOf(ScanInterruptedError);
    else await expect(operation).rejects.toThrow(failureMessage);
    const scans = storedScans(context);
    expect(scans).toHaveLength(1);
    expect(scans[0]!.status).toBe("failed");
    if (mode === "failure") {
      const saved = await runWorkbench(context.workbenchOptions, [
        "get-scan",
        "--scan-id",
        scans[0]!.id,
      ]);
      expect(saved["scan"]).toMatchObject({ failureMessage });
    }
  },
);
