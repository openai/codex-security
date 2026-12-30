import * as childProcess from "node:child_process";
import * as filesystem from "node:fs/promises";
import {
  cp,
  mkdir,
  readdir,
  readFile,
  realpath,
  stat,
  rm,
  symlink,
  writeFile,
} from "node:fs/promises";
import { existsSync } from "node:fs";
import { basename, join, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { PassThrough, Writable } from "node:stream";
import { afterEach, describe, expect, spyOn, test } from "bun:test";
import Papa from "papaparse";
import { exportArtifact } from "../src/index.js";
import { gitText } from "./support/shell.js";
import {
  resolveArtifactExportOutput,
  readThreatModelPath,
  runArtifactExport,
  writeThreatModel,
} from "../src/artifact-export.js";
import { reseal } from "./support/sealed-scan.js";
import { trackingFixture } from "./support/tracking-fixture.js";
import { writeCompactJson } from "./support/json.js";
import {
  copyCompletedScan,
  copyCompletedScanFixture,
  PLUGIN_ROOT,
} from "./plugin-root.js";
import { loadContract } from "../src/contract.js";

import {
  createApiTestFixtures,
  scopedTemporaryDirectory,
} from "./support/temporary-directories.js";

const fixtures = createApiTestFixtures("codex-security-export-", false);
afterEach(fixtures.cleanup);

const caseInsensitiveVolume = await (async () => {
  await using probe = await scopedTemporaryDirectory(
    "codex-security-case-probe-",
    false,
  );
  await mkdir(join(probe.path, "reports"));
  return existsSync(join(probe.path, "REPORTS"));
})();

describe("offline artifact export", () => {
  const scanDir = join(PLUGIN_ROOT, "examples", "completed-scan");
  const json = { format: "json", output: "-" } as const;
  const markdown = {
    artifact: "threat-model",
    format: "md",
    output: "-",
  } as const;

  test.each([undefined, new Error("late write failure")])(
    "cancels directory JSON stdout before a pending write reports %s",
    async (error) => {
      const controller = new AbortController();
      let settleWrite!: (error?: Error | null) => void;
      const output = new Writable({
        write(_chunk, _encoding, callback) {
          settleWrite = callback;
          controller.abort();
        },
        destroy(cause, callback) {
          setImmediate(() => callback(cause));
        },
      });
      const args = { scanDir, ...json, signal: controller.signal };
      await expect(runArtifactExport(args, output)).rejects.toMatchObject({
        name: "AbortError",
      });
      expect(output.destroyed).toBe(false);
      const closed = new Promise((resolve) => output.once("close", resolve));
      settleWrite(error);
      if (error) await closed;
      else await new Promise<void>((resolve) => setImmediate(resolve));
      expect(output.listenerCount("error")).toBe(0);
      output.destroy();
    },
  );

  test("returns the sealed JSON bytes without launching a subprocess", async () => {
    using spawn = spyOn(childProcess, "spawn");
    expect(await runArtifactExport({ scanDir, ...json })).toBe(
      await readFile(join(scanDir, "findings.json"), "utf8"),
    );
    expect(spawn).not.toHaveBeenCalled();
  });

  const formats = ["csv", "html", "servicenow-avit", "sarif"] as const;
  const template = fileURLToPath(
    new URL("../../../examples/servicenow-avit-template.csv", import.meta.url),
  );
  function projection(scanDir: string, format: (typeof formats)[number]) {
    return {
      scanDir,
      format,
      output: "-",
      savedDeferredCount: 3,
      avitTemplate: format === "servicenow-avit" ? template : undefined,
    };
  }

  test.each(formats)(
    "%s streams only leads with integer indices",
    async (format) => {
      const dir = await fixtures.temporaryDirectory();
      await copyCompletedScanFixture(dir, "completed-scan");
      const path = join(dir, "findings.json");
      const doc = JSON.parse(await readFile(path, "utf8"));
      const lead = {
        report: "alerts.sarif",
        run: 0,
        result: 1,
        ruleId: "retained",
      };
      doc.findings[0].provenance.lead = {
        ...lead,
        chain: [
          { ...lead, run: 2, ruleId: "decimal-run" },
          { ...lead, result: 3, ruleId: "decimal-result" },
        ],
      };
      // Legacy steps can be a single string, including a spreadsheet formula.
      doc.findings[0].attackPath.steps = "=verify";
      const findings = JSON.stringify(doc)
        .replace('"run":2,', '"run":2.0,')
        .replace('"result":3,', '"result":3e0,');
      await writeFile(path, findings);
      await reseal(dir);

      const stdout = new PassThrough();
      const stderr = new PassThrough();
      await runArtifactExport(projection(dir, format), stdout, stderr);
      const output = stdout.read().toString("utf8");
      expect(output).toContain("Lead alerts: retained");
      expect(output).not.toContain("decimal-");
      if (format === "servicenow-avit") {
        expect(output).toContain(",'=verify,");
        expect(stderr.read()?.toString() ?? "").toContain(
          "Deferred review items: 3",
        );
      }
    },
  );

  test("AVIT escapes formula steps and rejects formula IDs before export", async () => {
    const scan = await trackingFixture(await fixtures.temporaryDirectory());
    const finding = scan.findings.findings[0]!;
    finding.taxonomy.cwe = [];
    finding.attackPath = { steps: ["  =SUM(1,2)"] };
    finding.title = 'Input",=1+1\r\n=2+2';
    await scan.save();

    const args = projection(scan.scanDir, "servicenow-avit");
    const csv = (await runArtifactExport(args, undefined, new PassThrough()))!;
    const { data, errors } = Papa.parse(csv, {
      header: true,
      skipEmptyLines: true,
    });
    expect(errors).toEqual([]);
    expect(data).toHaveLength(1);
    expect(data[0]).toMatchObject({
      "Vulnerability ID": finding.findingId,
      "Steps to reproduce": "'  =SUM(1,2)",
      "Technical details": expect.stringContaining(finding.title),
    });

    finding.findingId = "=1+1";
    await scan.save();
    await expect(runArtifactExport(args)).rejects.toThrow("findingId");
  });

  test("matches GitHub line hashes across chunk and newline boundaries", async () => {
    const sourceRoot = await fixtures.temporaryDirectory();
    const src = join(sourceRoot, "src");
    await mkdir(src);
    const file = join(src, "extract.py");
    // The CRLF straddles a read boundary. Lines 40 and 41 have identical
    // windows including an astral character and malformed UTF-8.
    const line = Buffer.concat([
      Buffer.from("é \t😀"),
      Buffer.from([0xff]),
      Buffer.from("x".repeat(100)),
    ]);
    const prefix = Buffer.from("a".repeat(65535) + "\r\n" + "\n".repeat(38));
    const args = {
      scanDir,
      sourceRoot,
      format: "sarif",
      output: "-",
    } as const;
    for (const data of [
      Buffer.concat([prefix, line, Buffer.from("\r"), line]),
      Buffer.from("\n".repeat(40)),
    ]) {
      await writeFile(file, data);
      const actual = (await runArtifactExport(args))!;
      const hash =
        JSON.parse(actual).runs[0].results[0].partialFingerprints
          .primaryLocationLineHash;
      expect(hash.endsWith(data.length > 40 ? ":2" : ":1")).toBe(true);
    }
    const moved = join(sourceRoot, "relocated");
    await filesystem.rename(src, moved);
    await symlink(moved, src);
    expect(await runArtifactExport(args)).not.toContain(
      "primaryLocationLineHash",
    );
    await expect(
      runArtifactExport({ ...args, sourceRoot: file }),
    ).rejects.toThrow("source root: expected an existing directory");
  });

  test.skipIf(process.platform !== "linux").each([...formats, "json"] as const)(
    "writes %s with the stdout bytes, private permissions and diagnostics",
    async (format) => {
      const root = await fixtures.temporaryDirectory();
      const output = join(root, "export");
      const args = {
        ...(format === "json"
          ? { scanDir, ...json }
          : projection(scanDir, format)),
        output,
      };
      const expected = new PassThrough();
      const reference = Buffer.from(
        (await runArtifactExport(
          { ...args, output: "-" },
          undefined,
          expected,
        ))!,
      );
      const actual = new PassThrough();
      await runArtifactExport({ ...args, noClobber: true }, undefined, actual);
      expect(await readFile(output)).toEqual(reference);
      expect((await stat(output)).mode & 0o777).toBe(0o600);
      expect(actual.read()).toEqual(expected.read());
      await writeFile(output, "previous");
      await expect(
        runArtifactExport({ ...args, noClobber: true }),
      ).rejects.toThrow(
        `${output} already exists. Use --output FILE to choose or replace a file.`,
      );
      expect(await readFile(output, "utf8")).toBe("previous");
      await runArtifactExport(args, undefined, actual);
      expect(await readFile(output)).toEqual(reference);
      expect(await readdir(root)).toEqual(["export"]);
    },
  );

  test.skipIf(process.platform !== "linux")(
    "preserves sealed files and AVIT templates even through aliases",
    async () => {
      const root = await fixtures.temporaryDirectory();
      const dir = await copyCompletedScan(root);
      const output = join(dir, "exports", "findings.json");
      const args = { scanDir: dir, ...json, output };
      await runArtifactExport(args);
      const findings = join(dir, "findings.json");
      expect(await readFile(output)).toEqual(await readFile(findings));
      await rm(output);
      await filesystem.link(findings, output);
      await expect(runArtifactExport(args)).rejects.toThrow(
        "cannot overwrite a sealed scan artifact",
      );
      await rm(output);
      await symlink(findings, output);
      await expect(runArtifactExport(args)).rejects.toThrow(
        "expected a regular non-symlink file",
      );
      const alias = join(root, "export.csv");
      const avitTemplate = join(root, "template.csv");
      await cp(template, avitTemplate);
      await filesystem.link(avitTemplate, alias);
      await expect(
        runArtifactExport({
          ...args,
          avitTemplate,
          output: alias,
          format: "servicenow-avit",
        }),
      ).rejects.toThrow("cannot overwrite the reusable template");
    },
  );

  test.skipIf(process.platform !== "linux")(
    "preserves undecodable source paths and never redirects output to a replacement character",
    async () => {
      const root = await fixtures.temporaryDirectory();
      const raw = Buffer.concat([Buffer.from(root + "/"), Buffer.from([0xff])]);
      const alias = join(root, "source");
      const other = join(root, "\ufffd");
      await mkdir(raw);
      await symlink(raw, alias);
      await mkdir(other);
      for (const path of [alias, other]) {
        await mkdir(join(path, "src"));
        await writeFile(
          join(path, "src", "extract.py"),
          "\n".repeat(40) + basename(path),
        );
      }
      const args = {
        scanDir,
        sourceRoot: alias,
        output: "-",
        format: "sarif",
      } as const;
      const actual = await runArtifactExport(args);
      expect(actual).toContain("primaryLocationLineHash");
      expect(actual).not.toBe(
        await runArtifactExport({ ...args, sourceRoot: other }),
      );
      await writeFile(join(other, "report"), "untouched");
      await expect(
        exportArtifact({
          source: { directory: scanDir },
          output: join(alias, "report"),
        }),
      ).rejects.toThrow("cannot be represented as UTF-8");
      expect(await readFile(join(other, "report"), "utf8")).toBe("untouched");
    },
  );

  test("rejects a source root for JSON before traversing its directories", async () => {
    const missing = join(await fixtures.temporaryDirectory(), "missing");
    await expect(
      runArtifactExport({ ...json, scanDir, sourceRoot: missing + sep + ".." }),
    ).rejects.toThrow("source-root is only supported for SARIF exports");
  });

  test("never retries rejected seals or emits partial findings", async () => {
    const dir = await copyCompletedScan(await fixtures.temporaryDirectory());
    const path = join(dir, "scan-manifest.json");
    const original = await readFile(path, "utf8");
    const manifest = JSON.parse(original);
    const output = new PassThrough();
    manifest.scan.target.snapshotDigest += "\n";
    await writeCompactJson(path, manifest);
    await expect(
      runArtifactExport(projection(dir, "csv"), output),
    ).rejects.toThrow("snapshotDigest");
    manifest.scan.target.snapshotDigest =
      manifest.scan.target.snapshotDigest.trimEnd();
    manifest.scan.artifacts = {};
    await writeCompactJson(path, manifest);
    await expect(
      runArtifactExport(projection(dir, "csv"), output),
    ).rejects.toThrow("artifacts");
    manifest.scan.artifacts = [];
    await writeCompactJson(path, manifest);
    for (const format of formats) {
      const purpose =
        format === "sarif"
          ? "SARIF projection"
          : format.toUpperCase() + " export";
      await expect(
        runArtifactExport(projection(dir, format), output),
      ).rejects.toThrow(purpose + " requires a sealed scan");
    }
    await writeFile(path, original);
    await filesystem.appendFile(join(dir, "findings.json"), "\n");
    for (const format of ["html", "sarif"] as const)
      await expect(
        runArtifactExport(projection(dir, format), output),
      ).rejects.toThrow(/digest|SHA-256|seal/iu);
    expect(output.read()).toBeNull();
  });

  const request = { source: { directory: scanDir }, ...json };

  test("exports standalone HTML and rejects source roots and scan artifact replacement", async () => {
    const directory = await copyCompletedScan(
      await fixtures.temporaryDirectory(),
    );
    const output = join(directory, "exports", "findings.html");
    const options = { source: { directory }, format: "html", output } as const;
    await expect(
      // @ts-expect-error Only SARIF exports accept a source root.
      exportArtifact({ ...options, sourceRoot: directory }),
    ).rejects.toThrow("source-root is only supported for SARIF exports");
    await expect(
      exportArtifact({ ...options, output: join(directory, "findings.json") }),
    ).rejects.toThrow("cannot overwrite a scan artifact");
    await exportArtifact(options);
    const html = await readFile(output, "utf8");
    expect(html).toStartWith("<!DOCTYPE html>");
    expect(html).toContain("src/extract.py:41-44");
  });

  test("ignores a deprecated interpreter path for directory exports", async () => {
    const pythonPath = join(PLUGIN_ROOT, "missing-python");
    const output = join(await fixtures.temporaryDirectory(), "out");
    await exportArtifact({ ...request, pythonPath, output });
    expect(await readFile(output)).toEqual(
      await readFile(join(scanDir, "findings.json")),
    );
  });

  test("rejects unknown artifact kinds from JavaScript callers requesting JSON stdout", async () => {
    // @ts-expect-error JavaScript callers can supply an invalid artifact name.
    const result = exportArtifact({ ...request, artifact: "threatmodel" });
    await expect(result).rejects.toThrow("--export-artifact");
  });

  test("exports persisted run warnings without changing sealed documents", async () => {
    const root = await fixtures.temporaryDirectory();
    const scanDir = join(root, "scan");
    const output = join(root, "results.sarif");
    await copyCompletedScanFixture(scanDir, "completed-scan");
    const manifestPath = join(scanDir, "scan-manifest.json");
    const manifest = JSON.parse(await readFile(manifestPath, "utf8"));
    const text = "Synthetic run warning.";
    manifest.scan.warnings = [text];
    const bytes = JSON.stringify(manifest);
    await writeFile(manifestPath, bytes);
    const findingsPath = join(scanDir, "findings.json");
    const findings = await readFile(findingsPath);

    const result = await exportArtifact({
      source: { directory: scanDir },
      format: "sarif",
      output,
    });
    expect(result.path).toBe(output);
    const run = JSON.parse(await readFile(output, "utf8")).runs[0];
    expect(run.invocations).toEqual([
      {
        executionSuccessful: true,
        toolExecutionNotifications: [{ level: "warning", message: { text } }],
      },
    ]);
    expect(await readFile(manifestPath, "utf8")).toBe(bytes);
    expect(await readFile(findingsPath)).toEqual(findings);
  });

  test("resolves outputs within and outside the current directory before scan-local exports exist", async () => {
    const root = await fixtures.temporaryDirectory();
    const scanDir = join(root, "scan");
    const repository = join(root, "repository");
    await mkdir(scanDir);
    await mkdir(repository);
    const canonical = await realpath(root);
    const local = join("scan", "exports", "findings.json");
    for (const [cwd, destination] of [
      [repository, "repository"],
      [repository, "findings.json"],
      [repository, local],
      [root, local],
    ] as const) {
      const result = await resolveArtifactExportOutput(
        { scanDir, output: join(root, destination), format: "json" },
        cwd,
      );
      expect(result.output).toBe(join(canonical, destination));
    }
  });

  test.skipIf(!caseInsensitiveVolume)(
    "accepts an export parent accessed through a case alias",
    async () => {
      const root = await fixtures.temporaryDirectory();
      await mkdir(join(root, "reports"));
      const result = await resolveArtifactExportOutput(
        {
          scanDir: join(root, "scan"),
          format: "json",
          output: join(root, "REPORTS", "result.json"),
        },
        root,
      );
      await writeFile(result.output, "synthetic export");
      expect(await readFile(join(root, "reports", "result.json"), "utf8")).toBe(
        "synthetic export",
      );
    },
  );

  test("resolves real export directories while refusing linked repository parents", async () => {
    const root = await fixtures.temporaryDirectory();
    const reports = join(root, "reports");
    await mkdir(reports);
    const link = join(root, "linked");
    await symlink(reports, link, "junction");
    const options = {
      scanDir: join(root, "scan"),
      format: "json" as const,
      output: join(reports, "result.json"),
    };
    expect((await resolveArtifactExportOutput(options, root)).output).toBe(
      join(await realpath(reports), "result.json"),
    );
    await expect(
      resolveArtifactExportOutput(
        { ...options, output: join(link, "result.json") },
        root,
      ),
    ).rejects.toThrow("cannot traverse a repository symlink");
  });

  test("rejects a repository output ancestor replaced after resolution", async () => {
    const root = await fixtures.temporaryDirectory();
    const repository = join(root, "repository");
    const scanDir = join(root, "scan");
    const outside = join(root, "outside");
    const parent = join(repository, "reports");
    const outsideOutput = join(outside, "result.md");
    await mkdir(repository);
    await mkdir(scanDir);
    await mkdir(outside);
    await writeFile(join(scanDir, "THREAT_MODEL.md"), "# Synthetic model\n");
    await writeFile(outsideOutput, "Unrelated file\n");
    await symlink(outside, parent, "junction");
    let replaced = false;
    const originalRealpath = filesystem.realpath;
    using _resolving = spyOn(filesystem, "realpath").mockImplementation((async (
      ...args: Parameters<typeof originalRealpath>
    ) => {
      const canonical = await originalRealpath(...args);
      if (args[0] === parent && !replaced) {
        replaced = true;
        await rm(parent, { recursive: true, force: true });
        await mkdir(parent);
      }
      return canonical;
    }) as typeof originalRealpath);
    const exporting = async () => {
      const prepared = await resolveArtifactExportOutput(
        {
          scanDir,
          output: join(parent, "result.md"),
          artifact: "threat-model",
          format: "md",
        },
        repository,
      );
      await runArtifactExport(prepared);
    };
    await expect(exporting()).rejects.toThrow(
      "cannot traverse a repository symlink",
    );
    expect(replaced).toBe(true);
    expect(await readFile(outsideOutput, "utf8")).toBe("Unrelated file\n");
  });

  test.each(["repository", "descendant"])(
    "checks repository-owned symlinks below an external alias into a %s",
    async (destination) => {
      const root = await fixtures.temporaryDirectory();
      const repository = join(root, "repository");
      const source =
        destination === "repository" ? repository : join(repository, "src");
      const alias = join(root, "alias");
      const outside = join(root, "outside");
      await mkdir(source, { recursive: true });
      await mkdir(outside);
      await symlink(source, alias, "junction");
      const options = {
        scanDir: join(root, "scan"),
        format: "sarif" as const,
        output: join(alias, "results.sarif"),
      };
      expect(
        (await resolveArtifactExportOutput(options, repository)).output,
      ).toBe(join(await realpath(source), "results.sarif"));
      for (const linkTarget of [outside, source]) {
        const reports = join(source, "reports");
        await symlink(linkTarget, reports, "junction");
        await expect(
          resolveArtifactExportOutput(
            { ...options, output: join(alias, "reports", "results.sarif") },
            repository,
          ),
        ).rejects.toThrow("cannot traverse a repository symlink");
        await rm(reports, { recursive: true, force: true });
      }
    },
  );

  test("uses the same export paths throughout a Git checkout", async () => {
    const root = await fixtures.temporaryDirectory();
    const repository = join(root, "repository");
    gitText(["init", "-q", repository]);
    const src = join(repository, "src");
    const reports = join(repository, "reports");
    const alias = join(repository, "alias");
    await mkdir(src);
    await mkdir(reports);
    await symlink(reports, alias, "junction");
    const options = {
      scanDir: join(root, "scan"),
      format: "sarif" as const,
      output: join(reports, "result.sarif"),
    };
    for (const directory of [repository, src]) {
      expect(
        (await resolveArtifactExportOutput(options, directory)).output,
      ).toBe(join(await realpath(reports), "result.sarif"));
      await expect(
        resolveArtifactExportOutput(
          { ...options, output: join(alias, "result.sarif") },
          directory,
        ),
      ).rejects.toThrow("cannot traverse a repository symlink");
    }
  });

  test("preserves trusted output aliases outside the repository", async () => {
    const root = await fixtures.temporaryDirectory();
    const repository = join(root, "repository");
    const reports = join(root, "reports");
    const alias = join(root, "alias");
    await mkdir(repository);
    await mkdir(reports);
    await symlink(reports, alias, "junction");
    expect(
      (
        await resolveArtifactExportOutput(
          {
            scanDir: join(root, "scan"),
            format: "sarif",
            output: join(alias, "results.sarif"),
          },
          repository,
        )
      ).output,
    ).toBe(join(await realpath(reports), "results.sarif"));
  });

  test.skipIf(process.platform !== "linux" && process.platform !== "darwin")(
    "prints a sealed model in process and rejects a broken seal before writing",
    async () => {
      const root = await fixtures.temporaryDirectory();
      const scanDir = join(root, "scan");
      await copyCompletedScanFixture(scanDir, "completed-scan");
      const manifestPath = join(scanDir, "scan-manifest.json");
      const manifest = JSON.parse(await readFile(manifestPath, "utf8"));
      const content = "# Model — 安全\r\n\r\nComponent boundaries.\n";
      manifest.scan.threatModel = { format: "markdown", content };
      Object.assign(manifest.scan.target, {
        kind: "git_diff",
        baseRevision: "base",
        headRevision: "head",
      });
      manifest.scan.status = "interrupted";
      manifest.scan.startedAt = "2026-05-31t17:30:00-00:30";
      manifest.scan.completedAt = "2026-05-31t18:09:00.123456789z";
      await writeCompactJson(manifestPath, manifest);
      await writeFile(join(scanDir, "threatmodel.md"), "stale projection");
      await rm(join(scanDir, "report.md"), { force: true });
      const args = { scanDir, ...markdown };
      const expected = await runArtifactExport(args);
      using spawn = spyOn(childProcess, "spawn");
      const stdout = new PassThrough();
      await runArtifactExport(args, stdout);
      const printed = stdout.read().toString("utf8");
      expect(printed).toStartWith(content);
      expect(printed).toBe(expected);
      const controller = new AbortController();
      let finishWrite!: (error?: Error) => void;
      const reason = new Error("cancelled model export");
      const blocked = new Writable({
        write(_chunk, _encoding, callback) {
          finishWrite = callback;
          controller.abort(reason);
        },
      });
      await expect(
        runArtifactExport({ ...args, signal: controller.signal }, blocked),
      ).rejects.toBe(reason);
      // The caller's stream can still report a write error after cancellation.
      const closed = new Promise<void>((resolve) =>
        blocked.once("close", resolve),
      );
      finishWrite(new Error("pipe closed"));
      await closed;
      await filesystem.appendFile(join(scanDir, "findings.json"), "\n");
      await expect(runArtifactExport(args, stdout)).rejects.toThrow(
        "sealed artifact changed",
      );
      expect(stdout.read()).toBeNull();
      expect(spawn).not.toHaveBeenCalled();
    },
  );

  test.each(["snapshotDigest", "startedAt"] as const)(
    "rejects an invalid %s before printing a sealed model",
    async (field) => {
      const root = await fixtures.temporaryDirectory();
      const scanDir = join(root, "scan");
      await copyCompletedScanFixture(scanDir, "completed-scan");
      const path = join(scanDir, "scan-manifest.json");
      const manifest = JSON.parse(await readFile(path, "utf8"));
      manifest.scan.threatModel = { summary: "Service boundaries." };
      if (field === "snapshotDigest")
        manifest.scan.target.snapshotDigest += "\n";
      else manifest.scan.startedAt = "2026-05-31T18:00:00+00:60";
      await writeCompactJson(path, manifest);
      const stdout = new PassThrough();
      await expect(
        runArtifactExport({ scanDir, ...markdown }, stdout),
      ).rejects.toThrow(field);
      expect(stdout.read()).toBeNull();
    },
  );

  test("stdout retains policy, draft and legacy model selection", async () => {
    const root = await fixtures.temporaryDirectory();
    const print = () => runArtifactExport({ scanDir: root, ...markdown });
    await writeFile(join(root, "threat_model.md"), "# Legacy\r\n");
    expect(await print()).toBe("# Legacy\r\n");
    await writeCompactJson(join(root, "policy-draft.json"), {
      documentType: "codex-security.policy-draft",
      threatModel: { format: "markdown", content: "# Policy" },
    });
    expect(await print()).toStartWith("# Policy");
    await writeCompactJson(join(root, "scan-manifest.json"), {
      scan: {
        status: "completed",
        sealedAt: "legacy timestamp",
        artifacts: [],
        path: "\udcff",
        threatModel: { format: "markdown", content: "# Draft" },
      },
    });
    expect(await print()).toStartWith("# Draft");
  });

  async function checkModelExport(
    scanDir: string,
    output = process.platform === "linux"
      ? join(scanDir, "exports", "threatmodel.md")
      : join(scanDir, "../model.md"),
  ) {
    const { path, provenance } = await exportArtifact({
      source: { directory: scanDir },
      artifact: "threat-model",
      output,
    });
    expect(path).toBe(await realpath(output));
    const contents = await runArtifactExport({ scanDir, ...markdown });
    expect(await readFile(output)).toEqual(Buffer.from(contents!));
    if (process.platform === "linux") {
      expect((await stat(output)).mode & 0o777).toBe(0o600);
      await expect(
        runArtifactExport({ scanDir, ...markdown, output, noClobber: true }),
      ).rejects.toThrow("already exists");
    }
    return { contents, output, provenance };
  }

  test.each(["scan", "sealed Markdown", "draft"])(
    "exports the %s model with its saved status and ignores stale projections",
    async (kind) => {
      const root = await fixtures.temporaryDirectory();
      const scanDir = join(root, "scan");
      const manifestPath = join(scanDir, "scan-manifest.json");
      const threatModel = { summary: "Component boundary", assets: ["data"] };
      const legacy = join(scanDir, "THREAT_MODEL.md");
      const historical = "\ufeff# Historical\r\n  \r\n";
      await mkdir(scanDir);
      await writeFile(legacy, historical);
      if (kind === "draft") {
        await writeCompactJson(manifestPath, {
          scan: { threatModel, status: "completed", oldPath: "\udcff" },
        });
      } else {
        await copyCompletedScanFixture(scanDir, "completed-scan");
        const manifest = JSON.parse(await readFile(manifestPath, "utf8"));
        if (kind === "scan") manifest.scan.threatModel = threatModel;
        else
          manifest.scan.artifacts.push({
            path: "./THREAT_MODEL.md",
            mediaType: "text/markdown",
          });
        await reseal(scanDir, manifest);
        await writeFile(join(scanDir, "threatmodel.md"), "unindexed, stale");
      }
      const { contents, output, provenance } = await checkModelExport(scanDir);
      expect(provenance).toMatchObject({
        source: "scan",
        status: kind === "draft" ? "draft" : "completed",
        provisional: kind === "draft",
      });
      if (kind === "draft") {
        const metadata = await runArtifactExport({
          scanDir,
          ...markdown,
          output,
          includeMetadata: true,
        });
        expect(metadata).toBe(
          JSON.stringify({ path: output, provenance, threatModel }),
        );
        expect(await readFile(output)).toEqual(Buffer.from(contents!));
      }
      if (kind === "sealed Markdown") {
        expect(contents).toBe(historical);
        await writeFile(legacy, "changed");
        await expect(
          runArtifactExport({ scanDir, ...markdown, output }),
        ).rejects.toThrow("sealed artifact changed");
        expect(await readFile(output, "utf8")).toBe(historical);
      } else {
        expect(contents).toContain(threatModel.summary);
        expect(contents).not.toContain("unindexed, stale");
      }
    },
  );

  test("recognizes exact current and earlier diff model footers", async () => {
    const root = await fixtures.temporaryDirectory();
    const directory = await copyCompletedScan(root);
    const path = join(directory, "scan-manifest.json");
    const draft = JSON.parse(await readFile(path, "utf8"));
    Object.assign(draft.scan.target, {
      kind: "git_diff",
      baseRevision: "base",
      headRevision: "head",
      revision: "older",
      displayName: "example.com/repo_name",
    });
    draft.scan.threatModel = { summary: "Service boundaries." };
    await writeCompactJson(path, draft);
    const options = { pluginRoot: PLUGIN_ROOT };
    await writeThreatModel(directory);
    const { manifest } = await loadContract(directory, options);
    const lookup = () =>
      readThreatModelPath(directory, { ...options, manifest });
    const modelPath = join(directory, "threatmodel.md");
    const current = await readFile(modelPath, "utf8");
    expect(current).toContain("- Diff base: base\n- Revision: head");
    expect(await lookup()).toBe(modelPath);
    const earlier = current
      .replace("- Diff base: base\n- Revision: head", "- Revision: older")
      .replace("repo_name", "repo\\_name");
    await writeFile(modelPath, earlier);
    expect(await lookup()).toBe(modelPath);
    await writeFile(
      modelPath,
      earlier.replace("Service boundaries.", "Stale model."),
    );
    expect(await lookup()).toBeNull();
  });

  test("only exposes a document matching the current canonical model", async () => {
    const root = await fixtures.temporaryDirectory();
    const modelPath = join(root, "threatmodel.md");
    const manifest = {
      documentType: "codex-security.policy-draft",
      status: "completed",
      threatModel: { format: "markdown", content: "# Original model\n" },
    };
    await writeCompactJson(join(root, "policy-draft.json"), manifest);
    await writeThreatModel(root);
    expect(await readThreatModelPath(root)).toBe(modelPath);
    manifest.threatModel.content = "# Updated model\n";
    await writeCompactJson(join(root, "policy-draft.json"), manifest);
    expect(await readThreatModelPath(root)).toBeNull();
    expect(await readFile(modelPath, "utf8")).toContain("Original model");
    await writeThreatModel(root);
    expect(await readThreatModelPath(root)).toBe(modelPath);
    const controller = new AbortController();
    controller.abort(new Error("Synthetic path lookup cancellation"));
    await expect(
      readThreatModelPath(root, {
        signal: controller.signal,
      }),
    ).rejects.toThrow("Synthetic path lookup cancellation");
  });

  test("recognizes earlier marker and URL escaping in sealed models", async () => {
    const root = await fixtures.temporaryDirectory();
    const directory = await copyCompletedScan(root);
    const path = join(directory, "scan-manifest.json");
    const draft = JSON.parse(await readFile(path, "utf8"));
    draft.scan.threatModel = {
      summary: "---",
      assets: ["#"],
      scope: {
        includePaths: ["src/"],
        summary: "https://example.com/a_b/_next",
      },
    };
    await writeCompactJson(path, draft);
    const options = { pluginRoot: PLUGIN_ROOT };
    await writeThreatModel(directory);
    const { manifest } = await loadContract(directory, options);
    const lookup = () =>
      readThreatModelPath(directory, { ...options, manifest });
    const modelPath = join(directory, "threatmodel.md");
    const current = await readFile(modelPath, "utf8");
    const oldBody = current.replace("\\---", "---").replace("- \\#", "- #");
    const oldUrl = (doc: string) => doc.replace("a_b/_next", "a_b/\\_next");
    for (const stored of [oldBody, oldUrl(current), oldUrl(oldBody)]) {
      expect(stored).not.toBe(current);
      await writeFile(modelPath, stored);
      expect(await lookup()).toBe(modelPath);
    }
    await writeFile(modelPath, current.replace("\\---", "---"));
    expect(await lookup()).toBeNull();
    await writeFile(modelPath, oldUrl(oldBody) + "stale");
    expect(await lookup()).toBeNull();
  });

  test("exports canonical policy Markdown before completion without its convenience file", async () => {
    const root = await fixtures.temporaryDirectory();
    const source = join(root, "policy");
    const output = join(root, "threatmodel.md");
    const content =
      "# Component model\n\n| Asset | Boundary |\n| --- | --- |\n| Café | Caller → service |\n\n```text\nline one\n  line two\n```\n";
    const manifest = {
      documentType: "codex-security.policy-draft",
      schemaVersion: "1.0",
      repository: "/synthetic/repository",
      scope: "services/api",
      revision: "synthetic-revision",
      status: "threat_model_ready",
      threatModel: {
        format: "markdown",
        content,
        scope: { includePaths: ["services/api"], excludePaths: [] },
        origin: "generated",
      },
    };
    await mkdir(source);
    const original = JSON.stringify(manifest);
    await writeFile(join(source, "policy-draft.json"), original);
    const { contents: exported, provenance } = await checkModelExport(
      source,
      output,
    );
    expect(provenance).toMatchObject({
      source: "policy",
      status: "threat_model_ready",
      provisional: true,
    });
    expect(exported).toStartWith(content);
    expect(exported).toContain("services/api");
    expect(await readFile(join(source, "policy-draft.json"), "utf8")).toBe(
      original,
    );
  });

  test("exports historical Markdown and rejects missing models or overwriting source artifacts", async () => {
    const root = await fixtures.temporaryDirectory();
    const source = join(root, "policy");
    await mkdir(source);
    const write = (output: string) =>
      exportArtifact({
        source: { directory: source },
        artifact: "threat-model",
        output,
      });
    await expect(write(join(root, "missing.md"))).rejects.toThrow(
      "No saved threat model",
    );
    const legacy = join(source, "THREAT_MODEL.md");
    const original = "\ufeff# Historical model\r\n  \r\n";
    await writeFile(legacy, original);
    expect(await readThreatModelPath(source)).toBe(legacy);
    const { contents, provenance } = await checkModelExport(source);
    expect(provenance).toMatchObject({
      source: "THREAT_MODEL.md",
      provisional: true,
      status: "unknown",
    });
    expect(contents).toBe(original);
    await expect(write(legacy)).rejects.toThrow(
      "cannot overwrite a scan artifact",
    );
    expect(await readFile(legacy, "utf8")).toBe(original);
  });

  test("does not expose a historical model through a linked parent directory", async () => {
    const root = await fixtures.temporaryDirectory();
    const source = join(root, "scan");
    const outside = join(root, "outside");
    await mkdir(source);
    await mkdir(join(outside, "01_context"), { recursive: true });
    await writeFile(
      join(outside, "01_context", "threat_model.md"),
      "# Unrelated model\n",
    );
    await symlink(
      outside,
      join(source, "artifacts"),
      process.platform === "win32" ? "junction" : "dir",
    );
    expect(await readThreatModelPath(source)).toBeNull();
    await expect(
      runArtifactExport({ scanDir: source, ...markdown }),
    ).rejects.toThrow();
  });
});
