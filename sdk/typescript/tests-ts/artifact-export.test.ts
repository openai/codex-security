import * as childProcess from "node:child_process";
import * as filesystem from "node:fs/promises";
import { EventEmitter } from "node:events";
import {
  cp,
  mkdir,
  mkdtemp,
  readdir,
  readFile,
  realpath,
  stat,
  rm,
  symlink,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { basename, delimiter, dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { PassThrough, Writable } from "node:stream";
import { runTestInSubprocess } from "./support/test-subprocess.js";
import { createCliTest } from "./support/cli-run.js";
import { afterEach, describe, expect, spyOn, test } from "bun:test";
import * as runtime from "../src/runtime.js";
import { exportArtifact } from "../src/index.js";
import {
  resolveArtifactExportOutput,
  readThreatModelPath,
  runArtifactExport,
  runArtifactHelper,
  writeThreatModel,
} from "../src/artifact-export.js";
import { reseal } from "./support/sealed-scan.js";
import { sha256 } from "./support/finding-identity.js";
import { copyCompletedScan, PLUGIN_ROOT } from "./plugin-root.js";
import { loadContract } from "../src/contract.js";
import * as contract from "../src/contract.js";
import { withProtectedExecutableRoots } from "../src/trusted-executable.js";
import { PYTHON } from "./support/security-policy.js";

import { quoteCliPath } from "../src/cli-argument.js";
import { createApiTestFixtures } from "./support/temporary-directories.js";

const fixtures = createApiTestFixtures("codex-security-export-", false);
afterEach(fixtures.cleanup);

const caseProbe = await mkdtemp(join(tmpdir(), "codex-security-case-probe-"));
await mkdir(join(caseProbe, "reports"));
const caseInsensitiveVolume = await stat(join(caseProbe, "REPORTS")).then(
  () => true,
  () => false,
);
await rm(caseProbe, { recursive: true, force: true });

describe("offline artifact export", () => {
  const scanDir = join(PLUGIN_ROOT, "examples", "completed-scan");
  const json = { format: "json", output: "-" } as const;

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

  test.skipIf(process.platform !== "linux")(
    "exports directory JSON through Python when procfs is unavailable",
    async () => {
      const access = filesystem.access;
      using _lookup = spyOn(filesystem, "access").mockImplementation(
        async (path, mode) => {
          if (path === "/proc/self/fd")
            throw Object.assign(new Error("No procfs"), { code: "ENOENT" });
          return access(path, mode);
        },
      );
      using python = spyOn(runtime, "resolvePluginPython");
      expect(await runArtifactExport({ scanDir, ...json })).toBe(
        await readFile(join(scanDir, "findings.json"), "utf8"),
      );
      expect(python).toHaveBeenCalled();
    },
  );

  const native = process.platform === "linux" || process.platform === "darwin";
  const formats = ["csv", "servicenow-avit", "sarif"] as const;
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

  test.skipIf(!native).each(formats)(
    "directory %s stdout matches Python bytes and diagnostics without invoking it",
    async (format) => {
      const dir = await fixtures.temporaryDirectory();
      await cp(scanDir, dir, { recursive: true });
      const path = join(dir, "findings.json");
      const doc = JSON.parse(await readFile(path, "utf8"));
      // A legacy scalar step needs normalization and spreadsheet escaping.
      doc.findings[0].attackPath.steps = "=verify";
      await writeFile(
        path,
        JSON.stringify(doc).replace('"startLine":41', '"startLine":41.0'),
      );
      await reseal(dir);
      const args = projection(dir, format);
      const expected = new PassThrough();
      const reference = await runArtifactExport(
        { ...args, pythonPath: PYTHON },
        undefined,
        expected,
      );
      const actual = new PassThrough();
      const output = new PassThrough();
      using python = spyOn(runtime, "resolvePluginPython");
      await runArtifactExport(args, output, actual);
      expect(output.read()).toEqual(Buffer.from(reference!));
      expect(actual.read()).toEqual(expected.read());
      expect(python).not.toHaveBeenCalled();
    },
  );

  test.skipIf(!native)(
    "matches GitHub line hashes across chunk and newline boundaries",
    async () => {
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
        const reference = await runArtifactExport({
          ...args,
          pythonPath: PYTHON,
        });
        using python = spyOn(runtime, "resolvePluginPython");
        const actual = (await runArtifactExport(args))!;
        expect(actual).toBe(reference!);
        const hash =
          JSON.parse(actual).runs[0].results[0].partialFingerprints
            .primaryLocationLineHash;
        expect(hash.endsWith(data.length > 40 ? ":2" : ":1")).toBe(true);
        expect(python).not.toHaveBeenCalled();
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
    },
  );

  test.skipIf(process.platform !== "linux").each([...formats, "json"] as const)(
    "writes %s with Python bytes, permissions and diagnostics",
    async (format) => {
      const root = await fixtures.temporaryDirectory();
      const output = join(root, "export");
      const args = {
        ...(format === "json"
          ? { scanDir, ...json }
          : projection(scanDir, format)),
        output,
      };
      const reference = join(root, "reference");
      const expected = new PassThrough();
      await runArtifactExport(
        { ...args, pythonPath: PYTHON, output: reference },
        undefined,
        expected,
      );
      using python = spyOn(runtime, "resolvePluginPython");
      const actual = new PassThrough();
      await runArtifactExport({ ...args, noClobber: true }, undefined, actual);
      expect(await readFile(output)).toEqual(await readFile(reference));
      expect((await stat(output)).mode).toBe((await stat(reference)).mode);
      expect(actual.read()).toEqual(expected.read());
      await writeFile(output, "previous");
      await expect(
        runArtifactExport({ ...args, noClobber: true }),
      ).rejects.toThrow(
        `${output} already exists. Use --output FILE to choose or replace a file.`,
      );
      expect(await readFile(output, "utf8")).toBe("previous");
      await runArtifactExport(args, undefined, actual);
      expect(await readFile(output)).toEqual(await readFile(reference));
      expect((await readdir(root)).sort()).toEqual(["export", "reference"]);
      expect(python).not.toHaveBeenCalled();
    },
  );

  test.skipIf(process.platform !== "linux")(
    "preserves sealed files and AVIT templates even through aliases",
    async () => {
      const root = await fixtures.temporaryDirectory();
      const dir = await copyCompletedScan(root);
      const output = join(dir, "exports", "findings.json");
      const args = { scanDir: dir, ...json, output };
      using python = spyOn(runtime, "resolvePluginPython");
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
      expect(python).not.toHaveBeenCalled();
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
      const reference = await runArtifactExport({
        ...args,
        pythonPath: PYTHON,
      });
      using python = spyOn(runtime, "resolvePluginPython");
      const actual = await runArtifactExport(args);
      expect(actual).toBe(reference);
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
      expect(python).not.toHaveBeenCalled();
    },
  );

  test.skipIf(process.platform !== "linux").each(["directory", "symlink"])(
    "refuses to overwrite a relocated scan after replacement by a %s",
    async (kind) => {
      const root = await fixtures.temporaryDirectory();
      const scanDir = await copyCompletedScan(root);
      const moved = join(root, "moved");
      const output = join(moved, "scan-manifest.json");
      const before = await readFile(join(scanDir, "scan-manifest.json"));
      const read = contract.readSealedFindingsExport;
      using _reader = spyOn(
        contract,
        "readSealedFindingsExport",
      ).mockImplementation(async (...args) => {
        const admitted = await read(...args);
        await filesystem.rename(scanDir, moved);
        if (kind === "directory") await mkdir(scanDir);
        else await symlink(moved, scanDir);
        return admitted;
      });
      using python = spyOn(runtime, "resolvePluginPython");
      await expect(
        runArtifactExport({ scanDir, ...json, output }),
      ).rejects.toThrow("Scan directory changed");
      expect(await readFile(output)).toEqual(before);
      expect(python).not.toHaveBeenCalled();
    },
  );

  test.skipIf(process.platform !== "linux")(
    "preserves a concurrently created default output and cleans up the stage",
    async () => {
      const root = await fixtures.temporaryDirectory();
      const output = join(root, "export");
      const link = filesystem.link;
      using _publish = spyOn(filesystem, "link").mockImplementation(
        async (from, to) => {
          await writeFile(output, "another export");
          await link(from, to);
        },
      );
      await expect(
        runArtifactExport({ scanDir, ...json, output, noClobber: true }),
      ).rejects.toThrow("already exists");
      expect(await readFile(output, "utf8")).toBe("another export");
      expect(await readdir(root)).toEqual(["export"]);
    },
  );

  test.skipIf(process.platform !== "linux")(
    "delegates exclusive publication when hard links are unavailable",
    async () => {
      const root = await fixtures.temporaryDirectory();
      const output = join(root, "export");
      using _publish = spyOn(filesystem, "link").mockRejectedValue(
        Object.assign(new Error("Links unsupported"), { code: "ENOTSUP" }),
      );
      using python = spyOn(runtime, "resolvePluginPython");
      await runArtifactExport({ scanDir, ...json, output, noClobber: true });
      expect(python).toHaveBeenCalled();
      expect(await readFile(output)).toEqual(
        await readFile(join(scanDir, "findings.json")),
      );
      expect(await readdir(root)).toEqual(["export"]);
    },
  );

  test.skipIf(process.platform !== "linux")(
    "never retries exclusive publication without the saved manifest digest",
    async () => {
      const dir = await copyCompletedScan(await fixtures.temporaryDirectory());
      const root = await fixtures.temporaryDirectory();
      const manifest = join(dir, "scan-manifest.json");
      const expectedManifestDigest = `sha256:${sha256(await readFile(manifest))}`;
      using _publish = spyOn(filesystem, "link").mockImplementation(
        async () => {
          // The new bytes still describe a valid scan, but differ from the pin.
          await filesystem.appendFile(manifest, "\n");
          throw Object.assign(new Error("Links unsupported"), {
            code: "ENOTSUP",
          });
        },
      );
      using python = spyOn(runtime, "resolvePluginPython");
      await expect(
        runArtifactExport({
          scanDir: dir,
          format: "json",
          output: join(root, "export"),
          noClobber: true,
          expectedManifestDigest,
        }),
      ).rejects.toThrow("Choose another output directory");
      expect(python).not.toHaveBeenCalled();
      expect(await readdir(root)).toEqual([]);
    },
  );

  test.skipIf(!native)(
    "never retries rejected seals or emits partial findings",
    async () => {
      const dir = await copyCompletedScan(await fixtures.temporaryDirectory());
      const path = join(dir, "scan-manifest.json");
      const original = await readFile(path, "utf8");
      const manifest = JSON.parse(original);
      const output = new PassThrough();
      using python = spyOn(runtime, "resolvePluginPython");
      manifest.scan.target.snapshotDigest += "\n";
      await writeFile(path, JSON.stringify(manifest));
      await expect(
        runArtifactExport(projection(dir, "csv"), output),
      ).rejects.toThrow("snapshotDigest");
      manifest.scan.target.snapshotDigest =
        manifest.scan.target.snapshotDigest.trimEnd();
      manifest.scan.artifacts = {};
      await writeFile(path, JSON.stringify(manifest));
      await expect(
        runArtifactExport(projection(dir, "csv"), output),
      ).rejects.toThrow("artifacts");
      manifest.scan.artifacts = [];
      await writeFile(path, JSON.stringify(manifest));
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
      await expect(
        runArtifactExport(projection(dir, "sarif"), output),
      ).rejects.toThrow(/digest|SHA-256|seal/iu);
      expect(output.read()).toBeNull();
      expect(python).not.toHaveBeenCalled();
    },
  );

  const request = { source: { directory: scanDir }, ...json };

  test("honors an explicit interpreter for SDK directory JSON stdout", async () => {
    const pythonPath = join(PLUGIN_ROOT, "missing-python");
    await expect(exportArtifact({ ...request, pythonPath })).rejects.toThrow(
      "configured plugin Python",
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
    await cp(join(PLUGIN_ROOT, "examples", "completed-scan"), scanDir, {
      recursive: true,
    });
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
      pythonPath: PYTHON,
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

  const protectedPython =
    "excludes Python in the caller and source checkout during export and saved-scan lookup";
  test.skipIf(process.platform === "win32")(protectedPython, async () => {
    const root = await fixtures.temporaryDirectory();
    if (runTestInSubprocess(import.meta.path, protectedPython, {}, root))
      return;
    const caller = process.cwd();
    const repository = join(root, "repository");
    const nested = join(repository, "nested");
    await mkdir(nested, { recursive: true });
    await symlink(nested, join(caller, "jump"));
    const sourceRoot = `${caller}/jump/..`;
    const pythonPath = join(repository, "python3");
    const marker = join(root, "probed");
    await writeFile(
      pythonPath,
      `#!/bin/sh\nprintf probed > ${quoteCliPath(marker)}\nprintf "codex-security-python-ok\\n"\n`,
      { mode: 0o700 },
    );
    const callerPython = join(caller, "python3");
    await cp(pythonPath, callerPython);
    Object.assign(process.env, {
      PATH: [repository, dirname(PYTHON), process.env["PATH"]].join(delimiter),
      PYTHON: "",
      CODEX_SECURITY_STATE_DIR: join(root, "state"),
      XDG_CACHE_HOME: join(root, "cache"),
    });
    const options = { sourceRoot, format: "sarif", output: "-" } as const;
    const scanDir = join(PLUGIN_ROOT, "examples", "completed-scan");
    const failure = "interpreter is unavailable or unusable";
    const sarif = JSON.parse(
      (await runArtifactExport({ ...options, scanDir }))!,
    );
    expect(sarif.version).toBe("2.1.0");
    expect(sarif.runs[0].invocations).toBeUndefined();

    process.env["PYTHON"] = callerPython;
    await expect(
      runArtifactExport({
        ...options,
        scanDir,
        sourceRoot: nested,
        pythonPath: callerPython,
      }),
    ).rejects.toThrow(failure);
    delete process.env["PYTHON"];
    await expect(
      exportArtifact({ ...options, pythonPath, source: { scanId: "saved" } }),
    ).rejects.toThrow(failure);
    const { main } = await import("../src/cli.js");
    for (const selection of [["--scan", "saved"], []]) {
      const cli = createCliTest(main);
      const code = await cli.runCli(
        [
          "export",
          ...selection,
          "--source-root",
          sourceRoot,
          "--output",
          "-",
          "--python",
          pythonPath,
        ],
        undefined,
      );
      expect(code).toBe(2);
      expect(cli.stderr.text()).toContain(failure);
    }
    expect(await stat(marker).catch(() => null)).toBeNull();
  });

  test.skipIf(process.platform === "win32")(
    "uses the campaign PATH when launching the artifact helper through a Python wrapper",
    async () => {
      const root = await fixtures.temporaryDirectory();
      const source = join(root, "source");
      const python = join(root, "python-wrapper");
      const command = basename(PYTHON);
      const previous = process.env["PATH"];
      try {
        await mkdir(source);
        await writeFile(
          python,
          `#!/bin/sh\nexec ${quoteCliPath(command)} "$@"\n`,
          {
            mode: 0o700,
          },
        );
        await writeFile(
          join(source, command),
          "#!/bin/sh\nprintf untrusted\n",
          {
            mode: 0o700,
          },
        );
        process.env["PATH"] = [source, dirname(PYTHON), previous].join(
          delimiter,
        );
        const result = await withProtectedExecutableRoots([source], () =>
          runArtifactHelper(["--help"], { pythonPath: python }),
        );
        expect(result.stdout).toContain("--describe-threat-model");
      } finally {
        if (previous === undefined) delete process.env["PATH"];
        else process.env["PATH"] = previous;
      }
    },
  );

  test("exports with Python from the selected managed-runtime cache", async () => {
    const root = await fixtures.temporaryDirectory();
    const environment = {
      XDG_CACHE_HOME: join(root, "cache"),
      HOME: root,
      USERPROFILE: root,
      PATH: "",
      PYTHON: undefined,
    };
    const previous = Object.keys(environment).map(
      (key) => [key, process.env[key]] as const,
    );
    try {
      const dependencies = join(
        environment.XDG_CACHE_HOME,
        "codex-runtimes",
        "codex-primary-runtime",
        "dependencies",
      );
      await mkdir(dependencies, { recursive: true });
      await symlink(
        process.platform === "win32"
          ? dirname(PYTHON)
          : dirname(dirname(PYTHON)),
        join(dependencies, "python"),
        "junction",
      );
      await writeFile(
        join(root, "THREAT_MODEL.md"),
        "# Synthetic saved model\n",
      );
      Object.assign(process.env, environment);
      delete process.env["PYTHON"];
      const result = await runArtifactHelper(
        [
          "--scan-dir",
          root,
          "--export-artifact",
          "threat-model",
          "--export-format",
          "md",
        ],
        { pluginRoot: PLUGIN_ROOT },
      );
      expect(result.stdout).toBe("# Synthetic saved model\n");
    } finally {
      for (const [key, value] of previous) {
        if (value === undefined) delete process.env[key];
        else process.env[key] = value;
      }
    }
  });

  test.each([0, 1])(
    "preserves split UTF-8 diagnostics at exit %i",
    async (exitCode) => {
      const diagnostic = "synthetic diagnostic café 東 😀 retained\n";
      const child = Object.assign(new EventEmitter(), {
        stdout: new PassThrough(),
        stderr: new PassThrough(),
        kill: () => true,
      });
      const originalSpawn = childProcess.spawn;
      const script = join(PLUGIN_ROOT, "scripts", "finalize_scan_contract.py");
      const spawn = spyOn(childProcess, "spawn").mockImplementation(((
        ...args: Parameters<typeof originalSpawn>
      ) => {
        if (!Array.isArray(args[1]) || !args[1].includes(script)) {
          return originalSpawn(...args);
        }
        queueMicrotask(() => {
          child.stdout.end("synthetic stdout\n");
          for (const byte of Buffer.from(diagnostic)) {
            child.stderr.write(Buffer.from([byte]));
          }
          child.stderr.end();
          child.emit("close", exitCode, null);
        });
        return child;
      }) as typeof originalSpawn);
      try {
        const operation = runArtifactHelper([], {
          pluginRoot: PLUGIN_ROOT,
          pythonPath: PYTHON,
        });
        if (exitCode === 0) {
          expect(await operation).toEqual({
            stdout: "synthetic stdout\n",
            stderr: diagnostic,
          });
        } else {
          await expect(operation).rejects.toThrow(diagnostic.trim());
        }
      } finally {
        spawn.mockRestore();
        child.stdout.destroy();
        child.stderr.destroy();
      }
    },
  );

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
    const resolving = spyOn(filesystem, "realpath").mockImplementation((async (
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
    try {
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
    } finally {
      resolving.mockRestore();
    }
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
    "prints a sealed model without Python and never prints an invalid seal",
    async () => {
      const root = await fixtures.temporaryDirectory();
      const scanDir = join(root, "scan");
      await cp(join(PLUGIN_ROOT, "examples", "completed-scan"), scanDir, {
        recursive: true,
      });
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
      await writeFile(manifestPath, JSON.stringify(manifest));
      await writeFile(join(scanDir, "threatmodel.md"), "stale projection");
      await rm(join(scanDir, "report.md"), { force: true });
      const args = {
        scanDir,
        artifact: "threat-model",
        format: "md",
        output: "-",
      } as const;
      const expected = await runArtifactExport({ ...args, pythonPath: PYTHON });
      const spawn = spyOn(childProcess, "spawn");
      try {
        const stdout = new PassThrough();
        await runArtifactExport(args, stdout);
        const printed = stdout.read().toString("utf8");
        expect(printed).toStartWith(content);
        expect(printed).toBe(expected);
        const controller = new AbortController();
        let finishWrite!: (error?: Error) => void;
        const blocked = new Writable({
          write(_chunk, _encoding, callback) {
            finishWrite = callback;
            controller.abort(new Error("cancelled model export"));
          },
        });
        await expect(
          runArtifactExport({ ...args, signal: controller.signal }, blocked),
        ).rejects.toThrow("cancelled model export");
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
      } finally {
        spawn.mockRestore();
      }
    },
  );

  test.each(["snapshotDigest", "startedAt"] as const)(
    "rejects an invalid %s before printing a sealed model",
    async (field) => {
      const root = await fixtures.temporaryDirectory();
      const scanDir = join(root, "scan");
      await cp(join(PLUGIN_ROOT, "examples", "completed-scan"), scanDir, {
        recursive: true,
      });
      const path = join(scanDir, "scan-manifest.json");
      const manifest = JSON.parse(await readFile(path, "utf8"));
      manifest.scan.threatModel = { summary: "Service boundaries." };
      if (field === "snapshotDigest")
        manifest.scan.target.snapshotDigest += "\n";
      else manifest.scan.startedAt = "2026-05-31T18:00:00+00:60";
      await writeFile(path, JSON.stringify(manifest));
      for (const pythonPath of [PYTHON, undefined]) {
        const stdout = new PassThrough();
        await expect(
          runArtifactExport(
            {
              scanDir,
              artifact: "threat-model",
              format: "md",
              output: "-",
              pythonPath,
            },
            stdout,
          ),
        ).rejects.toThrow(field);
        expect(stdout.read()).toBeNull();
      }
    },
  );

  test("stdout retains policy, draft and legacy model selection", async () => {
    const root = await fixtures.temporaryDirectory();
    const print = () =>
      runArtifactExport({
        scanDir: root,
        artifact: "threat-model",
        format: "md",
        output: "-",
      });
    await writeFile(join(root, "threat_model.md"), "# Legacy\r\n");
    expect(await print()).toBe("# Legacy\r\n");
    await writeFile(
      join(root, "policy-draft.json"),
      JSON.stringify({
        documentType: "codex-security.policy-draft",
        threatModel: { format: "markdown", content: "# Policy" },
      }),
    );
    expect(await print()).toStartWith("# Policy");
    await writeFile(
      join(root, "scan-manifest.json"),
      JSON.stringify({
        scan: {
          status: "completed",
          sealedAt: "legacy timestamp",
          artifacts: [],
          path: "\udcff",
          threatModel: { format: "markdown", content: "# Draft" },
        },
      }),
    );
    expect(await print()).toStartWith("# Draft");
  });

  test
    .skipIf(!native)
    .each(["scan", "sealed Markdown", "draft", "policy", "legacy"])(
    "matches Python %s model bytes and file provenance",
    async (kind) => {
      const root = await fixtures.temporaryDirectory();
      const scanDir = join(root, "scan");
      await mkdir(scanDir);
      const threatModel = { summary: "Component boundary", assets: ["data"] };
      const legacy = join(scanDir, "THREAT_MODEL.md");
      const manifestPath = join(scanDir, "scan-manifest.json");
      await writeFile(legacy, "\ufeff# Historical\r\n  \r\n");
      if (kind === "scan" || kind === "sealed Markdown") {
        await cp(join(PLUGIN_ROOT, "examples", "completed-scan"), scanDir, {
          recursive: true,
        });
        const manifest = JSON.parse(await readFile(manifestPath, "utf8"));
        if (kind === "scan") manifest.scan.threatModel = threatModel;
        else
          manifest.scan.artifacts.push({
            path: "./THREAT_MODEL.md",
            mediaType: "text/markdown",
          });
        await reseal(scanDir, manifest);
        await writeFile(join(scanDir, "threatmodel.md"), "unindexed, stale");
      } else if (kind === "draft") {
        await writeFile(
          manifestPath,
          JSON.stringify({
            scan: { threatModel, status: "completed", oldPath: "\udcff" },
          }),
        );
      } else if (kind === "policy") {
        await writeFile(
          join(scanDir, "policy-draft.json"),
          JSON.stringify({
            documentType: "codex-security.policy-draft",
            scope: "svc",
            status: "pending",
            threatModel,
          }),
        );
      }
      const args = { scanDir, artifact: "threat-model", format: "md" } as const;
      const reference = join(root, "reference.md");
      const expected = await exportArtifact({
        source: { directory: scanDir },
        artifact: "threat-model",
        output: reference,
        pythonPath: PYTHON,
      });
      const bytes = await readFile(reference);
      using python = spyOn(runtime, "resolvePluginPython");
      expect(await runArtifactExport({ ...args, output: "-" })).toBe(
        bytes.toString("utf8"),
      );
      if (process.platform === "linux") {
        const output = join(scanDir, "exports", "threatmodel.md");
        const result = await exportArtifact({
          source: { directory: scanDir },
          artifact: "threat-model",
          output,
        });
        expect(result).toEqual({ ...expected, path: output });
        expect(await readFile(output)).toEqual(bytes);
        expect((await stat(output)).mode & 0o777).toBe(0o600);
        await expect(
          runArtifactExport({ ...args, output, noClobber: true }),
        ).rejects.toThrow("already exists");
        if (kind === "sealed Markdown") {
          await writeFile(legacy, "changed");
          await expect(runArtifactExport({ ...args, output })).rejects.toThrow(
            "sealed artifact changed",
          );
          expect(await readFile(output)).toEqual(bytes);
        }
      }
      expect(python).not.toHaveBeenCalled();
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
    await writeFile(path, JSON.stringify(draft));
    const options = { pluginRoot: PLUGIN_ROOT, pythonPath: PYTHON };
    await writeThreatModel(directory, options);
    const { manifest } = await loadContract(directory, options);
    const lookup = () =>
      readThreatModelPath(directory, { ...options, manifest, bundled: true });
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
    const options = { pythonPath: PYTHON, pluginRoot: join(root, "plugin") };
    const scripts = join(options.pluginRoot, "scripts");
    const manifest = {
      documentType: "codex-security.policy-draft",
      status: "completed",
      threatModel: { format: "markdown", content: "# Original model\n" },
    };
    await cp(join(PLUGIN_ROOT, "scripts"), scripts, {
      recursive: true,
      filter: (path) => basename(path) !== "__pycache__",
    });
    await writeFile(join(root, "policy-draft.json"), JSON.stringify(manifest));
    await writeThreatModel(root, options);
    expect(await readdir(scripts)).not.toContain("__pycache__");
    expect(await readThreatModelPath(root, options)).toBe(modelPath);
    manifest.threatModel.content = "# Updated model\n";
    await writeFile(join(root, "policy-draft.json"), JSON.stringify(manifest));
    expect(await readThreatModelPath(root, options)).toBeNull();
    expect(await readFile(modelPath, "utf8")).toContain("Original model");
    await writeThreatModel(root, options);
    expect(await readThreatModelPath(root, options)).toBe(modelPath);
    expect(
      await readThreatModelPath(root, {
        ...options,
        pythonPath: join(root, "missing-python"),
      }),
    ).toBeNull();
    const controller = new AbortController();
    controller.abort(new Error("Synthetic path lookup cancellation"));
    await expect(
      readThreatModelPath(root, {
        ...options,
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
    await writeFile(path, JSON.stringify(draft));
    const options = { pluginRoot: PLUGIN_ROOT, pythonPath: PYTHON };
    await writeThreatModel(directory, options);
    const { manifest } = await loadContract(directory, options);
    const lookup = () =>
      readThreatModelPath(directory, { ...options, manifest, bundled: true });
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
    const result = await exportArtifact({
      source: { directory: source },
      artifact: "threat-model",
      output,
    });
    expect(result.path).toBe(output);
    expect(result.provenance).toMatchObject({
      status: "threat_model_ready",
      provisional: true,
    });
    const exported = await readFile(output, "utf8");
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
    await expect(
      exportArtifact({
        source: { directory: source },
        artifact: "threat-model",
        output: join(root, "missing.md"),
      }),
    ).rejects.toThrow("No saved threat model");
    const original = "# Historical model\n\nSource-backed details.\n";
    await writeFile(join(source, "THREAT_MODEL.md"), original);
    expect(await readThreatModelPath(source)).toBe(
      join(source, "THREAT_MODEL.md"),
    );
    await exportArtifact({
      source: { directory: source },
      artifact: "threat-model",
      output: join(root, "threatmodel.md"),
    });
    expect(await readFile(join(root, "threatmodel.md"), "utf8")).toBe(original);
    await expect(
      exportArtifact({
        source: { directory: source },
        artifact: "threat-model",
        output: join(source, "THREAT_MODEL.md"),
      }),
    ).rejects.toThrow("cannot overwrite a scan artifact");
    expect(await readFile(join(source, "THREAT_MODEL.md"), "utf8")).toBe(
      original,
    );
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
      runArtifactExport({
        scanDir: source,
        artifact: "threat-model",
        format: "md",
        output: "-",
      }),
    ).rejects.toThrow();
  });
});
