import { scanRegistrationArguments } from "./support/workbench-command.js";
import { waitForExit } from "./support/publication.js";
import { readJson, writeJson } from "./support/json.js";
import { reseal } from "./support/sealed-scan.js";
import { runTestInSubprocess } from "./support/test-subprocess.js";
import {
  chmod,
  lstat,
  mkdir,
  readFile,
  realpath,
  stat,
  symlink,
  writeFile,
} from "node:fs/promises";
import { join } from "node:path";
import { PassThrough, Writable } from "node:stream";
import { describe, expect, test, mock, afterEach } from "bun:test";
import {
  runArtifactExport,
  runArtifactHelper,
  writeArtifactOutput,
} from "../src/artifact-export.js";
import { exportEnvironment, main } from "../src/cli.js";
import {
  CodexSecurityError,
  exportArtifact,
  type CoverageDocument,
  type FindingsDocument,
} from "../src/index.js";
import { resolvePluginPython, runWorkbench } from "../src/runtime.js";
import {
  SYNTHETIC_CREDENTIALS,
  capture,
  dependencies,
  mustNotInitializeCodex,
  installStaleSkill,
} from "./cli-fixtures.js";
import { copyCompletedScan, PLUGIN_ROOT } from "./plugin-root.js";
import { createApiTestFixtures } from "./support/temporary-directories.js";
import {
  createCliTest,
  runCapturedCli,
  captureCli,
  failingOutput,
} from "./support/cli-run.js";

const { temporaryDirectory, cleanup } = createApiTestFixtures(
  "codex-security-export-",
);
afterEach(cleanup);

describe("CLI", () => {
  test("does not pass credentials or Python startup paths to the exporter", () => {
    expect(
      exportEnvironment({
        Path: "C:\\Python;C:\\Windows\\System32",
        PYTHON: "/managed/python",
        XDG_CACHE_HOME: "/managed/cache",
        LD_LIBRARY_PATH: "/managed/libraries",
        DYLD_LIBRARY_PATH: "/managed/dylibs",
        DYLD_FALLBACK_LIBRARY_PATH: "/managed/fallback-libraries",
        TMPDIR: "/tmp",
        OPENAI_API_KEY: "openai-secret",
        CODEX_API_KEY: "codex-secret",
        GITHUB_TOKEN: "github-secret",
        PYTHONPATH: ".",
      }),
    ).toEqual({
      Path: "C:\\Python;C:\\Windows\\System32",
      PYTHON: "/managed/python",
      XDG_CACHE_HOME: "/managed/cache",
      PYTHONUTF8: "1",
      TMPDIR: "/tmp",
    });
  });

  const cleanOutput =
    "stale installed guidance never contaminates raw stdout, even on failure";
  test(cleanOutput, async () => {
    const root = await temporaryDirectory();
    if (
      runTestInSubprocess(import.meta.path, cleanOutput, {
        XDG_DATA_HOME: root,
      })
    )
      return;
    await installStaleSkill(
      process.env["XDG_DATA_HOME"]!,
      "codex-security-export",
    );
    const deps = dependencies();
    deps.createSecurity = mustNotInitializeCodex;
    deps.exportFindings = runArtifactExport;
    const scan = await copyCompletedScan(root);
    const cli = createCliTest(main);
    expect(
      await cli.runCli(
        ["export", scan, "--output", "-", "--export-format", "csv"],
        deps,
      ),
    ).toBe(0);
    expect(cli.stdout.text()).toStartWith("occurrence_id,finding_id,");
    expect(cli.stdout.text()).toContain("src/extract.py");
    expect(cli.stderr.text()).toBe("");
    const failure = dependencies();
    failure.exportFindings = async () => {
      throw new Error("EACCES: synthetic export denied");
    };
    failure.runWorkbench = async () => {
      throw new Error("Synthetic setup read failure");
    };
    for (const [args, diagnostic] of [
      [["export", "scan", "--output", "-"], "EACCES: synthetic export denied"],
      [
        ["export", "scan", "--export-format", "md", "--output", "-"],
        "Findings exports support",
      ],
      [["export", "--output", "-"], "Synthetic setup read failure"],
      [
        ["export", "scan", "--export-format", "invalid", "--output", "-"],
        "Invalid option:",
      ],
    ] as const) {
      const failed = createCliTest(main);
      expect(await failed.runCli([...args], failure)).toBe(2);
      expect(failed.stdout.text()).toBe("");
      expect(failed.stderr.text()).toContain(diagnostic);
    }
    for (const metadata of ["--help", "--schema"]) {
      const result = createCliTest(main);
      expect(
        await result.runCli(
          ["export", "scan", "--output", "-", metadata],
          failure,
        ),
      ).toBe(0);
      expect(result.stdout.text()).not.toBe("");
    }
  });

  test.each(
    [
      ["--full-output"],
      ["--filter-output", "findings"],
      ["--token-count"],
      ["--token-limit", "1"],
      ["--token-offset", "1"],
      ["--format", "jsonl"],
    ].map((flags) => ({ flags })),
  )(
    "refuses $flags on raw artifact stdout before exporting",
    async ({ flags }) => {
      const cli = createCliTest(main);
      const deps = dependencies();
      deps.exportFindings = mock(async () => Buffer.from("unexpected"));
      expect(
        await cli.runCli(["export", "scan", "--output", "-", ...flags], deps),
      ).toBe(2);
      expect(cli.stdout.text()).toBe("");
      expect(cli.stderr.text()).toContain(flags[0]!);
      expect(deps.exportFindings).not.toHaveBeenCalled();
    },
  );

  test("atomically preserves the default file and explicitly replaces a requested output", async () => {
    const directory = await temporaryDirectory("export-no-clobber-");
    const scan = await copyCompletedScan(directory);
    const deps = {
      ...dependencies({ currentDirectory: directory }),
      exportFindings: runArtifactExport,
    };
    const args = ["export", scan, "--export-format", "json"];
    const [first, second] = await Promise.all([
      runCapturedCli(main, args, deps),
      runCapturedCli(main, args, deps),
    ]);
    expect([first, second].sort()).toEqual([0, 2]);
    const path = join(directory, "findings.json");
    const artifact = await readFile(path, "utf8");
    expect(JSON.parse(artifact).findings).toHaveLength(1);
    await writeFile(path, "my report");
    const refused = createCliTest(main);
    expect(await refused.runCli(args, deps)).toBe(2);
    expect(refused.stderr.text()).toContain(
      "already exists. Use --output FILE",
    );
    expect(await readFile(path, "utf8")).toBe("my report");
    expect(await runCapturedCli(main, [...args, "--output", path], deps)).toBe(
      0,
    );
    expect(await readFile(path, "utf8")).toBe(artifact);
  });

  test("exports AVIT rows to stdout and rejects overwriting the reusable template", async () => {
    const directory = await temporaryDirectory();
    const scan = await copyCompletedScan(directory);
    const sample = await readFile(
      new URL(
        "../../../examples/servicenow-avit-template.csv",
        import.meta.url,
      ),
      "utf8",
    );
    const template = join(directory, "app template.csv");
    await writeFile(template, sample);
    const { runCli, stdout, stderr } = createCliTest(main);
    expect(
      await runCli(
        [
          "export",
          scan,
          "--export-format",
          "servicenow-avit",
          "--avit-template",
          template,
          "--output",
          "-",
        ],
        undefined,
      ),
    ).toBe(0);
    expect(stdout.text()).toContain("src/extract.py:41");
    expect(stderr.text()).toContain("Rows with no recorded steps: 1");

    const options = {
      source: { directory: scan },
      format: "servicenow-avit",
      avitTemplate: template,
    } as const;
    await expect(
      exportArtifact({ ...options, output: template }),
    ).rejects.toThrow("cannot overwrite the reusable template");
    if (process.platform !== "win32") {
      // The same spelling selects a different file if ".." is collapsed before following the link.
      const child = join(directory, "child");
      const other = await temporaryDirectory();
      const link = join(other, "link");
      await mkdir(child);
      await symlink(child, link);
      await writeFile(join(other, "app template.csv"), sample);
      const alias = `${link}/../app template.csv`;
      await expect(
        exportArtifact({ ...options, avitTemplate: alias, output: alias }),
      ).rejects.toThrow("cannot overwrite the reusable template");
    }
    expect(await readFile(template, "utf8")).toBe(sample);
  });

  test("reports default-source history failures once without running the exporter", async () => {
    const deps = dependencies({ onWorkbench: () => ({ scans: [] }) });
    deps.exportFindings = mock(async () => undefined);
    const { stdout, stderr, runCli } = createCliTest(main);

    expect(await runCli(["export"], deps)).toBe(2);
    expect(stderr.text()).toBe(
      "codex-security: No completed scans found for the current repository.\n",
    );
    expect(stdout.text()).toBe("");
    expect(deps.exportFindings).not.toHaveBeenCalled();
  });

  const saved =
    "exports a saved model with the selected Python and rejects a changed manifest";
  test(saved, async () => {
    const root = await temporaryDirectory();
    const python =
      process.env["TEST_EXPORT_PYTHON"] ?? (await resolvePluginPython());
    if (
      runTestInSubprocess(
        import.meta.path,
        saved,
        {
          CODEX_HOME: join(root, "codex-home"),
          CODEX_SECURITY_STATE_DIR: join(root, "state"),
          PYTHON: join(root, "missing-python"),
          TEST_EXPORT_PYTHON: python,
        },
        root,
      )
    )
      return;
    const repository = process.cwd();
    const scanDir = join(root, "scan");
    await mkdir(scanDir, { mode: 0o700 });
    const environment = process.env;
    const workbench = (args: readonly string[]) =>
      runWorkbench({ python, pluginRoot: PLUGIN_ROOT, environment }, args);
    const registered = await workbench(
      scanRegistrationArguments(repository, scanDir),
    );
    const scanId = registered["scanId"] as string;
    const content = "# Saved model\n\nSynthetic component boundaries.\n";
    const manifestPath = join(scanDir, "scan-manifest.json");
    const staged = join(scanDir, "drafts", scanId + ".json");
    await mkdir(join(scanDir, "drafts"), { recursive: true });
    await writeJson(staged, {
      manifest: {
        scan: {
          target: { kind: "directory_snapshot" },
          scope: { includePaths: ["."] },
          threatModel: { format: "markdown", content },
          complete: true,
        },
      },
      findings: { findings: [] },
      coverage: {
        inventoryStrategy: "directory",
        surfaces: [
          {
            id: "source",
            label: "Source",
            disposition: "no_issue_found",
            receiptRefs: [],
          },
        ],
        explicitExclusions: [],
        deferred: [],
      },
    });
    await workbench([
      "write-scan-draft",
      "--scan-id",
      scanId,
      "--draft-path",
      staged,
    ]);

    async function exportModel(...selector: string[]) {
      const cli = createCliTest(main);
      const status = await cli.runCli(
        [
          "export",
          ...selector,
          "--artifact",
          "threat-model",
          "--output",
          "-",
          "--python",
          python,
        ],
        undefined,
      );
      return { status, stdout: cli.stdout.text(), stderr: cli.stderr.text() };
    }
    const provisional = await exportModel("--scan", scanId.slice(0, 8));
    expect(provisional.status, provisional.stderr).toBe(0);
    expect(provisional.stdout).toStartWith(content);
    await workbench(["complete-scan", "--scan-id", scanId]);
    const sealedManifest = await readFile(manifestPath);
    const output = join(root, "exported-model.md");
    const exportWithSdk = () =>
      exportArtifact({
        source: { scanId },
        artifact: "threat-model",
        output,
        pythonPath: python,
      });
    const permissions = async (mode: number) => {
      if (process.platform !== "win32") {
        await chmod(scanDir, mode);
        await chmod(join(scanDir, "exports"), mode);
      }
    };
    try {
      await permissions(0o500);
      const latest = await exportModel();
      expect(latest.status, latest.stderr).toBe(0);
      expect(latest.stdout).toStartWith(content);
      expect(latest.stderr).toBe("");
      await exportWithSdk();
      expect(await readFile(output, "utf8")).toBe(latest.stdout);
      expect(await readFile(manifestPath)).toEqual(sealedManifest);
      await expect(
        lstat(join(scanDir, "exports", "threatmodel.md")),
      ).rejects.toHaveProperty("code", "ENOENT");
    } finally {
      await permissions(0o700);
    }

    const changed = JSON.parse(await readFile(manifestPath, "utf8"));
    changed.scan.threatModel.content = "# Changed after completion\n";
    await writeFile(manifestPath, JSON.stringify(changed));
    const previous = await readFile(output, "utf8");
    const diagnostic = "manifest changed after completion";
    for (const args of [[], ["--scan", scanId.slice(0, 8)]]) {
      const rejected = await exportModel(...args);
      expect(rejected).toMatchObject({
        status: 2,
        stdout: "",
        stderr: expect.stringContaining(diagnostic),
      });
    }
    await expect(exportWithSdk()).rejects.toThrow(diagnostic);
    expect(await readFile(output, "utf8")).toBe(previous);
  });

  test("defaults model exports to threatmodel.md and findings to results.sarif", async () => {
    const root = await temporaryDirectory();
    const deps = dependencies({ currentDirectory: root });
    const exporter = mock<typeof deps.exportFindings>(async () => undefined);
    deps.exportFindings = exporter;
    for (const args of [[], ["--artifact", "threat-model"]])
      expect(
        await runCapturedCli(main, ["export", "saved", ...args], deps),
      ).toBe(0);
    expect(exporter.mock.calls.map(([arg]) => arg)).toMatchObject([
      {
        artifact: "findings",
        format: "sarif",
        output: join(root, "results.sarif"),
      },
      {
        artifact: "threat-model",
        format: "md",
        output: join(root, "threatmodel.md"),
      },
    ]);
  });

  test("rejects ambiguous sources, incompatible formats, and Markdown in JSON stdout", async () => {
    for (const [args, expected] of [
      [["saved", "--scan", "scan-id"], "--scan cannot be combined"],
      [
        ["saved", "--artifact", "threat-model", "--export-format", "json"],
        "only support --export-format md",
      ],
      [
        ["saved", "--export-format", "servicenow-avit"],
        "requires --avit-template",
      ],
      [
        ["saved", "--export-format", "csv", "--avit-template", "app.csv"],
        "--avit-template is only supported",
      ],
      [
        [
          "saved",
          "--export-format",
          "servicenow-avit",
          "--output",
          "-",
          "--json",
        ],
        "CSV stdout cannot",
      ],
      [
        ["saved", "--artifact", "threat-model", "--output", "-", "--json"],
        "Markdown stdout cannot",
      ],
    ] as const) {
      const stderr = captureCli(main, "stderr");
      const deps = dependencies();
      deps.exportFindings = async () => {
        throw new Error("must not export invalid input");
      };
      expect(await stderr.run(["export", ...args], deps)).toBe(2);
      expect(stderr.text()).toContain(expected);
    }
  });

  test("waits for delayed stdout writes without closing the destination", async () => {
    let contents = "";
    const stdout = new Writable({
      write(chunk, _encoding, callback) {
        setImmediate(() => {
          contents += chunk.toString();
          callback();
        });
      },
    });

    try {
      expect(
        await main(
          ["export", "scan", "--export-format", "json", "--output", "-"],
          stdout,
          capture().stream,
          dependencies(),
        ),
      ).toBe(0);
      expect(contents).toBe('{"documentType":"codex-security.findings"}\n');
      expect(stdout.writableEnded).toBe(false);
    } finally {
      stdout.destroy();
    }
  });

  test("reports deferred work in exports of older saved scans", async () => {
    const scanDir = join(PLUGIN_ROOT, "examples", "completed-scan");
    const args = ["export", "--scan", "scan_example_001", "--output", "-"];
    const deps = dependencies();
    deps.exportFindings = runArtifactExport;
    deps.runWorkbench = async () => ({
      scan: { scanDir, savedDeferredCount: 2 },
    });
    const note = "Deferred review items: 2";
    for (const format of ["json", "csv", "sarif"]) {
      const { runCli, stdout, stderr } = createCliTest(main);
      expect(
        await runCli([...args, "--export-format", format], deps),
        stderr.text(),
      ).toBe(0);
      if (format === "sarif") {
        const [run] = JSON.parse(stdout.text()).runs;
        expect(
          run.invocations[0].toolExecutionNotifications[0].message.text,
        ).toBe(note);
        expect(stderr.text()).toBe("");
      } else {
        expect(stderr.text().trim()).toBe("codex-security: warning: " + note);
        expect(stdout.text()).not.toContain(note);
      }
    }
  });

  test("warns about deferred review without changing raw findings exports", async () => {
    const scan = await copyCompletedScan(await temporaryDirectory());
    const path = join(scan, "coverage.json");
    const coverage = await readJson<CoverageDocument>(path);
    coverage["completeness"] = "partial";
    coverage.deferred = [{ id: "validation", reason: "Review pending." }];
    await writeJson(path, coverage);
    await reseal(scan);

    for (const format of ["json", "csv"]) {
      const cli = createCliTest(main);
      expect(
        await cli.runCli(
          ["export", scan, "--export-format", format, "--output", "-"],
          undefined,
        ),
        cli.stderr.text(),
      ).toBe(0);
      expect(cli.stderr.text().trim()).toBe(
        "codex-security: warning: Deferred review items: 1",
      );
      if (format === "json") {
        expect(cli.stdout.text()).toBe(
          await readFile(join(scan, "findings.json"), "utf8"),
        );
      } else {
        expect(cli.stdout.text()).toStartWith("occurrence_id,finding_id,");
        expect(cli.stdout.text()).not.toContain("Deferred review items");
      }
    }

    const diagnostics = failingOutput("async");
    const output = capture();
    expect(
      await main(
        ["export", scan, "--export-format", "json", "--output", "-"],
        output.stream,
        diagnostics.stream,
      ),
    ).toBe(0);
    await diagnostics.check();
    expect(output.text()).toBe(
      await readFile(join(scan, "findings.json"), "utf8"),
    );
  });

  test("streams a large JSON export to a slow caller without ending stdout", async () => {
    const scan = await copyCompletedScan(await temporaryDirectory());
    const path = join(scan, "findings.json");
    const document = await readJson<FindingsDocument>(path);
    const summary = "Café 🔒".repeat(240000);
    document.findings[0]!.summary = summary;
    await writeJson(path, document);
    await reseal(scan);
    const chunks: Buffer[] = [];
    const stdout = new Writable({
      highWaterMark: 1,
      write(chunk: Buffer, _encoding, cb) {
        setImmediate(() => {
          chunks.push(chunk);
          cb();
        });
      },
    });
    const stderr = capture();
    try {
      expect(
        await main(
          ["export", scan, "--export-format", "json", "--output", "-"],
          stdout,
          stderr.stream,
        ),
        stderr.text(),
      ).toBe(0);
      expect(chunks.length).toBeGreaterThan(1);
      expect(chunks.some((chunk) => !chunk.length)).toBe(false);
      const result = JSON.parse(Buffer.concat(chunks).toString("utf8"));
      expect(result.findings[0].summary).toBe(summary);
      expect(stdout.writableEnded).toBe(false);
      expect(stderr.text()).toBe("");
    } finally {
      stdout.destroy();
    }
  });

  test("explains an unsafe stdout destination before reporting success", async () => {
    const scan = await copyCompletedScan(await temporaryDirectory());
    const stderr = capture();
    const code = await main(
      ["export", scan, "--output", "-"],
      { write: () => false },
      stderr.stream,
    );
    expect(code).toBe(2);
    expect(stderr.text()).toBe(
      "codex-security: The export stdout stream cannot report backpressure safely.\n",
    );
  });

  test("reports a failed write while the producer's pipe is still closing", async () => {
    const pipe = new PassThrough({
      destroy(error, done) {
        setImmediate(() => done(error));
      },
    });
    pipe.write("A");
    const failure = new Error("destination closed");
    const output = new Writable({
      write(_chunk, _encoding, done) {
        setImmediate(() => done(failure));
      },
      destroy(error, done) {
        setImmediate(() => done(error));
      },
    });
    const closed = new Promise((resolve) => output.once("close", resolve));
    await expect(writeArtifactOutput(output, pipe)).rejects.toBe(failure);
    expect(pipe.closed).toBe(false);
    await closed;
    expect(output.listenerCount("error")).toBe(0);
  });

  test("rejects when stdout closes during a backpressured write", async () => {
    const output = new PassThrough({ highWaterMark: 1 });
    output.once("readable", () => output.destroy());
    await expect(writeArtifactOutput(output, "A")).rejects.toMatchObject({
      code: "ERR_STREAM_PREMATURE_CLOSE",
    });
  });

  test("handles a pending stdout write after the producer fails", async () => {
    const pipe = new PassThrough();
    const failure = new Error("producer failed");
    let finishWrite!: (error?: Error) => void;
    const output = new Writable({
      write(_chunk, _encoding, done) {
        finishWrite = done;
        pipe.destroy(failure);
      },
    });
    pipe.write("A");
    const closed = new Promise((resolve) => output.once("close", resolve));
    await expect(writeArtifactOutput(output, pipe)).rejects.toBe(failure);
    finishWrite(new Error("stdout failed"));
    await closed;
    expect(output.listenerCount("error")).toBe(0);
  });

  test.each([
    ["success", 1],
    ["failure", 1],
    ["failure", 65536],
  ] as const)(
    "forwards a live export through write %s with high water mark %i",
    async (outcome, highWaterMark) => {
      const pluginRoot = await temporaryDirectory();
      const scripts = join(pluginRoot, "scripts");
      const pidFile = join(pluginRoot, "pid");
      await mkdir(scripts);
      await writeFile(
        join(scripts, "finalize_scan_contract.py"),
        `import os, sys, time
with open(sys.argv[1], "w") as f:
    f.write(str(os.getpid()))
sys.stdout.buffer.write(b"A")
sys.stdout.buffer.flush()
deadline = time.monotonic() + 5
while not os.path.exists(sys.argv[1] + ".received"):
    if time.monotonic() > deadline:
        open(sys.argv[1] + ".expired", "w").close()
        sys.exit("The destination never received the first byte")
    time.sleep(0.01)
sys.stdout.buffer.write(b"B")
`,
      );
      const error = new Error("destination closed");
      let received = "";
      const output = new Writable({
        highWaterMark,
        write(chunk, _encoding, cb) {
          received += chunk.toString();
          if (outcome === "failure") queueMicrotask(() => cb(error));
          else if (received === "A") {
            writeFile(pidFile + ".received", "").then(() => cb(), cb);
          } else cb();
        },
      });
      try {
        const pending = runArtifactHelper([pidFile], { output, pluginRoot });
        if (outcome === "failure") {
          await expect(pending).rejects.toThrow(error.message);
          expect(received).toBe("A");
        } else {
          await pending;
          expect(received).toBe("AB");
        }
        await waitForExit(Number(await readFile(pidFile, "utf8")));
        expect(await Bun.file(pidFile + ".expired").exists()).toBe(false);
      } finally {
        output.destroy();
      }
    },
  );

  const homePaths =
    "exports private SARIF with source hashes and deferred warnings using home-relative paths";
  test(homePaths, async () => {
    const currentDirectory = await temporaryDirectory();
    if (
      runTestInSubprocess(import.meta.path, homePaths, {
        HOME: currentDirectory,
        USERPROFILE: currentDirectory,
      })
    )
      return;
    const home = process.env["HOME"]!;

    const scan = await copyCompletedScan(home);
    const src = join(home, "source", "src");
    await mkdir(src, { recursive: true });
    await writeFile(
      join(src, "extract.py"),
      "\n".repeat(40) + "root control\n",
    );
    const path = join(scan, "coverage.json");
    const coverage = await readJson<CoverageDocument>(path);
    coverage["completeness"] = "partial";
    const reason = "Validation did not finish.";
    coverage.deferred = [{ id: "validation", reason }];
    await writeJson(path, coverage);
    await reseal(scan);
    const output = join(scan, "exports", "results.sarif");
    const cli = createCliTest(main);
    expect(
      await cli.runCli(
        [
          "export",
          "~/scan",
          "--output",
          "~/scan/exports/results.sarif",
          "--source-root",
          "~/source",
        ],
        undefined,
      ),
      cli.stderr.text(),
    ).toBe(0);
    expect(cli.stdout.text()).toBe("");
    expect(cli.stderr.text()).toBe(`SARIF: ${output}\n`);
    if (process.platform !== "win32")
      expect((await stat(output)).mode & 0o777).toBe(0o600);
    const sarif = JSON.parse(await readFile(output, "utf8"));
    expect(sarif.version).toBe("2.1.0");
    const run = sarif.runs[0];
    expect(run.properties).not.toHaveProperty(
      "codexSecurityCoverageCompleteness",
    );
    expect(run.invocations).toEqual([
      {
        executionSuccessful: true,
        toolExecutionNotifications: [
          { level: "warning", message: { text: reason } },
        ],
      },
    ]);
    const { findings } = await readJson<FindingsDocument>(
      join(scan, "findings.json"),
    );
    expect(run.results).toMatchObject([
      {
        ruleId: findings[0]!.ruleId,
        partialFingerprints: {
          primaryLocationLineHash: "41499a4b14756ba2:1",
          "codexSecurity/v1": findings[0]!.fingerprints.primary,
        },
      },
    ]);
  });

  test("explains a missing export-output directory", async () => {
    const root = await temporaryDirectory();
    const output = join(root, "reports", "results.sarif");
    const stderr = captureCli(main, "stderr");
    expect(
      await stderr.run(["export", "scan", "--output", output], dependencies()),
    ).toBe(2);
    expect(stderr.text()).toContain(
      `Export output directory does not exist: ${join(root, "reports")}`,
    );
    expect(stderr.text()).toContain("Create the directory and retry");
    expect(stderr.text()).not.toContain("ENOENT");
  });

  test.skipIf(process.platform === "win32")(
    "escapes C0 and C1 controls in export diagnostics",
    async () => {
      const directory = await temporaryDirectory();
      const scan = join(
        directory,
        "missing-\u001b\u009bsk-proj-SYNTHETIC_KEEP",
      );
      const escaped = join(
        directory,
        "missing-\\x1b\\x9bsk-proj-SYNTHETIC_KEEP",
      );
      const output = join(scan, "exports", "results.sarif");
      const cli = createCliTest(main);
      expect(
        await cli.runCli(["export", scan, "--output", output], undefined),
      ).toBe(2);
      expect(cli.stdout.text()).toBe("");
      expect(cli.stderr.text()).toContain(
        `scan directory ${escaped}: expected an existing non-symlink directory`,
      );
      expect(cli.stderr.text()).toContain("No such file or directory");
      expect(cli.stderr.text()).not.toMatch(/[\u001b\u009b]/);
      await expect(
        exportArtifact({ source: { directory: scan }, output }),
      ).rejects.toThrow(escaped);
    },
  );

  test("rejects a repository-controlled output symlink without following it", async () => {
    const directory = await temporaryDirectory();
    const scan = await copyCompletedScan(directory);
    const outside = join(directory, "outside.txt");
    const output = join(directory, "results.sarif");
    await writeFile(outside, "unchanged\n");
    await symlink(outside, output);
    const stderr = captureCli(main, "stderr");
    expect(
      await stderr.run(["export", scan, "--output", output], undefined),
    ).toBe(2);
    expect(await readFile(outside, "utf8")).toBe("unchanged\n");
    expect((await lstat(output)).isSymbolicLink()).toBe(true);
    expect(stderr.text()).toMatch(
      /codex-security: results\.sarif: (?:expected a regular non-symlink file|\[Errno 22\] scan-local files must not be reparse points)/u,
    );
  });

  test("passes the canonical scan directory to the exporter", async () => {
    const directory = await temporaryDirectory();
    const actual = join(directory, "actual");
    const linked = join(directory, "linked");
    const scan = join(actual, "scan");
    await mkdir(scan, { recursive: true });
    await symlink(actual, linked, "dir");
    const selected = join(linked, "scan");
    const scanDirs = [selected];
    if (process.platform !== "win32") {
      await mkdir(join(actual, "child"));
      const entry = join(directory, "entry");
      await symlink(join(actual, "child"), entry);
      scanDirs.push(`${entry}/../scan`);
    }
    for (const [input, output] of [
      ...scanDirs.map((dir) => [dir, "-"] as const),
      [selected, join(directory, "results.sarif")] as const,
    ]) {
      const deps = dependencies();
      const exporter = mock<typeof deps.exportFindings>(
        async () => new Uint8Array(),
      );
      deps.exportFindings = exporter;
      expect(
        await runCapturedCli(main, ["export", input, "--output", output], deps),
      ).toBe(0);
      expect(exporter.mock.calls[0]?.[0].scanDir).toBe(await realpath(scan));
    }
  });

  test("permits a linked output parent only outside the scan and repository", async () => {
    const root = await temporaryDirectory();
    const scan = await copyCompletedScan(root);
    const repository = join(root, "repository");
    const outside = join(root, "reports");
    const path = join(outside, "findings.json");
    await mkdir(repository);
    await mkdir(outside);
    await writeFile(path, "existing report");
    const deps = {
      ...dependencies({ currentDirectory: repository }),
      exportFindings: runArtifactExport,
    };
    for (const [parent, error] of [
      [scan, "cannot overwrite a scan artifact"],
      [repository, "cannot traverse a repository symlink"],
      [root, null],
    ] as const) {
      const link = join(parent, "link");
      const output = join(link, "findings.json");
      await symlink(outside, link, "junction");
      const cli = createCliTest(main);
      const status = await cli.runCli(
        ["export", scan, "--export-format", "json", "--output", output],
        deps,
      );
      if (error) {
        expect(status).toBe(2);
        expect(cli.stderr.text()).toContain(error);
        expect(await readFile(path, "utf8")).toBe("existing report");
      } else {
        expect(status).toBe(0);
        expect(cli.stderr.text()).toBe(`JSON: ${output}\n`);
        expect((await readJson<FindingsDocument>(path)).findings).toHaveLength(
          1,
        );
      }
    }
  });

  test("preserves strict export diagnostics without a stack trace", async () => {
    const { stdout, stderr, runCli } = createCliTest(main);
    const diagnostic = `manifest.scan: SARIF projection requires a sealed scan ${SYNTHETIC_CREDENTIALS}`;
    const deps = dependencies();
    deps.exportFindings = async () => {
      throw new CodexSecurityError(diagnostic);
    };
    expect(await runCli(["export", "scan", "--output", "-"], deps)).toBe(2);
    expect(stdout.text()).toBe("");
    expect(stderr.text()).toBe(`codex-security: ${diagnostic}\n`);
  });
});

test("export escapes the acknowledgment while keeping the output path literal", async () => {
  const root = await temporaryDirectory();
  const deps = dependencies({ currentDirectory: root });
  const path = "findings\u2028copy.sarif";
  deps.exportFindings = async ({ output }) => {
    expect(output).toBe(join(root, path));
    return undefined;
  };
  const cli = captureCli(main, "stderr");
  expect(
    await cli.run(["export", "saved", "--output", `missing/../${path}`], deps),
    cli.text(),
  ).toBe(0);
  expect(cli.text()).not.toContain(path);
  expect(cli.text()).not.toContain("missing");
  expect(cli.text()).toContain("u2028copy.sarif");
});

test("a directory snapshot cannot redirect an export through its own link", async () => {
  const root = await temporaryDirectory();
  const scan = await copyCompletedScan(root);
  const snapshot = join(root, "snapshot");
  const alias = join(root, "alias");
  const outside = join(root, "outside");
  const child = join(outside, "child");
  const link = join(snapshot, "build");
  const report = join(
    process.platform === "win32" ? child : outside,
    "report.sarif",
  );
  await mkdir(snapshot);
  await mkdir(child, { recursive: true });
  await symlink(snapshot, alias, "junction");
  await symlink(child, link, "junction");
  await writeFile(report, "existing report");
  const output =
    process.platform === "win32"
      ? join(link, "report.sarif")
      : link + "/../report.sarif";
  for (const sourceRoot of [snapshot, alias]) {
    await expect(
      exportArtifact({ source: { directory: scan }, sourceRoot, output }),
    ).rejects.toThrow("repository symlink");
  }
  expect(await readFile(report, "utf8")).toBe("existing report");
});

test("nested and indirect checkout links cannot redirect an export", async () => {
  const root = await temporaryDirectory();
  const repository = join(root, "repo");
  const cwd = join(repository, "nested");
  const outside = join(root, "outside");
  const link = join(repository, "reports");
  const alias = join(root, "alias");
  await mkdir(cwd, { recursive: true });
  await mkdir(join(repository, ".git"));
  await mkdir(outside);
  await symlink(outside, link, "junction");
  await symlink(link, alias, "junction");
  const scan = await copyCompletedScan(root);
  const deps = dependencies({ currentDirectory: cwd });
  for (const output of ["../reports/file.json", join(alias, "file.json")]) {
    const cli = createCliTest(main);
    expect(await cli.runCli(["export", scan, "--output", output], deps)).toBe(
      2,
    );
    expect(cli.stderr.text()).toContain("repository symlink");
  }
});

test("export checks the saved identity while reading the selected manifest", async () => {
  const scanDir = await copyCompletedScan(await temporaryDirectory());
  const manifest = await readJson<{ scan: { id: string } }>(
    join(scanDir, "scan-manifest.json"),
  );
  for (const [artifact, format] of [
    ["findings", "json"],
    ["findings", "sarif"],
    ["threat-model", "md"],
  ] as const) {
    const args = { scanDir, artifact, format, output: "-" };
    await expect(
      runArtifactExport({ ...args, savedScanId: "replacement" }),
    ).rejects.toThrow("ID changed");
    await expect(
      runArtifactExport({
        ...args,
        savedScanId: manifest.scan.id,
        savedManifestDigest: "sha256:" + "0".repeat(64),
      }),
    ).rejects.toThrow("manifest changed");
  }
});

test("export refuses another scan's sealed files and generated projections", async () => {
  const scanDir = await copyCompletedScan(await temporaryDirectory());
  const other = await copyCompletedScan(await temporaryDirectory());
  await mkdir(join(other, "exports"), { recursive: true });
  for (const name of ["findings.json", "exports/results.sarif"]) {
    const output = join(other, name);
    await expect(
      runArtifactExport({ scanDir, format: "json", output }),
    ).rejects.toThrow("another scan");
  }
});
