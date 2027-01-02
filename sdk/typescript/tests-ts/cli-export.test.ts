import { expectCliExit } from "./support/cli-expect.js";
import { scanRegistrationArguments } from "./support/workbench-command.js";
import { readJson, writeJson } from "./support/json.js";
import { reseal } from "./support/sealed-scan.js";
import { runTestInSubprocess } from "./support/test-subprocess.js";
import { hash } from "node:crypto";
import fs, {
  chmod,
  lstat,
  mkdir,
  readFile,
  readdir,
  realpath,
  rm,
  stat,
  symlink,
  writeFile,
} from "node:fs/promises";
import { join } from "node:path";
import { PassThrough, Writable } from "node:stream";
import { describe, expect, test, mock, spyOn, afterEach } from "bun:test";
import {
  runArtifactExport,
  writeArtifactOutput,
} from "../src/artifact-export.js";
import { exportEnvironment, main } from "../src/cli.js";
import {
  CodexSecurityError,
  exportArtifact,
  type CoverageDocument,
  type FindingsDocument,
} from "../src/index.js";
import { runWorkbench } from "../src/runtime.js";
import {
  SYNTHETIC_CREDENTIALS,
  capture,
  dependencies,
  mustNotInitializeCodex,
  installStaleSkill,
} from "./cli-fixtures.js";
import { copyCompletedScan, PLUGIN_ROOT } from "./plugin-root.js";
import { useTestDirectory } from "./support/temporary-directories.js";
import { createCliTest, failingOutput } from "./support/cli-run.js";

const temporaryDirectory = useTestDirectory(
  afterEach,
  "codex-security-export-",
);

describe("CLI", () => {
  test("exports a legacy scan directory without workbench access or artifact changes", async () => {
    const directory = await copyCompletedScan(await temporaryDirectory());
    const snapshot = async () => {
      const files = new Map<string, Buffer>();
      for (const file of await readdir(directory))
        files.set(file, await readFile(join(directory, file)));
      return files;
    };
    const before = await snapshot();
    const deps = dependencies();
    deps.createSecurity = mustNotInitializeCodex;
    deps.exportFindings = runArtifactExport;
    deps.runWorkbench = mock(async () => {
      throw new Error("Synthetic workbench history is unavailable");
    });

    const args = ["export", directory, "--export-format=json", "--output=-"];
    for (let attempt = 0; attempt < 2; attempt++) {
      const { stdout } = await expectCliExit(0, args, deps);
      expect(before.get("findings.json")).toEqual(Buffer.from(stdout));
      expect(await snapshot()).toEqual(before);
    }
    expect(deps.runWorkbench).not.toHaveBeenCalled();
  });

  test.each([
    ["unlisted, absent report", ""],
    ["sealed report", ""],
    ["historical sealedAt", ""],
    ["incomplete scan marked completed", "incomplete scan as completed"],
    ["missing sealed report", "artifacts[2]: expected a file"],
    ["modified sealed report", "artifacts[2]: sealed artifact changed"],
    ["missing coverage", "coverage.json: expected a file"],
    ["modified findings", "artifacts[0]: sealed artifact changed"],
    ["unindexed findings", "/scan/artifacts"],
    ["invalid UTF-8 with a matching seal", "findings.json: unreadable JSON"],
    ["invalid identity", "does not match derived fingerprint identity"],
    ["unsealed manifest", "JSON export requires a sealed scan"],
  ] as const)(
    "CLI directory JSON stdout preserves the sealed bytes with %s",
    async (scenario, error) => {
      const directory = await copyCompletedScan(await temporaryDirectory());
      const findingsPath = join(directory, "findings.json");
      const reportPath = join(directory, "report.md");
      const manifestPath = join(directory, "scan-manifest.json");
      const manifest = JSON.parse(await readFile(manifestPath, "utf8"));
      const { scan } = manifest;
      const findings = JSON.parse(await readFile(findingsPath, "utf8"));
      const finding = findings.findings[0];
      finding.validation = { evidence_refs: [null, "historical 雪"] };
      if (scenario === "invalid identity") finding.identity.anchor = "changed";
      const bytes = Buffer.from(`\ufeff ${JSON.stringify(findings)}\r\n \t`);
      if (scenario === "invalid UTF-8 with a matching seal")
        bytes[bytes.indexOf("雪")] = 0xff;
      await writeFile(findingsPath, bytes);
      if (scenario !== "historical sealedAt") delete scan.sealedAt;
      if (scenario === "unlisted, absent report") await rm(reportPath);
      else
        scan.artifacts.push({ path: "report.md", mediaType: "text/markdown" });
      if (scenario === "unindexed findings")
        scan.artifacts = scan.artifacts.filter(
          (item: { path: string }) => item.path !== "findings.json",
        );
      if (scenario === "unsealed manifest") scan.artifacts = [];
      if (scenario === "incomplete scan marked completed")
        scan.complete = false;
      await reseal(directory, manifest);
      if (scenario === "missing sealed report") await rm(reportPath);
      if (scenario === "modified sealed report")
        await writeFile(reportPath, "Changed");
      if (scenario === "missing coverage")
        await rm(join(directory, "coverage.json"));
      if (scenario === "modified findings")
        await writeJson(findingsPath, findings);

      const args = ["export", directory, "--export-format=json", "--output=-"];
      if (scenario === "sealed report" || scenario === "modified sealed report")
        args.push("--python", join(directory, "missing-python"));
      const { stdout, stderr } = await expectCliExit(error ? 2 : 0, args);
      if (error) {
        expect(stdout).toBe("");
        expect(stderr).toContain(error);
      } else {
        expect(stderr).toBe("");
        expect(Buffer.from(stdout)).toEqual(bytes);
      }
    },
  );

  test("does not pass credentials or Python startup paths to the exporter", () => {
    expect(
      exportEnvironment({
        Path: "C:\\Python;C:\\Windows\\System32",
        ProgramFiles: "C:\\Program Files",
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
      ProgramFiles: "C:\\Program Files",
      XDG_CACHE_HOME: "/managed/cache",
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
    const cli = await expectCliExit(
      0,
      ["export", scan, "--output", "-", "--export-format", "csv"],
      deps,
    );
    expect(cli.stdout).toStartWith("occurrence_id,finding_id,");
    expect(cli.stdout).toContain("src/extract.py");
    expect(cli.stderr).toBe("");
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
      const failed = await expectCliExit(2, [...args], failure);
      expect(failed.stdout).toBe("");
      expect(failed.stderr).toContain(diagnostic);
    }
    for (const metadata of ["--help", "--schema"]) {
      const result = await expectCliExit(
        0,
        ["export", "scan", "--output", "-", metadata],
        failure,
      );
      expect(result.stdout).not.toBe("");
    }
  });

  test.each(
    [
      ["-", "--full-output"],
      ["-", "--filter-output", "findings"],
      ["-", "--token-count"],
      ["-", "--token-limit", "1"],
      ["-", "--token-offset", "1"],
      ["-", "--format", "jsonl"],
      ["existing.json", "--filter-output=path", "--json"],
    ].map(([output, ...flags]) => ({ output, flags })),
  )(
    "rejects unsupported $flags for export to $output before writing",
    async ({ output, flags }) => {
      const deps = dependencies();
      deps.exportFindings = mock(async () => Buffer.from("unexpected"));
      const cli = await expectCliExit(
        2,
        ["export", "scan", "--output", output!, ...flags],
        deps,
      );
      if (output === "-") expect(cli.stdout).toBe("");
      expect(cli.stderr).toContain(flags[0]!.split("=")[0]!);
      expect(deps.exportFindings).not.toHaveBeenCalled();
    },
  );

  test("saved JSON exports keep the manifest pin without hard links", async () => {
    const directory = await temporaryDirectory();
    const scanDir = await copyCompletedScan(directory);
    const manifestDigest =
      "sha256:" +
      hash("sha256", await readFile(join(scanDir, "scan-manifest.json")));
    const deps = {
      ...dependencies({ currentDirectory: directory }),
      exportFindings: runArtifactExport,
      runWorkbench: async () => ({ scan: { scanDir, manifestDigest } }),
    };
    using link = spyOn(fs, "link").mockRejectedValue(
      Object.assign(new Error("Links unsupported"), { code: "ENOTSUP" }),
    );
    const args = [
      "export",
      "--scan",
      "scan_example_001",
      "--export-format",
      "json",
    ];
    const path = join(scanDir, "findings.json");
    const original = await readFile(path);
    for (const output of [[], ["--output", "saved.json"]]) {
      await expectCliExit(0, [...args, ...output], deps);
      expect(
        await readFile(join(directory, output[1] ?? "findings.json")),
      ).toEqual(original);
    }
    expect(link).toHaveBeenCalledTimes(1);

    // Replace the scan after Workbench validation. Both seals are valid and the IDs match.
    const findings = JSON.parse(original.toString()) as FindingsDocument;
    findings.findings[0]!.summary = "A different assessment.";
    await writeJson(path, findings);
    await reseal(scanDir);
    const rejected = await expectCliExit(
      2,
      [...args, "--output", "saved.json"],
      deps,
    );
    expect(rejected.stderr).toContain("manifest changed after completion");
    expect(await readFile(join(directory, "saved.json"))).toEqual(original);
  });

  test.each(["json", "html"])("preserves %s by default", async (format) => {
    const directory = await temporaryDirectory("export-no-clobber-");
    const scan = await copyCompletedScan(directory);
    const deps = {
      ...dependencies({ currentDirectory: directory }),
      exportFindings: runArtifactExport,
    };
    const args = ["export", scan, "--export-format", format];
    const [first, second] = await Promise.all([
      createCliTest(main).runCli(args, deps),
      createCliTest(main).runCli(args, deps),
    ]);
    expect([first, second].sort()).toEqual([0, 2]);
    const path = join(directory, "findings." + format);
    const artifact = await readFile(path, "utf8");
    if (format === "json")
      expect(JSON.parse(artifact).findings).toHaveLength(1);
    else expect(artifact).toStartWith("<!DOCTYPE html>");
    await writeFile(path, "my report");
    const refused = await expectCliExit(2, args, deps);
    expect(refused.stderr).toContain("already exists. Use --output FILE");
    expect(await readFile(path, "utf8")).toBe("my report");
    await expectCliExit(0, [...args, "--output", path], deps);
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
    const { stdout, stderr } = await expectCliExit(0, [
      "export",
      scan,
      "--export-format",
      "servicenow-avit",
      "--avit-template",
      template,
      "--output",
      "-",
    ]);
    expect(stdout).toContain("src/extract.py:41");
    expect(stderr).toContain("Rows with no recorded steps: 1");

    const options = {
      source: { directory: scan },
      format: "servicenow-avit",
      avitTemplate: template,
    } as const;
    await expect(
      exportArtifact({ ...options, output: template }),
    ).rejects.toThrow("cannot overwrite the reusable template");
    expect(await readFile(template, "utf8")).toBe(sample);
  });

  test.each([
    [[], "No completed scans found for the current repository."],
    [
      [{ scanId: "sibling", inCurrentWorktree: false }],
      "No completed scan in this worktree. To use the saved checkout, pass --scan sibling.",
    ],
  ])(
    "reports default-source history failures once without running the exporter",
    async (scans, message) => {
      const deps = dependencies({ onWorkbench: () => ({ scans }) });
      deps.exportFindings = mock(async () => undefined);

      const { stdout, stderr } = await expectCliExit(2, ["export"], deps);
      expect(stderr).toBe(`codex-security: ${message}\n`);
      expect(stdout).toBe("");
      expect(deps.exportFindings).not.toHaveBeenCalled();
    },
  );

  const saved = "exports a saved model and rejects a changed manifest";
  test(saved, async () => {
    const root = await temporaryDirectory();
    const python = join(root, "missing-python");
    if (
      runTestInSubprocess(
        import.meta.path,
        saved,
        {
          CODEX_HOME: join(root, "codex-home"),
          CODEX_SECURITY_STATE_DIR: join(root, "state"),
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
      runWorkbench({ pluginRoot: PLUGIN_ROOT, environment }, args);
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

    function exportModel(status: number, ...selector: string[]) {
      return expectCliExit(status, [
        "export",
        ...selector,
        "--artifact",
        "threat-model",
        "--output",
        "-",
        "--python",
        python,
      ]);
    }
    const provisional = await exportModel(0, "--scan", scanId.slice(0, 8));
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
      const latest = await exportModel(0);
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
      const rejected = await exportModel(2, ...args);
      expect(rejected).toMatchObject({
        stdout: "",
        stderr: expect.stringContaining(diagnostic),
      });
    }
    await expect(exportWithSdk()).rejects.toThrow(diagnostic);
    expect(await readFile(output, "utf8")).toBe(previous);
    await expect(
      exportArtifact({ source: { scanId }, format: "json", output: "-" }),
    ).rejects.toThrow(diagnostic);
  });

  test("defaults model exports to threatmodel.md and findings to results.sarif", async () => {
    const root = await temporaryDirectory();
    const deps = dependencies({ currentDirectory: root });
    const exporter = mock<typeof deps.exportFindings>(async () => undefined);
    deps.exportFindings = exporter;
    for (const args of [[], ["--artifact", "threat-model"]])
      await expectCliExit(0, ["export", "saved", ...args], deps);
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
        ["saved", "--export-format", "html", "--output", "-", "--json"],
        "HTML stdout cannot",
      ],
      [
        ["saved", "--artifact", "threat-model", "--output", "-", "--json"],
        "Markdown stdout cannot",
      ],
    ] as const) {
      const deps = dependencies();
      deps.exportFindings = async () => {
        throw new Error("must not export invalid input");
      };
      const { stderr } = await expectCliExit(2, ["export", ...args], deps);
      expect(stderr).toContain(expected);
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
    const scan = { scanDir, savedDeferredCount: 2 };
    deps.runWorkbench = async () => ({ scan });
    const note = "Deferred review items: 2";
    for (const format of ["json", "csv", "html", "sarif"]) {
      const { stdout, stderr } = await expectCliExit(
        0,
        [...args, "--export-format", format],
        deps,
      );
      if (format === "sarif") {
        const [run] = JSON.parse(stdout).runs;
        expect(
          run.invocations[0].toolExecutionNotifications[0].message.text,
        ).toBe(note);
        expect(stderr).toBe("");
      } else {
        expect(stderr.trim()).toBe("codex-security: warning: " + note);
        expect(stdout.includes(note)).toBe(format === "html");
      }
    }
    const html = [...args, "--export-format", "html"];
    scan.savedDeferredCount = 0;
    const { stdout, stderr } = await expectCliExit(0, html, deps);
    expect(stdout).not.toContain("omits details of deferred review");
    expect(stderr).toBe("");
    deps.runWorkbench = async () => ({ scan: { scanDir } });
    expect((await expectCliExit(0, html, deps)).stdout).toContain(
      "omits details of deferred review",
    );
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
      const cli = await expectCliExit(0, [
        "export",
        scan,
        "--export-format",
        format,
        "--output",
        "-",
      ]);
      expect(cli.stderr.trim()).toBe(
        "codex-security: warning: Deferred review items: 1",
      );
      if (format === "json") {
        expect(cli.stdout).toBe(
          await readFile(join(scan, "findings.json"), "utf8"),
        );
      } else {
        expect(cli.stdout).toStartWith("occurrence_id,finding_id,");
        expect(cli.stdout).not.toContain("Deferred review items");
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

  test.each([1, 128 * 1024])(
    "stops after a delayed failure writing a %i-byte chunk",
    async (size) => {
      const failure = new Error("destination closed");
      const writes: number[] = [];
      const output = new Writable({
        write(chunk, _encoding, done) {
          writes.push(chunk.length);
          setImmediate(() => done(failure));
        },
        destroy(error, done) {
          setImmediate(() => done(error));
        },
      });
      const closed = new Promise((resolve) => output.once("close", resolve));
      await expect(
        writeArtifactOutput(output, [Buffer.alloc(size), Buffer.from("next")]),
      ).rejects.toBe(failure);
      await closed;
      expect(writes).toEqual([size]);
      expect(output.listenerCount("error")).toBe(0);
    },
  );

  test("rejects when stdout closes during a backpressured write", async () => {
    const output = new PassThrough({ highWaterMark: 1 });
    output.once("readable", () => output.destroy());
    await expect(writeArtifactOutput(output, "A")).rejects.toMatchObject({
      code: "ERR_STREAM_PREMATURE_CLOSE",
    });
  });

  test("a formatting error preserves a pending write's error listener", async () => {
    const failure = new Error("formatting failed");
    function* records() {
      yield Buffer.from("A");
      throw failure;
    }
    let finishWrite!: (error: Error) => void;
    const output = new Writable({
      write(_chunk, _encoding, done) {
        finishWrite = done;
      },
    });
    const closed = new Promise((resolve) => output.once("close", resolve));
    await expect(writeArtifactOutput(output, records())).rejects.toBe(failure);
    finishWrite(new Error("stdout failed"));
    await closed;
    expect(output.listenerCount("error")).toBe(0);
  });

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
    const cli = await expectCliExit(0, [
      "export",
      "~/scan",
      "--output",
      "~/scan/exports/results.sarif",
      "--source-root",
      "~/source",
    ]);
    expect(cli.stdout).toBe("");
    expect(cli.stderr).toBe(`SARIF: ${output}\n`);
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
    const { stderr } = await expectCliExit(
      2,
      ["export", "scan", "--output", output],
      dependencies(),
    );
    expect(stderr).toContain(
      `Export output directory does not exist: ${join(root, "reports")}`,
    );
    expect(stderr).toContain("Create the directory and retry");
    expect(stderr).not.toContain("ENOENT");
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
      const cli = await expectCliExit(2, ["export", scan, "--output", output]);
      expect(cli.stdout).toBe("");
      expect(cli.stderr).toContain(
        `scan directory ${escaped}: expected an existing non-symlink directory: No such file or directory`,
      );
      expect(cli.stderr).not.toMatch(/[\u001b\u009b]/);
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
    const { stderr } = await expectCliExit(2, [
      "export",
      scan,
      "--output",
      output,
    ]);
    expect(await readFile(outside, "utf8")).toBe("unchanged\n");
    expect((await lstat(output)).isSymbolicLink()).toBe(true);
    expect(stderr).toContain(
      "codex-security: results.sarif: expected a regular non-symlink file",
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
      await expectCliExit(0, ["export", input, "--output", output], deps);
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
      const cli = await expectCliExit(
        error ? 2 : 0,
        ["export", scan, "--export-format", "json", "--output", output],
        deps,
      );
      if (error) {
        expect(cli.stderr).toContain(error);
        expect(await readFile(path, "utf8")).toBe("existing report");
      } else {
        expect(cli.stderr).toBe(`JSON: ${output}\n`);
        expect((await readJson<FindingsDocument>(path)).findings).toHaveLength(
          1,
        );
      }
    }
  });

  test("preserves strict export diagnostics without a stack trace", async () => {
    const diagnostic = `manifest.scan: SARIF projection requires a sealed scan ${SYNTHETIC_CREDENTIALS}`;
    const deps = dependencies();
    deps.exportFindings = async () => {
      throw new CodexSecurityError(diagnostic);
    };
    const { stdout, stderr } = await expectCliExit(
      2,
      ["export", "scan", "--output", "-"],
      deps,
    );
    expect(stdout).toBe("");
    expect(stderr).toBe(`codex-security: ${diagnostic}\n`);
  });
});
