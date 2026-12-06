import { copyFile, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { resolvePluginPython } from "../src/runtime.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";
import { workbenchCommand } from "./support/workbench-command.js";
import { describe, expect, test, mock } from "bun:test";
import { main } from "../src/cli.js";
import {
  capture,
  dependencies,
  fakeResult,
  FakeSignals,
} from "./cli-fixtures.js";
import { rejecting, throwing } from "./support/errors.js";
import { createCliTest, captureCli, failingOutput } from "./support/cli-run.js";

import { PLUGIN_ROOT } from "./plugin-root.js";
import { csvHeader, csvRow } from "./support/cloud-publication.js";
import { readJson } from "./support/json.js";

const jsonSource = join(
  PLUGIN_ROOT,
  "examples",
  "legacy-completed-scan",
  "findings.json",
);

describe("scan import", () => {
  const args = [
    "scan",
    "import",
    "--json",
    "findings.json",
    "--format",
    "json",
  ];

  test.each([
    ["sync", undefined, 0],
    ["async", undefined, 0],
    ["async", "SIGINT", 130],
    ["working", "SIGTERM", 143],
  ] as const)(
    "preserves the import outcome with %s diagnostics and %s",
    async (kind, signalName, code) => {
      const signals = new FakeSignals();
      const deps = dependencies({ signals });
      const stdout = capture();
      const stderr = kind === "working" ? capture() : failingOutput(kind);
      let signal: AbortSignal | undefined;
      deps.importScan = async (options, settings) => {
        signal = options.signal;
        if (kind === "async") settings?.onWarning?.("Scratch cleanup failed");
        if (signalName) signals.emit(signalName);
        signal?.throwIfAborted();
        return fakeResult(["high"]);
      };
      expect(await main(args, stdout.stream, stderr.stream, deps)).toBe(code);
      if ("check" in stderr) await stderr.check();
      else expect(stderr.text()).toContain("Scan import canceled.");
      if (signalName) {
        expect(signal?.reason).toBe(signalName);
        expect(stdout.text()).toBe("");
      } else expect(JSON.parse(stdout.text()).manifest.scan.id).toBe("scan");
      expect(signals.listeners.get("SIGINT")?.size).toBe(0);
      expect(signals.listeners.get("SIGTERM")?.size).toBe(0);
    },
  );

  test("keeps required import output failures fatal", async () => {
    const deps = dependencies();
    deps.importScan = async () => fakeResult();
    const stdout = failingOutput("async");
    const stderr = capture();
    expect(await main(args, stdout.stream, stderr.stream, deps)).toBe(2);
    await stdout.check();
    expect(stderr.text()).toContain("Output stream failed.");
  });

  test("reports the cleanup warning alongside the original import error", async () => {
    const deps = dependencies();
    deps.importScan = async (_options, settings) => {
      settings?.onWarning?.("Scratch cleanup failed");
      throw new Error("Invalid finding");
    };
    const stderr = captureCli(main, "stderr");
    expect(await stderr.run(args, deps)).toBe(2);
    expect(stderr.text()).toContain("warning: Scratch cleanup failed");
    expect(stderr.text()).toContain("codex-security: Invalid finding");
  });

  const preview = ["import", "--dry-run"];
  test.each([
    ...[["--json"], ["--format=json"], ["--format", "json"]].map(
      (flags) =>
        [
          [...flags, ...preview, "--json", "dependencies"],
          "json",
          "dependencies",
        ] as const,
    ),
    [[...preview, "report.CSV", "--json"], "csv", "report.CSV"],
    [[...preview, "report.JSON", "--json"], "json", "report.JSON"],
    [
      [...preview, "report.json", "--input-format", "csv", "--json"],
      "csv",
      "report.json",
    ],
    [[...preview, "--csv=--report", "--json"], "csv", "--report"],
    [
      [...preview, "--json=report with spaces", "--format=json"],
      "json",
      "report with spaces",
    ],
    [
      ["--json", ...preview, "--", "--findings.json"],
      "json",
      "--findings.json",
    ],
    [
      [
        "--full-output",
        "--no-full-output",
        "--no-token-count",
        "--no-json",
        "--json",
        ...preview,
        "--json",
        "findings",
      ],
      "json",
      "findings",
    ],
  ] as const)(
    "reads %j as %s and writes its preview as JSON",
    async (input, format, file) => {
      await using temp = await scopedTemporaryDirectory("import-preview-");
      const path = join(temp.path, file);
      if (format === "csv") await writeFile(path, `${csvHeader}\n${csvRow}`);
      else await copyFile(jsonSource, path);
      const deps = dependencies({
        currentDirectory: temp.path,
        onConfig: throwing("unexpected model"),
        environment: { CODEX_SECURITY_STATE_DIR: join(temp.path, "state") },
      });
      const cli = createCliTest(main);
      expect(
        await cli.runCli(["scan", ...input], deps),
        cli.stderr.text(),
      ).toBe(0);
      expect(JSON.parse(cli.stdout.text())).toEqual({
        dryRun: true,
        format,
        inputPath: path,
        findingCount: 1,
      });
      expect(cli.stderr.text()).toBe("");
    },
  );

  test.each([
    [
      ["--csv", "findings.csv", "--json", "findings.json"],
      "Conflicting values for --input-format",
    ],
    [["--json", "--dry-run"], "file"],
    [["report"], "Use --input-format"],
    [
      ["--csv", "report", "--input-format", "json"],
      "Conflicting values for --input-format",
    ],
    [["--csv"], "Missing value for flag: --csv"],
    [["--json="], "--json must not be empty"],
    [
      ["--csv", "findings.csv", "extra"],
      "Unexpected positional argument for scan import",
    ],
    [
      ["--csv", "findings.csv", "--archive-existing"],
      "--archive-existing requires --output-dir",
    ],
  ])("rejects invalid import arguments %j", async (args, message) => {
    const deps = dependencies();
    deps.importScan = mock(rejecting("unexpected import"));
    const stderr = captureCli(main, "stderr");
    expect(await stderr.run(["scan", "import", ...args], deps)).toBe(2);
    expect(deps.importScan).not.toHaveBeenCalled();
    expect(stderr.text()).toContain(message);
  });

  test.each([
    [["imports", "--json"], "imports"],
    [["--json", "./import"], "./import"],
    [["scans", "--json"], "scans"],
  ] as const)(
    "uses %j as ordinary scan arguments",
    async (args, repository) => {
      const { stdout, runCli } = createCliTest(main);
      const onTurn = mock((_repo: string) => {});
      expect(await runCli(["scan", ...args], dependencies({ onTurn }))).toBe(0);
      expect(onTurn.mock.lastCall?.[0]).toBe(repository);
      expect(JSON.parse(stdout.text())).toMatchObject({
        manifest: { scan: { id: "scan" } },
      });
    },
  );

  test("imports JSON, archives it for CSV output, and reruns the retained bytes by prefix", async () => {
    await using temp = await scopedTemporaryDirectory("cli-import-");
    const environment = {
      PATH: process.env["PATH"],
      SystemRoot: process.env["SystemRoot"],
      CODEX_HOME: join(temp.path, "codex-home"),
      CODEX_SECURITY_STATE_DIR: join(temp.path, "state"),
    };
    const workbench = workbenchCommand(
      await resolvePluginPython(),
      () => environment,
    );
    const deps = dependencies({
      currentDirectory: temp.path,
      environment,
      onWorkbench: workbench,
      onConfig: throwing("Import must not start a scan"),
    });
    await copyFile(jsonSource, join(temp.path, "source"));
    const output = "saved scan";
    const manifestPath = join(temp.path, output, "scan-manifest.json");
    const savedId = async () =>
      (await readJson<{ scan: { id: string } }>(manifestPath)).scan.id;
    const plain = createCliTest(main);
    expect(
      await plain.runCli(
        ["scan", "import", "--json", "source", "--output-dir", output],
        deps,
      ),
      plain.stderr.text(),
    ).toBe(0);
    const original = await savedId();
    expect(plain.stdout.text()).toBe("");
    expect(plain.stderr.text()).toContain(
      `Imported 1 finding as scan ${original}.`,
    );
    const file = join(temp.path, "input.csv");
    await writeFile(
      file,
      [
        csvHeader,
        "occ_000000000000000000000001,csf_000000000000000000000001,Path traversal,Unsanitized input,high,high,open,,,Validate the path,src/extract.ts,41,44",
        "occ_000000000000000000000002,csf_000000000000000000000002,Path traversal,Unsanitized input,high,high,open,,,Validate the path,src/extract.ts,41,44",
      ].join("\r\n") + "\r\n",
    );

    async function importFile(args: string[]) {
      const cli = createCliTest(main);
      expect(
        await cli.runCli(["--json", ...args], deps),
        cli.stderr.text(),
      ).toBe(0);
      const { manifest, findings } = JSON.parse(cli.stdout.text());
      expect(cli.stderr.text()).toContain(
        "Imported 2 findings as scan " + manifest.scan.id,
      );
      const stored = await workbench([
        "get-scan",
        "--scan-id",
        manifest.scan.id,
      ]);
      const occurrenceIds = (document: {
        findings: { occurrenceId: string }[];
      }) => document.findings.map((finding) => finding.occurrenceId).sort();
      const occurrences = occurrenceIds(findings);
      expect(occurrences).toHaveLength(2);
      expect(
        occurrenceIds(
          stored["scan"] as { findings: { occurrenceId: string }[] },
        ),
      ).toEqual(occurrences);
      return {
        id: manifest.scan.id as string,
        target: manifest.scan.target.targetId,
        ids: findings.findings.map((f: { findingId: string }) => f.findingId),
        occurrences,
      };
    }
    const first = await importFile([
      "scan",
      "import",
      "--csv",
      "input.csv",
      "--output-dir",
      output,
      "--archive-existing",
    ]);
    expect(await savedId()).toBe(first.id);
    expect(first.id).not.toBe(original);
    await rm(file);
    const prefix = first.id.slice(0, 8);
    for (const option of ["--validation-prompt-file", "--scan-prompt-file"]) {
      const stderr = captureCli(main, "stderr");
      const unexpected = mock(rejecting("unexpected import"));
      expect(
        await stderr.run(["scans", "rerun", prefix, option, "workflow.md"], {
          ...deps,
          importScan: unexpected,
        }),
      ).toBe(2);
      expect(stderr.text()).toContain(
        `${option} is not supported when rerunning an imported scan`,
      );
      expect(unexpected).not.toHaveBeenCalled();
    }
    const second = await importFile(["scans", "rerun", prefix]);
    expect(second.id).not.toBe(first.id);
    expect(second.target).toBe(first.target);
    expect(new Set(first.ids).size).toBe(2);
    expect(second.ids).toEqual(first.ids);
    expect(new Set([...first.occurrences, ...second.occurrences]).size).toBe(4);
    const recipe = await workbench(["get-scan-recipe", "--scan-id", second.id]);
    expect(recipe["parentScanId"]).toBe(first.id);
  });
});
