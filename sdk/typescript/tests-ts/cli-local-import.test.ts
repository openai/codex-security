import { mkdir, readdir, rename, symlink, unlink } from "node:fs/promises";
import { writeJson } from "./support/json.js";
import { localFindingsFixture } from "./external-findings-local-helpers.js";
import { join, sep } from "node:path";
import { expect, mock, test } from "bun:test";
import modelscan from "../../../examples/modelscan/report.json";
import { main } from "../src/cli.js";
import { prepareLocalExternalImport } from "../src/external-findings-import.js";
import {
  prepareNormalizedLocalImport,
  readLocalExternalFindings,
} from "../src/external-findings-local.js";
import { runWorkbench } from "../src/runtime.js";
import { rejecting } from "./support/errors.js";
import {
  dependencies,
  FakeSignals,
  mustNotInitializeCodex,
} from "./cli-fixtures.js";
import { expectCliExit } from "./support/cli-expect.js";
import { createCliTest } from "./support/cli-run.js";
import { opengrepJson } from "./support/opengrep-import-fixtures.js";
import {
  trivyReport,
  trivyReportWithTwoVersions,
} from "./support/trivy-import-fixtures.js";
import {
  inspectorReport,
  inspectorRepositoryUrl,
} from "./support/inspector-import-fixtures.js";

const url = "https://github.com/example/project";
const repositoryName = "example project";
const readback = ["findings", "imported", repositoryName];
async function fixture(provider = "wiz", destination = "local") {
  const checkout = await localFindingsFixture({
    repositoryName,
    remote: url + ".git",
  });
  const { root } = checkout;
  const filename = "selected.json";
  const file = join(root, filename);
  const record = {
    id: "vendor-finding-1",
    name: "CVE-2026-0001",
    detailedName: "example-package",
    vendorSeverity: "HIGH",
    version: "1.2.3",
    fixedVersion: "1.2.4",
    locationPath: "/package-lock.json",
    vulnerableAsset: {
      id: "repository-branch-1",
      nativeType: "github#repositoryBranch",
      name: "example/project/main",
      cloudProviderURL: "https://github.com/example/project/tree/main",
    },
  };
  const write = (input: unknown) => writeJson(file, input);
  const signals = new FakeSignals();
  const deps = {
    ...dependencies({
      currentDirectory: root,
      signals,
      environment: {
        ...checkout.environment,
        HOME: join(root, "home"),
        USERPROFILE: join(root, "home"),
        CODEX_HOME: join(root, "codex"),
        CODEX_SECURITY_CLOUD_BASE_URL: "invalid-cloud-url",
      },
      onConfig: mustNotInitializeCodex,
      onCodex: mustNotInitializeCodex,
    }),
    cloudFetch: rejecting("Unexpected Cloud request"),
  };
  const command = [
    "publish",
    "findings",
    filename,
    "--to",
    destination,
    "--repository",
    destination === "local" ? repositoryName : "example/project",
    "--provider",
    provider,
    "--source-key",
    "tenant-example/findings",
    ...(provider === "opengrep" ? ["--source-repository-url", url] : []),
  ];
  function run(args: string[], exit = 0, tty = false) {
    return expectCliExit(exit, args, deps, { stdout: tty });
  }
  return {
    ...checkout,
    file,
    record,
    deps,
    command,
    write,
    run,
    signals,
    json: async (args: string[], exit = 0) =>
      JSON.parse((await run([...args, "--format=json"], exit)).stdout),
    requireNoState: async () =>
      expect(readdir(checkout.stateDirectory)).rejects.toThrow("ENOENT"),
  };
}

test.each([
  { total_issues: 1 },
  { total_issues_by_severity: { CRITICAL: 1, MEDIUM: 0 } },
  { scanned: { total_scanned: 1, scanned_files: [] } },
  { skipped: { total_skipped: 0, skipped_files: [{ source: "file" }] } },
  { scanned: { total_scanned: "0" } },
  { scanned: { total_scanned: -1 } },
  { skipped: { total_skipped: 0.5 } },
])("ModelScan rejects inconsistent counts in %j", async (counts) => {
  await using f = await fixture("modelscan");
  await f.write({ summary: { ...modelscan.summary, ...counts }, issues: [] });
  const args = [...f.command, "--source-repository-url", url, "--dry-run"];
  expect((await f.json(args, 2)).error).toContain("total_");
});

test("ModelScan distinguishes no coverage, a clean scan and partial findings", async () => {
  await using f = await fixture("modelscan");
  const args = [...f.command, "--source-repository-url", url, "--dry-run"];
  await f.write({ summary: modelscan.summary, issues: [], errors: [] });
  expect(await f.json(args, 2)).toMatchObject({
    error: expect.stringContaining("total_scanned or scanned_files"),
  });
  const summary = { ...modelscan.summary, scanned: { total_scanned: 0 } };
  await f.write({ summary, issues: [], errors: [] });
  expect(await f.json(args, 2)).toMatchObject({
    error: expect.stringContaining("scanned no files"),
    report: { total_scanned: 0 },
  });
  summary.scanned.total_scanned = 1;
  await f.write({ summary, issues: [], errors: [] });
  expect(await f.json(args)).toMatchObject({ read: 0, report: { errors: [] } });

  await writeJson(join(f.repository, "encoder.keras"), {});
  const errors = [{ source: "broken.pkl", description: "Parsing error" }];
  const skipped = { total_skipped: 1, skipped_files: [{ source: "file" }] };
  const issue = modelscan.issues[0]!;
  const invalid = { ...issue, scanner: "" };
  const issues = [issue, issue, invalid, { ...issue, module: "" }, invalid];
  const totals = {
    total_issues: issues.length,
    total_issues_by_severity: { MEDIUM: issues.length, HIGH: 0 },
  };
  await f.write({
    issues,
    summary: { ...summary, ...totals, skipped },
    errors,
  });
  expect(await f.json(args)).toMatchObject({
    read: 5,
    findings: [{ evidence: { source_data: { occurrences: 2 } } }],
    excluded: [{ position: 3 }, { position: 4 }, { position: 5 }],
    report: { issue_count: 5, total_scanned: 1, total_skipped: 1, errors },
  });
  const { stderr } = await f.run(args);
  expect(stderr).toContain("skipped 1 file");
  expect(stderr).toContain("Scan coverage may be incomplete");
  expect(stderr).toContain(errors[0]!.source);
});

test.each(["local", "cloud"])(
  "zero-record OpenGrep imports to %s preserve scanner diagnostics",
  async (destination) => {
    await using f = await fixture("opengrep", destination);
    const input = { ...opengrepJson(), results: [] };
    await f.write(input);
    expect(await f.json([...f.command, "--dry-run"], 2)).toMatchObject({
      error: expect.stringContaining(input.errors[0]!.message),
      report: { errors: input.errors, paths: input.paths },
    });
    const paths = { scanned: ["src/example\u001b[2J\u009b.ts"] };
    await f.write({ ...input, errors: [], paths });
    const clean = await f.run([...f.command, "--json"]);
    expect(clean.stderr).toBe(
      "codex-security: warning: Use --source-repository-url only after verifying that every finding belongs to the repository you specify.\n",
    );
    expect(JSON.parse(clean.stdout)).toMatchObject({
      read: 0,
      ready: 0,
      findings: [],
      excluded: [],
      report: { errors: [], paths },
      ...(destination === "local" && {
        counts: { created: 0, updated: 0, unchanged: 0 },
      }),
    });
    const md = await f.run([...f.command, "--format=md"]);
    expect(md.stdout).toContain("src/example");
    expect(md.stdout).not.toMatch(/[\u001b\u009b]/u);
    await f.requireNoState();
  },
);

test("a local preview, declined confirmation or excluded batch does not open the workbench", async () => {
  await using f = await fixture();
  await f.write([f.record]);
  const preview = await f.run([...f.command, "--dry-run", "--json"]);
  expect(preview.stderr).toBe("");
  expect(JSON.parse(preview.stdout)).toMatchObject({
    dryRun: true,
    repository: f.repository,
    source: { provider: "wiz", source_key: "tenant-example/findings" },
    read: 1,
    findings: [
      { source_finding_id: f.record.id, evidence: { source_data: f.record } },
    ],
  });
  expect((await f.run(f.command, 2)).stderr).toContain("needs confirmation");
  const cli = createCliTest(main);
  const confirm = mock(async (question: string, defaultValue: boolean) => {
    expect(question).toBe("Store this finding locally?");
    expect(defaultValue).toBe(false);
    expect(cli.stderr.text()).toContain(f.repository);
    expect(cli.stderr.text()).toContain(f.record.id);
    expect(cli.stderr.text()).toContain("not assessed by Codex");
    return false;
  });
  f.deps.externalPublicationPrompt = { isInteractive: () => true, confirm };
  expect(await cli.runCli([...f.command, "--json"], f.deps)).toBe(0);
  expect(JSON.parse(cli.stdout.text()).imported).toBe(false);
  await f.write([{ ...f.record, vendorSeverity: "unsupported" }]);
  for (const flag of ["--dry-run", "--yes"])
    expect(await f.json([...f.command, flag], 2)).toMatchObject({
      read: 1,
      ready: 0,
      excluded: [{ position: 1, reason: expect.any(String) }],
    });
  expect(confirm).toHaveBeenCalledTimes(1);
  await f.requireNoState();
});

test("a partial local import stores only accepted findings and updates their existing identities", async () => {
  await using f = await fixture();
  const first = createCliTest(main);
  await f.write([
    f.record,
    { ...f.record, id: "excluded", vendorSeverity: "not-a-severity" },
  ]);
  const confirm = mock(async (question: string) => {
    expect(question).toBe(
      "Store this finding locally and skip 1 excluded record?",
    );
    expect(first.stderr.text()).toContain("Excluded: 1");
    return true;
  });
  f.deps.externalPublicationPrompt = { isInteractive: () => true, confirm };
  expect(await first.runCli([...f.command, "--json"], f.deps)).toBe(1);
  const imported = JSON.parse(first.stdout.text());
  expect(imported).toMatchObject({
    read: 2,
    ready: 1,
    counts: { created: 1, updated: 0, unchanged: 0 },
    findings: [
      {
        repository: f.repository,
        provider: "wiz",
        sourceFindingId: f.record.id,
        version: 1,
        assessment: { state: "not_assessed" },
        evidence: { severity: "high", source_data: f.record },
      },
    ],
  });

  await f.write([f.record]);
  const command = [...f.command, "--yes"];
  const repeated = await f.run(command, 0, true);
  expect(repeated.stdout).toContain("Created: 0  Updated: 0  Unchanged: 1");
  expect(repeated.stdout).toContain(
    `Stored evidence${process.platform === "win32" ? " (PowerShell)" : ""}: codex-security findings imported '${f.repository}'`,
  );
  await f.write([{ ...f.record, vendorSeverity: "CRITICAL" }]);
  expect((await f.json(command)).counts).toEqual({
    created: 0,
    updated: 1,
    unchanged: 0,
  });
  expect(confirm).toHaveBeenCalledTimes(1);
  f.deps.currentDirectory = () => f.repository;
  f.deps.environment["CODEX_SECURITY_ENABLE_EXTERNAL_IMPORTS"] = "0";
  const result = await f.json(["findings", "imported"]);
  expect(result).toMatchObject({
    repository: f.repository,
    findings: [
      {
        id: imported.findings[0].id,
        version: 2,
        assessment: { state: "not_assessed" },
        evidence: { severity: "critical", code_revision: null },
      },
    ],
  });
  expect(result.findings[0].evidence.confidence).toBeUndefined();
});

test("Inspector CLI binds an opaque project to the operator's ARN and repository URL", async () => {
  await using f = await fixture("inspector");
  const report = inspectorReport();
  const finding = report.findings[0]!;
  const resource = finding.resources[0]!;
  const source = ["--source-repository-url", inspectorRepositoryUrl];
  const arn = ["--inspector-project-arn", resource.id];
  const args = [...f.command, "--dry-run", "--json"];
  const rejected = async (...flags: string[]) =>
    (await f.run([...args, ...flags], 2)).stderr;
  await f.write(report);
  await f.run([...args, ...source]);
  expect(
    await rejected(
      "--source-repository-url",
      "https://other.invalid/example/project",
      ...arn,
    ),
  ).toMatch(/does not match|disagree/iu);

  resource.details.codeRepository.projectName = "example/project";
  await f.write(report);
  const preview = await f.run([...args, ...source, ...arn]);
  expect(JSON.parse(preview.stdout).findings[0].source_finding_id).toBe(
    finding.findingArn,
  );
  await rejected(...source);
  expect(
    await rejected(
      ...source,
      "--inspector-project-arn",
      resource.id.replace("project-2", "project-3"),
    ),
  ).toMatch(/project (?:map|ARN)|mapping/iu);
  expect(
    (
      await f.run(
        [...args.map((v) => (v === "inspector" ? "wiz" : v)), ...arn],
        2,
      )
    ).stderr,
  ).toContain("requires --provider inspector");
  await f.write({ findings: [] });
  expect(await rejected(...arn)).toContain("--source-repository-url");
  expect(
    await rejected(...source, "--inspector-project-arn", "not-an-arn"),
  ).toContain("full Inspector repository project ARN");
});

test("CLI stores OpenGrep evidence as unassessed Semgrep and names the scanner on readback", async () => {
  await using f = await fixture("opengrep");
  const report = opengrepJson();
  report.results[0]!.extra.message =
    "Synthetic finding\nAdditional scanner detail";
  await f.write(report);
  const result = await f.json([...f.command, "--yes"]);
  expect(result.report.errors).toEqual(report.errors);
  expect(result.counts.created).toBe(1);
  const { findings } = await f.json(readback);
  expect(findings).toMatchObject([
    {
      provider: "semgrep",
      assessment: { state: "not_assessed" },
      evidence: {
        severity: "unknown",
        details: { scanner_origin: "OpenGrep", repository: { url } },
        source_data: {
          report: { version: report.version },
          scan_error_count: report.errors.length,
          results: report.results,
        },
      },
    },
  ]);
  const { stdout } = await f.run(readback, 0, true);
  expect(stdout).toContain(`[unknown] ${report.results[0]!.check_id}`);
  expect(stdout).toContain("Message: Synthetic finding");
  expect(stdout).not.toContain("Additional scanner detail");
  expect(stdout).toContain("Scanner: OpenGrep");
  expect(stdout).toContain(
    `Source: semgrep (tenant-example/findings)  Finding ID: ${findings[0].sourceFindingId}`,
  );
});

test("Trivy explains grouped rows and updates only the versions in the rescanned manifest", async () => {
  await using f = await fixture("trivy");
  const report = trivyReportWithTwoVersions();
  const [first, second] = report.Results[0]!.Vulnerabilities;
  first!.FixedVersion = "1.0.1";
  second!.FixedVersion = "2.0.3";
  second!.Severity = "CRITICAL";
  const nested = "apps/web/package-lock.json";
  report.Results.push({ ...trivyReport().Results[0]!, Target: nested });
  await f.write(report);
  const args = [...f.command, "--trivy-scan-root", "."];
  const preview = () => f.run([...args, "--dry-run"], 0, true);
  const { stderr } = await preview();
  expect(stderr).toContain("Read: 3  Ready: 2  Excluded: 0");
  expect(stderr).toContain("same advisory, package and path");
  expect(stderr).toContain("evidence.packages");
  const save = () => f.json([...args, "--yes"]);
  const {
    findings: [root, web],
  } = await save();
  expect(root.evidence.packages).toMatchObject([
    { installed_version: "2.0.0", fixed_versions: ["2.0.3"] },
    { installed_version: "1.0.0", fixed_versions: ["1.0.1"] },
  ]);
  expect(web.evidence.packages).toMatchObject([{ manifest_path: nested }]);

  // The next scan omits the nested manifest and reports only one version at the root.
  report.Results.pop();
  report.Results[0]!.Vulnerabilities.pop();
  await f.write(report);
  expect((await preview()).stderr).not.toContain("evidence.packages");
  expect((await save()).counts).toEqual({
    created: 0,
    updated: 1,
    unchanged: 0,
  });
  const stored = await f.json(readback);
  expect(stored.findings).toHaveLength(2);
  expect(stored.findings).toContainEqual(web);
  const updated = stored.findings.find(
    (row: { id: string }) => row.id === root.id,
  );
  expect(updated).toMatchObject({
    version: 2,
    evidence: {
      severity: "high",
      packages: [{ installed_version: "1.0.0", fixed_versions: ["1.0.1"] }],
      locations: [{ path: "package-lock.json", line: 12 }],
    },
  });
  expect(updated.evidence.source_data).not.toHaveProperty("additional_matches");
});

test("the terminal groups imported packages only when their primary advisory is known", async () => {
  await using f = await fixture("trivy");
  await f.write(trivyReport());
  await f.json([...f.command, "--trivy-scan-root", ".", "--yes"]);
  const id = "CVE-2099-0001";
  const ghsa = "GHSA-2345-6789-cfgh";
  function grype(
    source_finding_id: string,
    advisory_ids: string[],
    source_data = {},
  ) {
    return {
      source_finding_id,
      evidence: {
        title: "Synthetic dependency",
        severity: "high" as const,
        advisory_ids,
        packages: [
          { name: "example" },
          { name: "other", fixed_versions: [" "] },
        ],
        source_data,
      },
    };
  }
  const match = { vulnerability: { id: ` ${id} ` } };
  const findings = [
    grype("omitted-primary", [ghsa], { match }),
    grype("ambiguous", [ghsa, id]),
    grype("conflict", [ghsa, id], { match, vulnerability: { id: ghsa } }),
    grype("reordered", [ghsa, id.toLowerCase()], { match }),
    grype("single-id", [id]),
    grype("direct", [ghsa, id], { vulnerability: { id: ghsa.toUpperCase() } }),
    grype("duplicates", [ghsa, ghsa.toUpperCase()]),
  ];
  const prepared = await prepareNormalizedLocalImport(
    { findings, read: findings.length, excluded: [] },
    { repository: f.repository, provider: "grype", sourceKey: "sample" },
    { environment: f.deps.environment },
  );
  await prepared.import();
  const { stdout } = await f.run(readback, 0, true);
  const [grouped, other] = stdout.split("Other imported findings");
  expect(grouped).toContain(`${id} · 3 package findings`);
  expect(grouped).toContain(`${ghsa} · 2 package findings`);
  expect(grouped).toContain("Source: trivy");
  expect(grouped).toContain(
    "Source to confirm: package-lock.json\n  Once confirmed: Generate a patch",
  );
  expect(grouped).toContain(
    "Package: other\n  Next: Identify the consuming repository and build input.\n  Once confirmed: Investigate exposure",
  );
  expect(grouped).toContain("Finding ID: reordered");
  expect(grouped).toContain("Finding ID: single-id");
  expect(other).toContain("Finding ID: omitted-primary");
  expect(other).toContain("Finding ID: ambiguous");
  expect(other).toContain("Finding ID: conflict");
  expect(other).not.toContain("Once confirmed:");
  const saved = await f.json(readback);
  expect(saved.findings).toHaveLength(findings.length + 1);
  expect(saved.findings).toContainEqual(
    expect.objectContaining({
      sourceFindingId: "reordered",
      evidence: expect.objectContaining({
        advisory_ids: [ghsa, id.toLowerCase()],
      }),
      assessment: { state: "not_assessed" },
    }),
  );
});

test("the terminal summarizes only known package fields while machine output preserves details", async () => {
  await using f = await fixture();
  const reference = "https://github.com/example/project/alerts/42";
  const fileUrl =
    "https://github.com/example/project/blob/test-fixture/src/app.ts";
  const pkg = { name: "example-package", vulnerable_version_range: "<2.0.0" };
  const complete = {
    ...pkg,
    installed_version: "1.5.0",
    fixed_versions: ["2.0.0", "2.1.0"],
  };
  const evidence = {
    title: "Dependency\nissue",
    severity: "high",
    advisory_ids: ["CVE-2099-0001"],
    url: reference,
    details: { kind: "sast", repository: { url }, file_url: reference },
    packages: [pkg],
    source_data: { vendorField: "raw details" },
  };
  await f.write([
    { source_finding_id: "42", evidence },
    {
      source_finding_id: "43",
      evidence: {
        ...evidence,
        packages: [complete],
        details: { kind: "sast", repository: { url }, file_url: fileUrl },
        locations: [{ path: "src/app.ts", line: 12 }],
      },
    },
  ]);
  expect(
    (await f.json([...f.command, "--source-repository-url", url, "--yes"]))
      .counts.created,
  ).toBe(2);
  const { stdout } = await f.run(readback, 0, true);
  expect(stdout).toContain("[high] Dependency issue");
  expect(stdout).toContain(
    "Source: wiz (tenant-example/findings)  Finding ID: 42\n  Package: example-package  Affected: <2.0.0\n  Reference: " +
      reference,
  );
  expect(stdout).not.toContain("File: " + reference);
  expect(stdout).toContain(
    "Package: example-package  Installed: 1.5.0  Affected: <2.0.0  Fixed: 2.0.0, 2.1.0",
  );
  expect(stdout).toContain("Location: src/app.ts:12");
  expect(stdout).toContain(`File: ${fileUrl}`);
  expect(stdout).not.toContain("vendorField");
  const json = await f.run([...readback, "--format=json"], 0, true);
  expect(JSON.parse(json.stdout).findings).toContainEqual(
    expect.objectContaining({
      sourceFindingId: "43",
      evidence: expect.objectContaining({
        packages: [expect.objectContaining(complete)],
        source_data: evidence.source_data,
      }),
    }),
  );
  expect((await f.run(readback)).stdout).toContain("vendorField");
});

test("imported readback labels the repository used for an empty query after an alias changes", async () => {
  await using f = await fixture();
  const other = join(f.root, "other");
  for (const repo of [f.repository, other])
    await mkdir(join(repo, "child"), { recursive: true });
  const entry = join(f.root, "entry");
  await mkdir(entry);
  const link = join(entry, "link");
  const replacement = join(entry, "replacement");
  const windows = process.platform === "win32";
  const pointTo = (repo: string, path: string) =>
    symlink(
      windows ? repo : join(repo, "child"),
      path,
      windows ? "junction" : "dir",
    );
  await pointTo(f.repository, link);
  await pointTo(other, replacement);
  const query = mock(runWorkbench);
  const cli = await expectCliExit(
    0,
    ["findings", "imported", windows ? link : `${link}${sep}..`, "--json"],
    {
      ...f.deps,
      readLocalExternalFindings: async (selection, settings) => {
        if (windows) await unlink(link);
        await rename(replacement, link);
        return readLocalExternalFindings(selection, {
          ...settings,
          runWorkbench: query,
        });
      },
    },
  );
  // Windows keeps the selected alias for display. Check the actual query too.
  expect(query).toHaveBeenCalledTimes(1);
  expect(query).toHaveBeenCalledWith(
    expect.anything(),
    ["read-external-findings"],
    JSON.stringify({ repository: other }),
  );
  expect(JSON.parse(cli.stdout)).toEqual({
    repository: windows ? link : other,
    findings: [],
  });
});

test.each([
  ["SIGINT", "json", 130],
  ["SIGTERM", "jsonl", 143],
] as const)(
  "local imports and reads forward %s without persisting a record",
  async (signal, format, exit) => {
    await using f = await fixture();
    await f.write([f.record]);
    const aborted: AbortSignal[] = [];
    function interrupt(settings?: { signal?: AbortSignal }) {
      aborted.push(settings!.signal!);
      f.signals.emit(signal);
    }
    f.deps.prepareLocalExternalImport = async (file, options, settings) => {
      expect(file).toBe(f.file);
      expect(options.repository).toBe(f.repository);
      expect(settings?.environment).toBe(f.deps.environment);
      interrupt(settings);
      return await prepareLocalExternalImport(file, options, settings);
    };
    await f.run([...f.command, "--yes", "--json"], exit);
    f.deps.readLocalExternalFindings = async (selection, settings) => {
      interrupt(settings);
      return await readLocalExternalFindings(selection, settings);
    };
    const read = await f.run(
      [...readback, "--format", format, "--full-output"],
      exit,
    );
    expect(JSON.parse(read.stdout)).toMatchObject({
      ok: false,
      error: { code: "FINDINGS_READ_FAILED", message: signal },
    });
    expect(read.stderr).toBe("");
    expect(aborted.map((s) => s.aborted)).toEqual([true, true]);
    expect(f.signals.listeners.get("SIGINT")?.size).toBe(0);
    expect(f.signals.listeners.get("SIGTERM")?.size).toBe(0);
    await f.requireNoState();
  },
);

test("an immediate interruption stops readback before resolving a missing component", async () => {
  await using f = await fixture();
  const read = mock(readLocalExternalFindings);
  f.deps.readLocalExternalFindings = read;
  f.deps.addSignalListener = (signal, listener) => {
    f.signals.add(signal, listener);
    if (signal === "SIGINT") listener();
  };
  const result = await f.json(
    ["findings", "imported", "missing/../repo", "--full-output"],
    130,
  );
  expect(result.error.message).toBe("SIGINT");
  expect(read).not.toHaveBeenCalled();
  expect(f.signals.listeners.get("SIGINT")?.size).toBe(0);
  expect(f.signals.listeners.get("SIGTERM")?.size).toBe(0);
});
