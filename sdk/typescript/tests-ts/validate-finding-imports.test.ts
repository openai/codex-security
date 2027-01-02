import { afterEach, expect, mock, test } from "bun:test";
import { join } from "node:path";
import { main } from "../src/cli.js";
import { collectContinuumFinding } from "../src/continuum-collector.js";
import { normalizeContinuumFindings } from "../src/continuum-findings.js";
import { importGitHubCodeScanningAlerts } from "../src/github.js";
import { normalizeGitHubCodeScanningAlerts } from "../src/github-findings.js";
import { wireJson } from "../src/record.js";
import { dependencies, type OnCodex } from "./cli-fixtures.js";
import { initGitFixture } from "./git-fixture.js";
import { createCliTest } from "./support/cli-run.js";
import {
  continuumRepository,
  continuumSummary,
  continuumValidationArtifact,
  patchArtifact,
} from "./support/continuum-import-fixtures.js";
import {
  githubClient,
  importedAlert,
} from "./support/github-import-fixtures.js";
import { writeJson } from "./support/json.js";
import { useTestDirectory } from "./support/temporary-directories.js";

const temporaryDirectory = useTestDirectory(afterEach, "validate-import-");

async function validate(document: unknown, onCodex: OnCodex) {
  const repo = await temporaryDirectory();
  initGitFixture(repo, { "src/example.ts": "export const example = 1;\n" });
  const input = join(await temporaryDirectory(), "capture.json");
  await writeJson(input, document);
  const cli = createCliTest(main);
  const status = await cli.runCli(
    ["validate", input, "--json"],
    dependencies({ currentDirectory: repo, onCodex }),
  );
  return { status, stdout: cli.stdout.text(), stderr: cli.stderr.text() };
}

async function checkFindings(document: unknown, rows: unknown[]) {
  const investigate = mock<OnCodex>((_, output, _env, prompt) => {
    expect(prompt).toContain(JSON.stringify(rows));
    const assessments = rows.map((_, index) => ({
      index,
      verdict: "unknown",
      reason: "Missing caller.",
      questions: ["Who calls this code?"],
      coverage: ["Searched for callers."],
      evidence: [],
    }));
    output!.stdout.write(JSON.stringify({ assessments }));
    return 0;
  });
  const { status, stdout, stderr } = await validate(document, investigate);
  expect(status, stderr + stdout).toBe(0);
  expect(investigate).toHaveBeenCalledTimes(1);
  return JSON.parse(stdout).vulnerabilities;
}

test("rejects a truncated scan preview before investigation and accepts an explicit subset", async () => {
  const findings = [{ occurrenceId: "one", title: "Unchecked input" }];
  const scan = {
    scanId: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
    findings,
    findingCount: 2,
    findingsTruncated: true,
  };
  const show = createCliTest(main);
  const status = await show.runCli(
    ["scans", "show", scan.scanId, "--json"],
    dependencies({ onWorkbench: () => ({ scan }) }),
  );
  expect(status, show.stderr.text()).toBe(0);
  const investigate = mock(() => 1);
  const preview = await validate(JSON.parse(show.stdout.text()), investigate);
  expect(preview.status).toBe(2);
  expect(preview.stderr).toContain("findings.json");
  expect(investigate).not.toHaveBeenCalled();
  expect(await checkFindings(findings, findings)).toMatchObject([
    { id: "one" },
  ]);
});

test("preserves GitHub collector evidence and distinguishes the same alert on two refs", async () => {
  const alerts = [];
  for (const ref of ["refs/heads/main", "refs/heads/review"]) {
    const { repository, number, alert } = importedAlert(ref);
    alerts.push(
      ...(await importGitHubCodeScanningAlerts(
        { repository, alertNumbers: [number] },
        { createGitHub: async () => githubClient(() => Response.json(alert)) },
      )),
    );
  }
  const { findings } = normalizeGitHubCodeScanningAlerts(alerts, "local");
  expect(findings).toHaveLength(2);
  expect(await checkFindings(alerts, alerts)).toMatchObject(
    findings.map(({ source_finding_id, evidence }) => ({
      id: source_finding_id,
      title: evidence.title,
    })),
  );
});

test("keeps Continuum artifacts and the source ID in a capture or its normalized evidence", async () => {
  const finding = { ...continuumSummary(), createdIssueId: "issue1" };
  const patch = patchArtifact("patch1", "+checkedExample(input)\n");
  const artifacts = [
    { artifactId: patch.artifactId, artifactType: "PATCH", body: { patch } },
    continuumValidationArtifact(),
  ];
  const capture = await collectContinuumFinding(
    {
      environmentId: finding.environmentId,
      findingId: finding.findingId,
      repositoryName: "project",
      cwd: process.cwd(),
      sourceRoot: process.cwd(),
      environment: {},
    },
    async (args) => {
      switch (args[1]) {
        case "get-code-finding":
          return finding;
        case "list-code-issue-artifacts":
          return { items: artifacts };
        case "get-code-issue-artifact":
          return artifacts.find(({ artifactId }) => args.includes(artifactId))!;
        default:
          throw new Error(`Unexpected AWS operation: ${args[1]}`);
      }
    },
  );
  expect(capture).toMatchObject({
    finding,
    patches: [patch],
    evidenceArtifacts: [{ artifactId: "validation1" }],
  });
  const { findings } = normalizeContinuumFindings(
    capture,
    continuumRepository,
    "local",
  );
  const { evidence } = findings[0]!;
  expect(evidence.description).toBeNull();
  expect(await checkFindings({ findings }, findings)).toMatchObject([
    { id: finding.findingArn, title: finding.title },
  ]);
  for (const input of [finding, capture, evidence]) {
    expect(await checkFindings(input, [input])).toMatchObject([
      { id: finding.findingId, title: finding.title },
    ]);
  }
});

test("normalizes tracker IDs and blank fields only in the report", async () => {
  const score = wireJson.rawJSON("6.9000000000000001");
  const rows = [
    { id: 1, title: "Weak generator", description: null },
    { id: null, title: " ", summary: "", description: "Unescaped input" },
    { occurrenceId: "", findingId: 0, id: 2, title: null, summary: "Caller" },
    { id: " 01 ", title: " Padded " },
    { id: "local", title: "Score", source_finding_id: "ref", evidence: score },
  ];
  expect(await checkFindings(rows, rows)).toMatchObject([
    { id: "1", title: "Weak generator" },
    { id: "finding-2", title: "Unescaped input" },
    { id: "0", title: "Caller" },
    { id: "01", title: "Padded" },
    { id: "local", title: "Score" },
  ]);
});

test("rejects malformed fields, unsafe IDs and duplicate IDs before investigation", async () => {
  const row = (id?: unknown) => ({ id, title: "Unchecked input" });
  const investigate = mock(() => 1);
  for (const [input, error] of [
    [{ ...row(), summary: {} }, "Invalid finding"],
    [row(2 ** 53), "safe integer"],
    [row(wireJson.rawJSON("9007199254740990.75")), "safe integer"],
    [
      { ...importedAlert(), number: wireJson.rawJSON("12.0000000000000001") },
      "Invalid GitHub alert",
    ],
    [[row(1), row("1")], "Duplicate finding ID: 1"],
    [[row(), row("finding-1")], "Duplicate finding ID: finding-1"],
  ] as const) {
    const result = await validate(input, investigate);
    expect(result.status).toBe(2);
    expect(result.stderr).toContain(error);
  }
  expect(investigate).not.toHaveBeenCalled();
});
