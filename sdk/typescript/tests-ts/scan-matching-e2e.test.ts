import { createCliTest } from "./support/cli-run.js";
import { hash } from "node:crypto";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { expect, test } from "bun:test";
import { main } from "../src/cli.js";
import type { FindingsDocument, JsonObject } from "../src/index.js";
import {
  matchScanFindings,
  resolveMatchingBatch,
  saveMatchingBatch,
  type ScanMatchingPlan,
  type ScanComparisonInput,
  type ScanComparisonOptions,
  type ScanComparisonResult,
} from "../src/scan-comparison.js";
import { dependencies } from "./cli-fixtures.js";
import {
  copyRegisteredDraft,
  registerFixtureScans,
  completeFixtureScans,
} from "./support/workbench-fixtures.js";
import { confirmedGroup, findingPair } from "./support/finding-matches.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";
import { readJson, writeJson } from "./support/json.js";
import { workbenchCommand } from "./support/workbench-command.js";

type Occurrence = { occurrenceId: string };

function confirmed(
  before: Occurrence[],
  after: Occurrence,
  reason = "Same control",
): ScanComparisonResult {
  return {
    matches: [
      confirmedGroup(
        before.map((item) => item.occurrenceId),
        [after.occurrenceId],
        reason,
      ),
    ],
    uncertain: [],
  };
}

function related(before: Occurrence, after: Occurrence) {
  return [
    findingPair(before.occurrenceId, after.occurrenceId, "Separate controls"),
  ];
}

test(
  "matches sealed scan history end to end without merging related findings",
  matchHistory,
  process.platform === "win32" ? 180_000 : 90_000,
);

async function matchHistory() {
  await using directory = await scopedTemporaryDirectory(
    "codex-security-matching-",
  );
  const root = directory.path;
  const repository = join(root, "repository");
  const state = join(root, "state");
  await mkdir(join(repository, "src"), { recursive: true });
  await writeFile(
    join(repository, "src", "extract.py"),
    "# Synthetic fixture\n",
  );
  const environment = {
    PATH: process.env["PATH"],
    CODEX_SECURITY_STATE_DIR: state,
  };
  const workbench = workbenchCommand(environment);
  const artifacts: string[] = [];

  const controls = [["a"], ["b"], ["c", "d"], ["e"]];
  const scans = await registerFixtureScans(
    environment,
    controls.map(([name]) => ({
      target: repository,
      scanDir: join(root, `scan-${name}`),
    })),
  );
  for (const [index, { scanDir, scanId }] of scans.entries()) {
    await copyRegisteredDraft(scanDir, scanId);
    const findingsPath = join(scanDir, "findings.json");
    const document = await readJson<FindingsDocument>(findingsPath);
    const example = document.findings[0]!;
    document.findings = controls[index]!.map((name) => ({
      ...example,
      identity: { anchor: `synthetic-${name}` },
      title: `Synthetic control ${name}`,
      codeEvidence: [
        {
          id: `evidence-${name}`,
          label: "Synthetic evidence",
          path: "src/extract.py",
          startLine: 1,
          code: `SYNTHETIC_DETAIL_${name}`,
          explanation: "Fixture evidence only.",
        },
      ],
    }));
    await writeJson(findingsPath, document);
    await writeFile(join(scanDir, "report.md"), "# Synthetic scan\n");
    artifacts.push(
      ...["scan-manifest.json", "findings.json", "report.md"].map((name) =>
        join(scanDir, name),
      ),
    );
  }
  await completeFixtureScans(environment, scans);
  const scan = (index: number) =>
    readJson<FindingsDocument>(join(scans[index]!.scanDir, "findings.json"));
  const [first, second, third, fourth] = await Promise.all([
    scan(0),
    scan(1),
    scan(2),
    scan(3),
  ]);
  const a = first.findings[0]!;
  const b = second.findings[0]!;
  const c = third.findings[0]!;
  const d = third.findings[1]!;
  const e = fourth.findings[0]!;
  const digest = async () =>
    Promise.all(
      artifacts.map(async (path) => hash("sha256", await readFile(path))),
    );
  const originalArtifacts = await digest();
  const plan = (await workbench([
    "list-unmatched-scan-pairs",
    "--repository",
    repository,
  ])) as ScanMatchingPlan;
  const pending = resolveMatchingBatch(
    plan.batches.find((batch) => batch.afterScanId === second.scanId)!,
    plan.findingsByScanId,
  );
  const inline = [
    "save-scan-comparison",
    "--before-scan-id",
    first.scanId,
    "--after-scan-id",
    second.scanId,
    "--matches-json",
    JSON.stringify(confirmed([a], b, "Same control 🙂")),
  ];
  await expect(workbench([...inline, "--matches-json-stdin"])).rejects.toThrow(
    "not allowed with argument",
  );
  // A separate writer saves a match while both the single and batch plans are pending.
  for (const reverseExists of [false, true]) {
    if (reverseExists) {
      await workbench([
        "save-scan-comparison",
        "--before-scan-id",
        second.scanId,
        "--after-scan-id",
        first.scanId,
        "--matches-json",
        JSON.stringify({ matches: [], uncertain: [] }),
      ]);
    }
    const { stderr, runCli } = createCliTest(main);
    expect(
      await runCli(
        ["scans", "compare", first.scanId, second.scanId, "--json"],
        dependencies({
          currentDirectory: repository,
          environment,
          onWorkbench: workbench,
          async onMatch() {
            await workbench(inline);
            return { matches: [], uncertain: [] };
          },
        }),
      ),
    ).toBe(2);
    expect(stderr.text()).toContain(
      reverseExists ? "saved comparison changed" : "already saved",
    );
  }
  await expect(
    saveMatchingBatch(pending, { matches: [], uncertain: [] }, { workbench }),
  ).rejects.toThrow("already saved");

  const oversized = "x".repeat(128 * 1024) + "🙂";
  const replies = [
    [confirmed([b], e)],
    [confirmed([a], b)],
    [
      {
        matches: [],
        uncertain: [],
        request: {
          kind: "evidence",
          beforeOccurrenceIds: [b.occurrenceId],
          afterOccurrenceIds: [c.occurrenceId],
          offset: 0,
        },
      },
      { ...confirmed([b], c), related: related(b, d) },
    ],
    [{ ...confirmed([c], e, oversized), related: related(d, e) }],
    [confirmed([c, d], e, "Combined controls")],
  ];
  const threads: string[][] = [];
  const codex: ScanComparisonOptions["codex"] = {
    startThread(options) {
      expect(options).toMatchObject({
        model: "chosen",
        modelReasoningEffort: "high",
        workingDirectory: repository,
      });
      const responses = replies[threads.length];
      const prompts: string[] = [];
      threads.push(prompts);
      return {
        async run(prompt) {
          const response = responses?.[prompts.length];
          if (!response) throw new Error("Unexpected matching turn");
          prompts.push(prompt);
          return { finalResponse: JSON.stringify(response) };
        },
      };
    },
  };
  const cli = async (...args: string[]) => {
    const { stdout, stderr, runCli } = createCliTest(main);

    expect(
      await runCli(
        [...args, "--json"],
        dependencies({
          currentDirectory: repository,
          environment,
          onWorkbench: workbench,
          onMatch: (input, options) =>
            matchScanFindings(input, { ...options, codex }),
        }),
      ),
      stderr.text(),
    ).toBe(0);
    return JSON.parse(stdout.text()) as JsonObject;
  };

  const compare = () => cli("scans", "compare", first.scanId, third.scanId);
  const detail = async () => {
    const result = await workbench([
      "get-scan",
      "--scan-id",
      third.scanId,
      "--occurrence-id",
      d.occurrenceId,
    ]);
    const scan = result["scan"] as { findings: JsonObject[] };
    const finding = scan.findings.find(
      (row) => row["occurrenceId"] === d.occurrenceId,
    );
    expect(finding).toBeDefined();
    return finding!;
  };

  expect(
    await cli("scans", "compare", second.scanId, fourth.scanId, "--skip-model"),
  ).toMatchObject({
    beforeScanId: second.scanId,
    afterScanId: fourth.scanId,
    summary: { new: 1, not_observed: 1, persisting: 0 },
  });
  expect(threads).toHaveLength(0);
  const model = ["--model", "chosen", "--effort", "high"];
  expect(await cli("scans", "compare", second.scanId, ...model)).toMatchObject({
    beforeScanId: second.scanId,
    afterScanId: fourth.scanId,
    summary: { persisting: 1 },
  });
  // The links a→b and b→e answer an unsaved a→e comparison without a model turn.
  expect(
    await cli("scans", "match", first.scanId, fourth.scanId, "--all=false"),
  ).toMatchObject({
    summary: { persisting: 1 },
  });
  expect(threads).toHaveLength(1);

  expect(
    await cli("scans", "match", "--all=true", "--force", ...model),
  ).toMatchObject({
    scanCount: 4,
    matchedPairs: 6,
    findingMatches: 6,
    relatedPairs: 3,
    uncertainPairs: 0,
  });
  const catalogueSizes = threads.slice(1).map(([prompt]) => {
    expect(prompt).not.toContain("SYNTHETIC_DETAIL_");
    const catalogue = JSON.parse(prompt!.split("\n").at(-1)!) as {
      findings: ScanComparisonInput;
    };
    return catalogue.findings.before.length;
  });
  expect(catalogueSizes).toEqual([1, 1, 2]);
  // Asking for b's evidence retrieves both occurrences of its root cause.
  expect(threads[2]![1]!.match(/SYNTHETIC_DETAIL_\w+/gu)).toEqual([
    "SYNTHETIC_DETAIL_a",
    "SYNTHETIC_DETAIL_b",
    "SYNTHETIC_DETAIL_c",
  ]);
  expect(await compare()).toMatchObject({
    summary: { new: 1, persisting: 1, resolved: 0 },
    related: [
      {
        beforeOccurrenceId: a.occurrenceId,
        afterOccurrenceId: d.occurrenceId,
        beforeTitle: a.title,
        afterTitle: d.title,
      },
    ],
  });
  const findings = await cli("findings", "list");
  expect(findings["findings"]).toHaveLength(2);
  expect(findings["findings"]).toEqual(
    expect.arrayContaining([
      expect.objectContaining({ findingId: e.findingId, occurrenceCount: 4 }),
      expect.objectContaining({ findingId: d.findingId, occurrenceCount: 1 }),
    ]),
  );
  expect(await cli("findings", "show", a.occurrenceId)).toMatchObject({
    kind: "scan",
    finding: {
      occurrenceId: a.occurrenceId,
      scanId: first.scanId,
      title: a.title,
      occurrenceCount: 4,
    },
  });
  expect((await detail())["related"]).toContainEqual(
    expect.objectContaining({ occurrenceId: e.occurrenceId }),
  );
  expect(await cli("scans", "match", "--all")).toMatchObject({
    matchedPairs: 0,
    skippedPairs: 6,
  });
  expect(threads).toHaveLength(4);

  const saved = await cli("scans", "compare");
  expect(await cli("scans", "compare", "--skip-model")).toEqual(saved);
  expect(saved).toMatchObject({
    beforeScanId: third.scanId,
    afterScanId: fourth.scanId,
  });
  expect(saved).not.toHaveProperty("matchingInputs");
  expect(saved).not.toHaveProperty("matchingCached");
  expect(saved["findings"]).toContainEqual(
    expect.objectContaining({ matchReason: oversized }),
  );
  const combined = await cli(
    "scans",
    "compare",
    third.scanId,
    fourth.scanId,
    "--force",
    ...model,
  );
  expect((combined["findings"] as JsonObject[])[0]?.["matchReason"]).toBe(
    "Combined controls",
  );
  const linkedComparison = await compare();
  expect(linkedComparison).toMatchObject({
    summary: { new: 0, persisting: 1, resolved: 0, unknown: 0 },
    findings: [
      {
        beforeOccurrenceId: a.occurrenceId,
        afterOccurrenceIds: [c.occurrenceId, d.occurrenceId],
        matchReason: "Same control",
        status: "persisting",
      },
    ],
  });
  expect(linkedComparison["related"]).toBeUndefined();
  expect((await detail())["related"]).toBeUndefined();
  // Reject the entire write if a later projection names another scan's finding.
  const save = (previous: Occurrence) =>
    workbench(
      [
        "save-scan-comparison",
        "--before-scan-id",
        first.scanId,
        "--after-scan-id",
        third.scanId,
        "--matches-json-stdin",
      ],
      JSON.stringify({
        comparisons: {
          [first.scanId]: confirmed([a], c, "Revised control"),
          [second.scanId]: confirmed([previous], c),
        },
      }),
    );
  await expect(save(a)).rejects.toThrow("distinct scan findings");
  expect(await compare()).toEqual(linkedComparison);
  for (let attempt = 0; attempt < 2; attempt++) {
    expect(await save(b)).toEqual({ saved: 2 });
    expect((await compare())["findings"]).toContainEqual(
      expect.objectContaining({ matchReason: "Revised control" }),
    );
  }
  expect(await digest()).toEqual(originalArtifacts);
}
