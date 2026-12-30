import assert from "node:assert/strict";
import { isRecord } from "../src/record.ts";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { test, type TestContext } from "node:test";
import {
  bundledMcpDefine,
  importPluginSource,
  importSource,
} from "./import-module.ts";
import {
  createWorkbenchFixture,
  writePrivateFile,
} from "./workbench-command-fixture.ts";

const {
  completionScan,
}: typeof import("../src/workbench/completion-binding.ts") =
  await importPluginSource("src/workbench/completion-binding.ts");
const { budgetDraft }: typeof import("../src/workbench/completion-budget.ts") =
  await importSource("src/workbench/completion-budget.ts", {
    define: bundledMcpDefine("helpers"),
  });
const {
  registerCliScan,
}: typeof import("../src/workbench/scan-registration.ts") =
  await importPluginSource("src/workbench/scan-registration.ts");

async function fixture(t: TestContext) {
  const {
    targetPath: repository,
    state,
    scanRoot,
    openDatabase,
  } = await createWorkbenchFixture(t);
  const scanDir = join(scanRoot, "output");
  await mkdir(scanDir, { recursive: true, mode: 0o700 });
  const recipe = {
    repository,
    mode: "deep",
    config: {},
    maxCostUsd: 1,
    target: { kind: "repository", paths: [] },
    excludePaths: ["examples"],
  };
  const registered = await registerCliScan(join(state, "workbench.sqlite3"), {
    repository,
    scanDir,
    registration: JSON.stringify({ recipe }),
  });
  assert.deepEqual(registered.contract.scope.requiredExcludePaths, [
    "examples",
  ]);
  assert.equal(registered.scopeFileCount, null);
  const db = openDatabase();
  const scan = completionScan(db, registered.scanId);
  const discovery = join(scanDir, "artifacts", "02_discovery");
  const ledger = join(discovery, "candidate_ledger.jsonl");
  await writePrivateFile(
    join(discovery, "in_scope_files.txt"),
    "./fixture.py\n",
  );
  const run = {
    status: "succeeded",
    terminal_reason: "saturated",
    manifest_path: join(discovery, "discovery.json"),
  };
  const measured = { estimatedUsd: 2 };
  const draft = (manifest?: Parameters<typeof budgetDraft>[4]) =>
    budgetDraft(scan, run, measured, "Budget warning.", manifest);
  return { scanDir, ledger, scan, run, measured, draft };
}

test("budget recovery requires a running Deep scan, excess cost, and finished discovery", async (t) => {
  const { scan, run, measured } = await fixture(t);
  const prepare = (
    fields: Partial<typeof scan> = {},
    discovery: Partial<NonNullable<Parameters<typeof budgetDraft>[1]>> = {},
    cost = measured,
  ) =>
    budgetDraft(
      { ...scan, ...fields },
      { ...run, ...discovery },
      cost,
      undefined,
      undefined,
    );
  assert.throws(() => prepare({ mode: "standard" }), /running CLI Deep Scan/);
  assert.throws(() => prepare({ status: "complete" }), /running CLI Deep Scan/);
  for (const estimatedUsd of [1, Number.NaN, Number.POSITIVE_INFINITY])
    assert.throws(() => prepare({}, {}, { estimatedUsd }), /not exceeded/);
  for (const incomplete of [
    { status: "running" },
    { terminal_reason: "failed" },
    { manifest_path: null },
  ])
    assert.throws(
      () => prepare({}, incomplete),
      /successfully completed Deep Scan discovery/,
    );
  assert.throws(
    () => prepare({}, { terminal_reason: Buffer.from("capped") }),
    /successfully completed Deep Scan discovery/,
  );
  assert.throws(
    () => prepare({ recipe_json: '{"private":"secret"' }),
    /^Error: The saved scan recipe is not valid JSON\.$/,
  );
  assert.throws(() => prepare(), /ledger is missing/);
});

test("lowering the limit cannot suppress a candidate via a duplicate disposition", async (t) => {
  const { scan, run, ledger } = await fixture(t);
  const recover = () =>
    budgetDraft(scan, run, { estimatedUsd: 0.55 }, undefined, undefined, 0.5);
  const row = JSON.stringify({
    candidate_id: "open",
    summary: "Unverified input",
    evidence: "Source line.",
    locations: [{ path: "fixture.py" }],
    validation: { disposition: "reportable" },
  });
  await writePrivateFile(ledger, row);
  const [, , coverage] = recover().documents;
  assert.ok(
    Array.isArray(coverage.surfaces) && Array.isArray(coverage.deferred),
  );
  assert.equal(coverage.surfaces[0].disposition, "needs_follow_up");
  assert.equal(coverage.deferred[0].candidateId, "open");

  await writePrivateFile(
    ledger,
    row.replace('"reportable"', '"reportable","disposition":"suppressed"'),
  );
  assert.throws(
    recover,
    /candidate_ledger.jsonl line 1: Duplicate JSON key "disposition"/,
  );
});

test("budget recovery respects current validation and preserves supporting paths", async (t) => {
  const { ledger, draft } = await fixture(t);
  const cases = [
    ["suppressed", "suppressed", null, "rejected"],
    ["ignored", "reportable", "ignore", "rejected"],
    ["inapplicable", "not_applicable", "ignore", "not_applicable"],
    ["pending-validation", "deferred", "ignore", "needs_follow_up"],
    ["pending-attack", "suppressed", "deferred", "rejected"],
    ["open-attack", "not_applicable", "deferred", "not_applicable"],
    ["still-pending", "reportable", "deferred", "needs_follow_up"],
    ["unpublished", "reportable", "reportable", "needs_follow_up"],
  ] as const;
  const rows = cases
    .map(([candidate_id, disposition, decision]) =>
      JSON.stringify({
        candidate_id,
        summary: "Unverified input",
        evidence: "Source line.",
        locations: [{ path: "shared/control.ts" }, { path: "fixture.py" }],
        validation: { disposition },
        ...(decision ? { attack_path: { decision } } : {}),
      }),
    )
    .join("\n");
  await writePrivateFile(ledger, rows.split("\n")[0] + '\n\n{"id":');
  assert.throws(draft, /candidate_ledger.jsonl line 3/);
  const inventory = join(ledger, "../in_scope_files.txt");
  await writeFile(inventory, Buffer.from([255]));
  assert.throws(draft, /in_scope_files.txt.*UTF-8/);
  await writeFile(inventory, "./fixture.py");
  await writePrivateFile(ledger, rows);
  const {
    documents: [, findings, coverage],
  } = draft();
  assert.deepEqual(findings.findings, []);
  assert.ok(
    Array.isArray(coverage.surfaces) && coverage.surfaces.every(isRecord),
  );
  assert.ok(
    Array.isArray(coverage.deferred) && coverage.deferred.every(isRecord),
  );
  assert.deepEqual(
    coverage.surfaces.map((row) => [row.id, row.disposition]),
    cases.map(([id, , , status]) => ["candidate-" + id, status]),
  );
  assert.deepEqual(
    coverage.deferred.map((row) => row.id),
    cases.filter((row) => row[3] === "needs_follow_up").map((row) => row[0]),
  );
  for (const item of coverage.deferred) {
    assert.deepEqual(item.paths, ["shared/control.ts", "fixture.py"]);
    assert.ok(typeof item.reason === "string");
    assert.match(
      item.reason,
      /cost limit: Unverified input. Evidence: Source line/,
    );
  }
  assert.equal(await readFile(ledger, "utf8"), rows);
});

test("budget recovery projects partial inline scope and rejects malformed review fields", async (t) => {
  const { ledger, draft, scanDir } = await fixture(t);
  await writePrivateFile(ledger, "");
  await writeFile(join(scanDir, "findings.json"), '{"findings":[]}');
  const scan = {
    scope: { excludePaths: ["examples"] },
    review: { excludedPaths: ["generated"] },
  };
  const [, , coverage] = draft({ scan }).documents;
  assert.equal(coverage.includePaths, undefined);
  assert.deepEqual(coverage.excludePaths, ["examples"]);
  assert.deepEqual(coverage.explicitExclusions, [
    { pattern: "generated", reason: "Excluded from review" },
  ]);
  for (const invalid of [
    { id: 42 },
    { mode: "__proto__" },
    { scope: "src" },
    { scope: { includePaths: "src" } },
    { review: { excludedPaths: [42] } },
    { reviewState: [] },
  ]) {
    assert.throws(
      () => draft({ scan: { ...scan, ...invalid } }),
      /Invalid inline review/,
    );
  }
});

test("budget recovery adds a trusted explanation only if no saved reason already covers it", async (t) => {
  const { ledger, draft, scanDir } = await fixture(t);
  await writePrivateFile(ledger, "");
  const reason =
    "Validation was deferred because the scan reached its cost limit";
  const marker = { id: "scan-cost-limit", reason: reason + "." };
  assert.deepEqual(draft().documents[2].deferred, [marker]);
  await writeFile(join(scanDir, "findings.json"), '{"findings":[]}');
  for (const suffix of [".", ": existing proof gap.", " unexpectedly."]) {
    const saved = {
      id: "existing-proof-gap",
      reason: reason + suffix,
      paths: ["fixture.py"],
    };
    const reviewState = {
      surfaces: [],
      deferred: [saved],
      explicitExclusions: [],
    };
    const [, , coverage] = draft({
      scan: { reviewState, scope: {} },
    }).documents;
    assert.deepEqual(
      coverage.deferred,
      suffix.startsWith(" ") ? [saved, marker] : [saved],
    );
  }
});
