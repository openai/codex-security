import { execFileSync } from "node:child_process";
import assert from "node:assert/strict";
import { promises as fs } from "node:fs";
import {
  cp,
  link,
  mkdir,
  readdir,
  readFile,
  rm,
  symlink,
  writeFile,
} from "node:fs/promises";
import { join } from "node:path";
import { test, type TestContext } from "node:test";
import type { Finding } from "../src/models.js";
import type { CompletionBinding } from "../src/scan-finalization.js";
import {
  importPluginSource,
  importSource,
  syncBuiltinMocks,
} from "./import-module.ts";
import { apiSurface, finding, scanId } from "./scan-draft-fixture.ts";
import { readJson, writeJson } from "./support/json.ts";
import { testDirectories } from "./support/temporary-directories.ts";
import { helpersPath, runHelper } from "./support/commands.ts";
import { pluginRoot } from "./workbench-command-fixture.ts";

const {
  checkpointReviewState,
  prepareScanFinalization,
  writePreparedScanFinalization,
} = await importPluginSource("src/scan-finalization.ts");
const { readThreatModelExport } = await importSource("src/sealed-contract.ts");
const linux = { skip: process.platform !== "linux" };
const receipt = "artifacts/receipt.txt";

test("checkpoint projection accepts partial reviews and rejects malformed surface rows", () => {
  const defaults = { surfaces: [], deferred: [], explicitExclusions: [] };
  assert.deepEqual(checkpointReviewState({}), defaults);
  assert.deepEqual(checkpointReviewState({ surfaces: null }), defaults);
  const review = {
    surfaces: [
      { id: "surface", riskArea: "internal", label: "Partial review" },
    ],
    openQuestions: ["Where?"],
  };
  assert.deepEqual(checkpointReviewState(review), {
    ...defaults,
    surfaces: [{ id: "surface", label: "Partial review" }],
    openQuestions: review.openQuestions,
  });
  assert.equal(review.surfaces[0].riskArea, "internal");
  for (const surfaces of ["bad", {}, [null], ["bad"], [1], [[]]])
    assert.throws(
      () => checkpointReviewState({ surfaces }),
      /coverage.surfaces: expected an array of objects/,
    );
});

async function fixture(t: TestContext, separate = false) {
  const temporary = testDirectories(t);
  const root = await temporary.create("seal-");
  const directory = join(root, "native");
  await mkdir(join(directory, "artifacts"), { recursive: true });
  const reviewState = {
    surfaces: [apiSurface("reported", [receipt])],
    explicitExclusions: [{ pattern: "docs/", reason: "Reference only" }],
    deferred: [{ id: "db", reason: "Review tests", paths: ["tests/db"] }],
    openQuestions: [
      " Where? ",
      "",
      { question: " Test? ", followUpPrompt: " " },
    ],
  };
  const scope = { includePaths: ["."], excludePaths: [] };
  const scan = {
    id: scanId,
    target: {
      kind: "git_revision",
      revision: "a".repeat(40),
      targetId: "example",
      displayName: "café/repo",
    },
    producer: { name: "codex-security-plugin", version: "1.0" },
    startedAt: "2026-05-31T18:00:00Z",
    completedAt: "2026-05-31T18:09:00Z",
    scope,
    mode: "repository",
    threatModel: { summary: "Protect café ☃", assets: ["Queue"] },
    ...(separate ? { coverageRef: "coverage.json" } : { reviewState }),
  };
  const findings = {
    scanId,
    findings: [finding("in", "src/app.js"), finding("out", "outside.js")],
  };
  await writeJson(join(directory, "scan-manifest.json"), { scan });
  await writeFile(
    join(directory, "findings.json"),
    JSON.stringify(findings).replace('"startLine":1', '"startLine":1.0'),
  );
  if (separate)
    await writeJson(join(directory, "coverage.json"), {
      scanId,
      mode: scan.mode,
      inventoryStrategy: "repository",
      ...scope,
      ...reviewState,
    });
  await writeFile(join(directory, receipt), "Verified");
  await writeFile(join(directory, "report.html"), "Obsolete");
  return { root, directory };
}

async function snapshot(path: string) {
  const entries = await readdir(path, { recursive: true, withFileTypes: true });
  const files = new Map<string, string>();
  for (const e of entries)
    if (e.isFile()) {
      const name = join(e.parentPath, e.name);
      files.set(name.slice(path.length + 1), await readFile(name, "utf8"));
    }
  return files;
}

test("an existing coverage gap warns once without a duplicate limitation", async (t) => {
  const { directory } = await fixture(t);
  const path = join(directory, "scan-manifest.json");
  const manifest = await readJson(path);
  const gap = "Changes inside submodules were not reviewed: vendor/lib.";
  const notes = ["Other limitation", gap];
  manifest.scan.scope.limitations = notes;
  await writeJson(path, manifest);
  const result = await prepareScanFinalization(directory, { coverageGap: gap });
  assert.deepEqual(result.warnings, [gap]);
  assert.deepEqual(result.manifest.scan.scope.limitations, notes);
});

test("inline review defaults only an omitted scan mode", async (t) => {
  const { directory } = await fixture(t);
  const path = join(directory, "scan-manifest.json");
  const manifest = await readJson(path);
  delete manifest.scan.mode;
  await writeJson(path, manifest);
  const prepared = await prepareScanFinalization(directory);
  assert.equal(prepared?.manifest.scan.mode, "repository");

  manifest.scan.mode = null;
  await writeJson(path, manifest);
  await assert.rejects(prepareScanFinalization(directory), /mode/);
});

for (const separate of [false, true]) {
  test(
    "finalize and replay " +
      (separate ? "legacy coverage" : "inline review") +
      " match the packaged CLI",
    linux,
    async (t) => {
      const { root, directory } = await fixture(t, separate);
      const cli = join(root, "cli");
      await cp(directory, cli, { recursive: true });
      if (separate)
        await link(
          join(directory, "scan-manifest.json"),
          join(directory, "report.md"),
        );
      async function finalize(sealed: boolean) {
        const prepared = await prepareScanFinalization(directory);
        assert.equal(prepared?.wasSealed, sealed);
        await writePreparedScanFinalization(prepared);
        if (!sealed) {
          const summary = { excludedPaths: ["docs/"], deferredCount: 1 };
          if (!separate)
            assert.deepEqual(prepared.manifest.scan.review, summary);
          const { contract } = await prepared.readSealed(directory, {});
          assert.deepEqual(
            contract.review,
            separate ? summary : { excludedPaths: ["docs/"] },
          );
        }
        execFileSync(
          process.execPath,
          [helpersPath, "finalize-scan-contract", "--scan-dir", cli],
          {
            env: { ...process.env, PATH: "" },
          },
        );
        const files = await snapshot(cli);
        assert.deepEqual(await snapshot(directory), files);
        return files;
      }
      const files = await finalize(false);
      assert.ok(files.has("report.md"));
      assert.ok(files.has("threatmodel.md"));
      assert.ok(files.has("exports/results.sarif"));
      await runHelper("validate-scan-contract", "--scan-dir", cli);
      assert.deepEqual(await finalize(true), files);
    },
  );
}

test("each finalization loads its own installed schemas once, including SARIF and replay", async (t) => {
  const { directory } = await fixture(t);
  const reads = t.mock.method(fs, "readFile");
  syncBuiltinMocks(t);
  for (const sealed of [false, true]) {
    reads.mock.resetCalls();
    const prepared = await prepareScanFinalization(directory);
    assert.equal(prepared.wasSealed, sealed);
    await writePreparedScanFinalization(prepared);
    const sarif = await readFile(
      join(directory, "exports/results.sarif"),
      "utf8",
    );
    assert.equal(JSON.parse(sarif).runs[0].results.length, 2);
    const schemas = reads.mock.calls
      .map(({ arguments: [path] }) => String(path))
      .filter((path) => path.endsWith(".schema.json"));
    assert.deepEqual(
      schemas.sort(),
      ["coverage", "findings", "scan-manifest"].map((name) =>
        join(pluginRoot, "schemas", name + ".schema.json"),
      ),
    );
  }
});

test("automatic export rechecks an explicit schema directory", async (t) => {
  const { root, directory } = await fixture(t);
  const schemaDirectory = join(root, "schemas");
  await cp(join(pluginRoot, "schemas"), schemaDirectory, { recursive: true });
  const prepared = await prepareScanFinalization(directory, {
    schemaDirectory,
  });
  await rm(join(schemaDirectory, "findings.schema.json"));
  const warnings = t.mock.method(console, "error", () => {});
  await writePreparedScanFinalization(prepared);
  assert.match(
    String(warnings.mock.calls[0].arguments[0]),
    /automatic SARIF export failed: .*findings\.schema\.json/,
  );
  await assert.rejects(readFile(join(directory, "exports/results.sarif")), {
    code: "ENOENT",
  });
  const replay = await prepareScanFinalization(directory);
  assert.equal(replay.wasSealed, true);
  await writePreparedScanFinalization(replay);
  assert.ok((await readFile(join(directory, "exports/results.sarif"))).length);
});

test(
  "scoping, changed receipts, and symlinked outputs fail safely",
  linux,
  async (t) => {
    const { directory, root } = await fixture(t);
    const before = await snapshot(directory);
    const prepared = await prepareScanFinalization(directory, {
      findingScope: { includePaths: ["src"] },
    });
    assert.equal(prepared.findings.findings.length, 1);
    const file = await prepareScanFinalization(directory, {
      findingScope: { includePaths: ["src/"], filePaths: ["./src"] },
    });
    assert.deepEqual(file.findings.findings, []);
    assert.deepEqual(await snapshot(directory), before);
    await writeFile(join(directory, receipt), "changed");
    await assert.rejects(writePreparedScanFinalization(prepared));
    before.set(receipt, "changed");
    assert.deepEqual(await snapshot(directory), before);
    await symlink(join(root, "outside"), join(directory, "report.md"));
    await assert.rejects(prepareScanFinalization(directory), /non-symlink/);
    await rm(join(directory, "report.md"));
    assert.deepEqual(await snapshot(directory), before);
  },
);

test(
  "workbench binding owns target coordinates and scoped writeup warnings",
  linux,
  async (t) => {
    const { directory } = await fixture(t);
    const binding = {
      scanId,
      status: "completed",
      coverageMode: "scoped_path",
      producer: { name: "codex-security-plugin", version: "2.0" },
      startedAt: "2026-06-01T18:00:00Z",
      completedAt: "2026-06-01T18:09:00Z",
      allowedTargetKinds: ["git_revision"],
      target: {
        targetId: "bound",
        displayName: "Bound",
        revision: "b".repeat(40),
      },
      scope: { includePaths: ["src"], excludePaths: ["src/deps"] },
    } satisfies CompletionBinding;
    {
      const path = join(directory, "findings.json");
      const rows = ["outside.js/child", "src/app.js", "src/deps/v.js"].map(
        (name, i) => ({
          ...finding("issue" + i, name),
          writeup: { reportPath: "findings/issue" + i + "/issue" + i + ".md" },
        }),
      );
      // The same location must satisfy both inclusion and exclusion.
      rows[1].locations.unshift(...rows[2].locations);
      rows[2].locations.push(...rows[0].locations);
      await writeJson(path, { findings: rows });
    }
    const options = {
      completionBinding: binding,
      expectedCoverageMode: binding.coverageMode,
      findingScope: { includePaths: ["src"] },
    };
    await assert.rejects(
      prepareScanFinalization(directory, options),
      /findings\[0\]\.writeup\.reportPath/u,
    );
    const prepared = await prepareScanFinalization(directory, {
      ...options,
      allowMissingWriteups: true,
    });
    assert.equal(prepared.findings.findings.length, 1);
    assert.equal(prepared.warnings.length, 1);
    const diff = await prepareScanFinalization(directory, {
      ...options,
      findingScope: new Set(["outside.js", "src/app.js", "src/deps/v.js"]),
      allowMissingWriteups: true,
    });
    assert.deepEqual(diff.findings, prepared.findings);
    await writePreparedScanFinalization(prepared);
    const files = await snapshot(directory);
    const saved = JSON.parse(files.get("scan-manifest.json")!).scan;
    assert.equal(saved.target.targetId, binding.target.targetId);
    assert.equal(saved.target.revision, binding.target.revision);
    assert.deepEqual(saved.scope, binding.scope);
    assert.deepEqual(
      JSON.parse(files.get("findings.json")!).findings.map((finding: Finding) =>
        finding.locations.map(({ path }) => path),
      ),
      [["src/deps/v.js", "src/app.js"]],
    );
    await runHelper("validate-scan-contract", "--scan-dir", directory);
  },
);

const sourceEvidence = {
  id: "source",
  label: "Source",
  path: "src/request.ts",
  startLine: 10,
  code: "read_request()",
  explanation: "Caller input",
};
const stopped = {
  recoverUnsealed: true,
  completionBinding: {
    scanId,
    status: "interrupted",
    coverageMode: "repository",
    producer: { name: "codex-security-plugin", version: "2.0" },
    startedAt: "2026-06-01T18:00:00Z",
    completedAt: "2026-06-01T18:09:00Z",
    allowedTargetKinds: ["git_revision"],
    target: {
      targetId: "bound",
      displayName: "Bound",
      revision: "b".repeat(40),
    },
    scope: { includePaths: ["."], excludePaths: [] },
  } satisfies CompletionBinding,
};

async function draftFindings(directory: string, rows: unknown[]) {
  await writeJson(join(directory, "findings.json"), { scanId, findings: rows });
}

test("fresh drafts derive stable identities and reject malformed required fields before publication", async (t) => {
  const { directory } = await fixture(t);
  const row = finding("issue", "old.ts");
  await draftFindings(directory, [
    {
      ...row,
      findingId: "forged",
      occurrenceId: "forged",
      fingerprints: { algorithm: "old", primary: "forged" },
    },
  ]);
  const first = (await prepareScanFinalization(directory)).findings.findings[0];
  assert.match(first.findingId, /^csf_[a-f0-9]{24}$/);
  assert.match(first.occurrenceId, /^occ_[a-f0-9]{24}$/);
  assert.equal(first.fingerprints.algorithm, "codex-security/v1");
  const renamed = finding("issue", "renamed.ts");
  await draftFindings(directory, [
    renamed,
    { ...renamed, identity: { ...renamed.identity, instance: "sibling" } },
  ]);
  const [same, sibling] = (await prepareScanFinalization(directory)).findings
    .findings;
  assert.equal(same.findingId, first.findingId);
  assert.deepEqual(same.fingerprints, first.fingerprints);
  assert.notEqual(sibling.fingerprints.primary, first.fingerprints.primary);
  for (const invalid of [
    { ruleId: "not a slug" },
    { identity: {} },
    { summary: "" },
    { codeEvidence: [{ ...sourceEvidence, path: "../escape" }] },
    { rootCause: { summary: "Uses input", evidenceRefs: ["unknown"] } },
  ]) {
    await draftFindings(directory, [{ ...row, ...invalid }]);
    const before = await snapshot(directory);
    await assert.rejects(
      prepareScanFinalization(directory, { recoverUnsealed: true }),
    );
    assert.deepEqual(await snapshot(directory), before);
  }
});

test("draft repair errors identify the original finding and nested location", async (t) => {
  const { directory } = await fixture(t);
  const first = finding("first", "src/first.ts");
  const second = finding("second", "src/second.ts");
  for (const [invalid, message] of [
    [null, /findings\[1\]: expected an object/],
    [first, /findings\[1\]: Duplicate occurrence identity/],
    [{ ...second, identity: undefined }, /findings\[1\]\.identity/],
    [
      { ...second, remediation: undefined },
      /"path":\s*\[\s*1,\s*"remediation"\s*\]/,
    ],
    [
      {
        ...second,
        locations: [{ ...second.locations[0], startLine: "invalid" }],
      },
      /"path":\s*\[\s*1,\s*"locations",\s*0,\s*"startLine"\s*\]/,
    ],
    [
      {
        ...second,
        locations: [{ ...second.locations[0], startLine: 3, endLine: 2 }],
      },
      /findings\[1\]\.locations\[0\]\.endLine/,
    ],
  ] as const) {
    await draftFindings(directory, [first, invalid]);
    await assert.rejects(prepareScanFinalization(directory), {
      name: "RecoverableContractError",
      message,
    });
  }
});

test("stopped scans normalize recoverable fields, drop invalid rows and record deferred work", async (t) => {
  const { directory } = await fixture(t);
  const row = finding("example", "src/request.ts");
  await draftFindings(directory, [
    {
      ...row,
      ruleId: " Unsafe Request ",
      taxonomy: { category: "injection" },
      severity: { ...row.severity, changeConditions: [" First. ", "Second."] },
      codeEvidence: "not evidence",
      remediationTests: [{ test: "invalid" }],
      preventiveControls: "invalid",
      writeup: { reportPath: "missing.md" },
    },
    { ...row, taxonomy: { category: "injection", cwe: "CWE-22" } },
    { ...row, identity: undefined },
    { ...row, confidence: { level: "high" } },
  ]);
  const schemaDirectory = join(directory, "missing-schemas");
  await assert.rejects(
    prepareScanFinalization(directory, { ...stopped, schemaDirectory }),
    { code: "ENOENT", path: join(schemaDirectory, "findings.schema.json") },
  );
  const prepared = await prepareScanFinalization(directory, stopped);
  assert.equal(prepared.findings.findings.length, 1);
  const retained = prepared.findings.findings[0];
  assert.deepEqual(retained.taxonomy.cwe, []);
  assert.equal(retained.ruleId, "unsafe-request");
  assert.equal(retained.severity.changeConditions, "First. Second.");
  for (const field of [
    "codeEvidence",
    "remediationTests",
    "preventiveControls",
    "writeup",
  ]) {
    assert.equal(field in retained, false);
    assert.match(
      prepared.warnings.join("\n"),
      new RegExp("Skipped malformed " + field),
    );
  }
  assert.equal(prepared.coverage.surfaces[0].disposition, "needs_follow_up");
  assert.equal(
    prepared.coverage.deferred.filter(({ id }: { id: string }) =>
      id.startsWith("discarded-finding-"),
    ).length,
    3,
  );
  await writePreparedScanFinalization(prepared);
  assert.equal((await readJson(directory, "findings.json")).findings.length, 1);
});

test("stopped scans keep findings whose anchors are written in other scripts", async (t) => {
  const { directory } = await fixture(t);
  const anchors = [
    "Café Owner Check",
    "订单导出缺少所有者检查",
    "用户搜索缺少所有者检查",
    "sql-注入-订单导出",
    "sql-注入-用户搜索",
    "Экспорт не проверяет владельца",
  ];
  await draftFindings(
    directory,
    anchors.map((anchor, index) => ({
      ...finding(`example-${index}`, `src/file-${index}.ts`),
      ruleId: "Café订单".normalize(index % 2 ? "NFC" : "NFD"),
      identity: { anchor, instance: "src/订单" },
    })),
  );
  const prepared = await prepareScanFinalization(directory, stopped);
  const recovered = prepared.findings.findings;
  assert.equal(recovered.length, anchors.length, prepared.warnings.join("\n"));
  const ids = new Set(recovered.map((row: Finding) => row.identity.anchor));
  assert.equal(ids.size, anchors.length);
  assert.ok(ids.has("caf-owner-check")); // Preserve legacy Latin slugs.
  for (const row of recovered) {
    assert.equal(row.ruleId, "cafe-e5f666a9cc63217a");
    assert.equal(row.identity.instance, "src/-cef9d425fc9f25c4");
  }
});

test("stopped scans retain valid evidence and remove ambiguous or unsafe references", async (t) => {
  const { directory } = await fixture(t);
  const legacy = { id: "legacy", code: "read_legacy()" };
  const duplicate = { ...sourceEvidence, id: "ambiguous" };
  const refs = ["malformed", "outside", "legacy", {}, "ambiguous", "source"];
  await draftFindings(directory, [
    {
      ...finding("example", "src/request.ts"),
      codeEvidence: [
        sourceEvidence,
        { id: "legacy" },
        { ...sourceEvidence, id: "malformed", path: 42 },
        { ...sourceEvidence, id: "outside", path: "../escape" },
        duplicate,
        { ...duplicate, startLine: 99 },
      ],
      code_evidence: [legacy],
      rootCause: { summary: "Source review.", evidenceRefs: refs },
      validation: { evidence_refs: refs },
      attackPath: { dataFlow: { evidenceRefs: refs } },
    },
  ]);
  const prepared = await prepareScanFinalization(directory, stopped);
  assert.equal(
    prepared.findings.findings.length,
    1,
    prepared.warnings.join("\n"),
  );
  const row = prepared.findings.findings[0];
  assert.deepEqual(row.codeEvidence, [sourceEvidence]);
  assert.deepEqual(row.code_evidence, [legacy]);
  for (const retained of [
    row.rootCause.evidenceRefs,
    row.validation.evidence_refs,
    row.attackPath.dataFlow.evidenceRefs,
  ])
    assert.deepEqual(retained, ["legacy", "source"]);
});

test("stopped scans prefer stronger duplicates without losing the original observation or order", async (t) => {
  const { directory } = await fixture(t);
  const first = finding("example", "src/request.ts");
  for (const richer of [
    { codeEvidence: [sourceEvidence] },
    { code_evidence: [{ id: "legacy", code: "read()", path: null }] },
    {
      rootCause: {
        summary: "Source review.",
        codeEvidence: [{ id: "embedded", code: "read()" }],
      },
    },
    { rootCause: { summary: "Legacy review.", code: "read()" } },
  ]) {
    await draftFindings(directory, [
      first,
      finding("other", "src/other.ts"),
      { ...first, ...richer, summary: "Richer evidence" },
    ]);
    const prepared = await prepareScanFinalization(directory, stopped);
    assert.equal(
      prepared.findings.findings.length,
      2,
      prepared.warnings.join("\n"),
    );
    const [winner, second] = prepared.findings.findings;
    assert.equal(
      winner.summary,
      "Richer evidence",
      prepared.warnings.join("\n"),
    );
    assert.equal(winner.provenance.previousFindings[0].summary, first.summary);
    assert.equal(second.identity.anchor, "other");
    assert.ok(
      prepared.warnings.includes(
        "Recovered finding 3: retained stronger duplicate logical finding.",
      ),
    );
  }
});

test("recovered legacy reviews assign stable IDs to unnamed pending work", async (t) => {
  const { directory } = await fixture(t, true);
  const path = join(directory, "coverage.json");
  const coverage = await readJson(path);
  const pending = { reason: "Discovery timed out." };
  coverage.deferred = [pending];
  await writeJson(path, coverage);
  const recover = async () =>
    (await prepareScanFinalization(directory, stopped)).coverage.deferred;
  const [row] = await recover();
  assert.match(row.id, /^deferred-[0-9a-f]{16}$/u);
  assert.deepEqual(await recover(), [{ ...pending, id: row.id }]);
  coverage.deferred.push({ id: row.id, reason: "An existing task." });
  await writeJson(path, coverage);
  assert.deepEqual(await recover(), [
    { ...pending, id: row.id + "-2" },
    coverage.deferred[1],
  ]);
});

test("stopped scans drop unsafe deferred paths and preserve the remaining review", async (t) => {
  const { directory } = await fixture(t, true);
  const path = join(directory, "coverage.json");
  const coverage = await readJson(path);
  const valid = { id: "review", reason: "Review is incomplete", paths: ["."] };
  const [validSurface] = coverage.surfaces;
  coverage.surfaces.push(
    { ...validSurface, id: "array", disposition: ["reported"] },
    { ...validSurface, id: "object", disposition: { toString: 0 } },
  );
  coverage.deferred = [
    { id: "invalid", reason: "Invalid", paths: ["../escape"] },
    valid,
  ];
  await writeJson(path, coverage);
  const prepared = await prepareScanFinalization(directory, stopped);
  assert.deepEqual(
    prepared.coverage.surfaces.map(
      (row: { disposition: string }) => row.disposition,
    ),
    ["reported", "needs_follow_up", "needs_follow_up"],
  );
  assert.deepEqual(prepared.coverage.deferred, [valid]);
  assert.match(prepared.warnings.join("\n"), /deferred coverage item/);
});

test("the standalone finalizer exits with status 2 for rejected drafts", async (t) => {
  const { directory } = await fixture(t);
  const file = join(directory, "findings.json");
  const draft = await readJson(file);
  draft.findings[0].locations[0].startLine = 3;
  for (const [contents, diagnostic] of [
    [JSON.stringify(draft), /endLine must not precede startLine/],
    ["{", /JSON/],
  ] as const) {
    await writeFile(file, contents);
    const before = await snapshot(directory);
    await assert.rejects(
      runHelper("finalize-scan-contract", "--scan-dir", directory),
      { code: 2, stdout: "", stderr: diagnostic },
    );
    assert.deepEqual(await snapshot(directory), before);
  }
});

test("packaged exports validate the seal, respect custom schemas and preserve existing files", async (t) => {
  const { root, directory } = await fixture(t);
  const run = (...args: string[]) =>
    runHelper("finalize-scan-contract", "--scan-dir", directory, ...args);
  const draft = await snapshot(directory);
  for (const flag of [
    "--export-format=",
    "--export-output=",
    "--sarif-output=",
    "--avit-template=",
  ]) {
    await assert.rejects(run(flag));
    assert.deepEqual(await snapshot(directory), draft);
  }
  await assert.rejects(run("--export-format", "json"));
  await run();
  const sealed = await snapshot(directory);
  const json = await run("--export-format", "json");
  assert.equal(json.stdout, sealed.get("findings.json"));
  const csv = await run("--export-format", "csv");
  assert.match(csv.stdout, /src\/app\.js/);
  const html = await run("--export-format", "html");
  assert.match(html.stdout, /Deferred review items: 1/);
  assert.match(html.stderr, /Deferred review items: 1/);
  assert.match(html.stdout, /omits details of deferred review/);
  const sarif = await run("--sarif-only");
  assert.equal(JSON.parse(sarif.stdout).runs[0].results.length, 2);
  const output = join(root, "external.sarif");
  await run("--sarif-only", "--sarif-output", output);
  assert.equal(await readFile(output, "utf8"), sarif.stdout);
  await assert.rejects(
    run("--sarif-only", "--export-format", "csv"),
    /cannot be combined/,
  );
  const save = (path: string) =>
    run("--export-format", "csv", "--export-output", path);
  await assert.rejects(
    run("--export-format", "csv", "--export-output", output, "--no-clobber"),
  );
  assert.equal(await readFile(output, "utf8"), sarif.stdout);
  await assert.rejects(save(join(directory, "findings.json")));
  await assert.rejects(
    run("--export-format", "json", "--schema-dir", join(root, "missing")),
  );
  const target = join(root, "threat.md");
  const info = await run(
    "--export-artifact",
    "threat-model",
    "--export-output",
    target,
    "--export-metadata",
  );
  assert.equal(JSON.parse(info.stdout).path, target);
  assert.ok(info.stdout.includes("Protect caf\\u00e9 \\u2603"));
  assert.ok(info.stdout.endsWith("\n"));
  assert.match(await readFile(target, "utf8"), /Protect café/);
  assert.deepEqual(await snapshot(directory), sealed);
  await writeFile(join(directory, "findings.json"), json.stdout + " ");
  await assert.rejects(
    run("--export-format", "json"),
    /sealed artifact changed/,
  );
});

test(
  "writeup recovery skips only missing files and rejects unsafe paths or file types",
  linux,
  async (t) => {
    const { directory, root } = await fixture(t);
    const relative = "findings/issue/issue.md";
    const parent = join(directory, "findings/issue");
    const report = join(directory, relative);
    const outside = join(root, "outside.md");
    await writeFile(outside, "# Outside");
    const save = (reportPath: string) =>
      draftFindings(directory, [
        { ...finding("issue", "src/app.ts"), writeup: { reportPath } },
      ]);
    const prepare = () =>
      prepareScanFinalization(directory, {
        allowMissingWriteups: true,
      });
    await save("../outside.md");
    await assert.rejects(prepare());
    await save(relative);
    const recovered = await prepare();
    assert.equal("writeup" in recovered.findings.findings[0], false);
    assert.match(
      recovered.warnings[0],
      /Skipped missing writeup for finding 1/,
    );
    const bytes = await readFile(join(directory, "findings.json"));
    await mkdir(parent, { recursive: true });
    for (const dest of [outside, join(root, "missing.md")]) {
      await symlink(dest, report);
      await assert.rejects(prepare(), /symlink/);
      await rm(report);
    }
    await mkdir(report);
    await assert.rejects(prepare(), /regular/);
    await rm(parent, { recursive: true });
    await symlink(root, parent, "dir");
    await assert.rejects(prepare(), /directory|symlink/);
    assert.deepEqual(await readFile(join(directory, "findings.json")), bytes);
    assert.equal(await readFile(outside, "utf8"), "# Outside");
  },
);

test("shared writeup warnings identify the JSON row before report sorting", async (t) => {
  const { directory } = await fixture(t);
  const reportPath = "findings/paths/paths.md";
  await mkdir(join(directory, "findings/paths"), { recursive: true });
  await writeFile(join(directory, reportPath), "# Both paths");
  const rows = ["informational", "low", "high"].map((level) => ({
    ...finding(level, `src/${level}.ts`),
    severity: { level },
    writeup: { reportPath },
  }));
  await draftFindings(directory, rows);
  await assert.rejects(prepareScanFinalization(directory), /duplicate writeup/);
  const { findings, warnings, reportMarkdownBytes } =
    await prepareScanFinalization(directory, { allowMissingWriteups: true });
  assert.deepEqual(
    findings.findings.map((row: Finding) => row.writeup?.reportPath),
    [reportPath, reportPath, undefined],
  );
  assert.deepEqual(warnings, [
    `Skipped repeated writeup for findings[2] in findings.json: ${reportPath}.`,
  ]);
  const report = reportMarkdownBytes.toString();
  assert.match(report, /high\]\(#finding-1\).*inline below/);
  assert.ok(report.includes(`[Open report](${reportPath})`));
});

test("rejects non-object draft documents without publishing a seal", async (t) => {
  const { directory } = await fixture(t, true);
  for (const name of ["scan-manifest.json", "findings.json", "coverage.json"]) {
    const file = join(directory, name);
    const data = await readFile(file);
    await writeFile(file, "null");
    const before = await snapshot(directory);
    await assert.rejects(
      prepareScanFinalization(directory),
      /expected an object/,
    );
    assert.deepEqual(await snapshot(directory), before);
    await writeFile(file, data);
  }
});

test("model exports keep authored Markdown and use the sealed model when the projection is stale", async (t) => {
  const { directory } = await fixture(t);
  const path = join(directory, "scan-manifest.json");
  const manifest = await readJson(path);
  const save = async (threatModel: unknown) => {
    manifest.scan.threatModel = threatModel;
    await writeJson(path, manifest);
  };
  const read = () =>
    readThreatModelExport(directory, undefined, undefined, pluginRoot);
  await save({ format: "markdown", content: "   \n\t" });
  await assert.rejects(prepareScanFinalization(directory));
  assert.equal("artifacts" in (await readJson(path)).scan, false);
  const body =
    "# Service Model\n\n| Asset | Owner |\n| --- | --- |\n| Queue | Service |\n\n```text\nA -> B\n```\n";
  const model = {
    format: "markdown",
    content: body,
    origin: "provided",
    scope: { includePaths: ["src/"], excludePaths: ["vendor/"] },
  };
  await save(model);
  const draft = await read();
  assert.equal(draft.provenance.provisional, true);
  assert.ok(draft.contents.toString().startsWith(body));
  await writePreparedScanFinalization(await prepareScanFinalization(directory));
  const projection = join(directory, "threatmodel.md");
  const document = await readFile(projection, "utf8");
  assert.ok(document.startsWith(body));
  assert.match(document, /Model origin: provided/);
  assert.match(document, /Model scope: src\//);
  assert.ok(
    (await readFile(join(directory, "report.md"), "utf8")).includes(body),
  );
  const sealed = await readFile(path);
  await writeFile(projection, "stale convenience document");
  const saved = await read();
  assert.deepEqual(saved.threatModel, model);
  assert.equal(saved.provenance.provisional, false);
  assert.equal(saved.path, null);
  assert.equal(saved.contents.toString(), document);
  assert.deepEqual(await readFile(path), sealed);
  const findings = join(directory, "findings.json");
  await writeFile(findings, (await readFile(findings, "utf8")) + " ");
  await assert.rejects(read(), /sealed artifact changed/);
});

test("an invalid canonical model blocks fallback to a legacy Markdown document", async (t) => {
  const { directory } = await fixture(t);
  const path = join(directory, "scan-manifest.json");
  const legacy = join(directory, "THREAT_MODEL.md");
  const text = "# Legacy model\n\n    preserve whitespace\n";
  await writeFile(legacy, text);
  const manifest = await readJson(path);
  manifest.scan.threatModel = null;
  await writeJson(path, manifest);
  const read = () =>
    readThreatModelExport(directory, undefined, undefined, pluginRoot);
  await assert.rejects(read(), /threatModel: expected an object/);
  delete manifest.scan.threatModel;
  await writeJson(path, manifest);
  const saved = await read();
  assert.equal(saved.path, legacy);
  assert.equal(saved.contents.toString(), text);
  assert.equal(await readFile(legacy, "utf8"), text);
});
