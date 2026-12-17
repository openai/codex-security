import assert from "node:assert/strict";
import { hash } from "node:crypto";
import {
  link,
  mkdir,
  readFile,
  rename,
  symlink,
  unlink,
  writeFile,
} from "node:fs/promises";
import { join } from "node:path";
import { test } from "node:test";
import { importSource } from "./import-module.ts";
import { finding } from "./scan-draft-fixture.ts";
import {
  createWorkbenchFixture,
  pluginRoot,
} from "./workbench-command-fixture.ts";

const { savedExport } = (await importSource(
  "src/workbench/saved-exports.ts",
)) as typeof import("../src/workbench/saved-exports.ts");

test(
  "saved exports preserve indexed triage in CSV, sealed findings in JSON/SARIF and bound models",
  { skip: process.platform !== "linux" },
  async (t) => {
    const {
      state,
      targetPath: repository,
      scanRoot,
      command,
      openDatabase,
    } = await createWorkbenchFixture(t);
    const scanDir = join(scanRoot, "results");
    await mkdir(scanDir, { recursive: true, mode: 0o700 });
    const { scanId, contract } = await command(
      "register-cli-scan",
      { repository, scanDir, registrationJsonStdin: true },
      JSON.stringify({
        recipe: {
          repository,
          config: {},
          mode: "standard",
          target: { kind: "repository", paths: [] },
        },
        surface: "sdk",
      }),
    );
    const native = (fields: Record<string, string | boolean>) =>
      savedExport(
        join(state, "workbench.sqlite3"),
        { scanId: scanId.slice(0, 10), ...fields },
        pluginRoot,
      );
    const manifest = join(scanDir, "scan-manifest.json");
    const findings = join(scanDir, "findings.json");
    const { allowedKinds, targetId, displayName, requiredSnapshotDigest } =
      contract.target;
    await writeFile(
      manifest,
      JSON.stringify({
        scan: {
          id: scanId,
          target: {
            kind: allowedKinds[0],
            targetId,
            displayName,
            snapshotDigest: requiredSnapshotDigest,
          },
          scope: { includePaths: ["."], excludePaths: [] },
          mode: "repository",
          threatModel: { summary: "A synthetic model." },
          reviewState: {
            surfaces: [],
            deferred: [{ id: "later", reason: "Pending review" }],
          },
        },
      }),
    );
    await writeFile(
      findings,
      JSON.stringify({ findings: [finding("issue", "fixture.py")] }),
    );
    await assert.rejects(
      native({ validateOnly: true }),
      /after the scan completes/,
    );
    assert.deepEqual(
      await native({ artifact: "threat-model", validateOnly: true }),
      { scan: { scanId, scanDir } },
    );
    const compare = async (fields: Record<string, string>) => {
      const actual = await native(fields);
      assert.ok("export" in actual);
      const data = await readFile(actual.export.path);
      const expected = await command("export-findings", { scanId, ...fields });
      assert.deepEqual(actual, expected);
      assert.deepEqual(data, await readFile(expected.export.path));
      return data.toString();
    };
    await compare({ artifact: "threat-model" });
    await command("complete-scan", { scanId });
    const db = openDatabase();
    const initial = await readFile(manifest);
    const digest = "sha256:" + hash("sha256", initial);
    const pin = () =>
      db
        .prepare("SELECT seal_manifest_digest FROM scans WHERE id=?")
        .get(scanId)!.seal_manifest_digest;
    assert.equal(pin(), digest);
    db.prepare("UPDATE scans SET seal_manifest_digest=NULL WHERE id=?").run(
      scanId,
    );
    for (const artifact of ["findings", "threat-model"]) {
      assert.deepEqual(
        await native({ artifact, validateOnly: true, includeDigest: true }),
        { scan: { scanId, scanDir, manifestDigest: digest } },
      );
      assert.equal(pin(), null);
      assert.deepEqual(await readFile(manifest), initial);
    }
    const changed = JSON.parse(initial.toString());
    changed.scan.id = "unrelated-scan";
    await writeFile(manifest, JSON.stringify(changed));
    await assert.rejects(
      native({ validateOnly: true }),
      /registered workbench scan/,
    );
    assert.equal(pin(), null);
    await writeFile(manifest, initial);
    const projection = join(scanDir, "exports/results.sarif");
    await writeFile(projection, "saved with explicit source root");
    const pinned = await native({ format: "json" });
    assert.equal(pin(), digest);
    assert.equal(
      await readFile(projection, "utf8"),
      "saved with explicit source root",
    );
    assert.ok("export" in pinned && "deferredCount" in pinned.export);
    assert.equal(pinned.export.deferredCount, 1);
    const id = db
      .prepare("SELECT id FROM finding_occurrences WHERE scan_id=?")
      .get(scanId)!.id as string;
    await command("set-finding-triage", {
      occurrenceId: id,
      status: "closed",
      closeReason: "false_positive",
      note: "=Example",
    });
    const csv = await compare({ format: "csv" });
    assert.match(csv, /closed,false_positive,'=Example/u);
    assert.ok(!(await compare({ format: "json" })).includes("=Example"));
    const sarif = await compare({ format: "sarif" });
    assert.ok(!sarif.includes("=Example"));
    await compare({ artifact: "threat-model" });
    const output = join(scanDir, "exports/findings.csv");
    const moved = join(scanRoot, "outside");
    const exportsDir = join(scanDir, "exports");
    await rename(exportsDir, moved);
    await symlink(moved, exportsDir);
    await assert.rejects(native({ format: "csv" }), /directory|symlink/);
    assert.equal(await readFile(join(moved, "findings.csv"), "utf8"), csv);
    await unlink(exportsDir);
    await rename(moved, exportsDir);
    await unlink(output);
    await link(findings, output);
    await assert.rejects(native({ format: "csv" }), /sealed scan artifact/);
    const seal = await readFile(manifest);
    await writeFile(manifest, Buffer.concat([seal, Buffer.from(" ")]));
    await assert.rejects(
      native({ validateOnly: true }),
      /manifest changed after completion/,
    );
  },
);

test("published lead references survive export and search without rewriting the finding", async (t) => {
  const {
    targetPath: repository,
    scanRoot: scanDir,
    command,
  } = await createWorkbenchFixture(t);
  await mkdir(scanDir, { recursive: true, mode: 0o700 });
  const { scanId, contract } = await command(
    "register-cli-scan",
    { repository, scanDir, registrationJsonStdin: true },
    JSON.stringify({
      recipe: {
        repository,
        config: {},
        mode: "standard",
        target: { kind: "repository", paths: [] },
      },
      surface: "sdk",
    }),
  );
  await writeFile(
    join(scanDir, "scan-manifest.json"),
    JSON.stringify({
      scan: {
        target: { kind: contract.target.allowedKinds[0] },
        scope: { includePaths: ["."], excludePaths: [] },
        mode: "repository",
        reviewState: { surfaces: [], explicitExclusions: [], deferred: [] },
      },
    }),
  );
  const primary = {
    report: "report.sarif",
    run: 0,
    result: 3,
    ruleId: "CVE-2099-1234",
  };
  const supporting = { ...primary, result: 5, ruleId: "CVE-2099-5678" };
  const issue = finding("issue", "fixture.py");
  const summary = "The reviewer also mentioned CVE-2099-12345.";
  const provenance = {
    ...issue.provenance,
    lead: primary,
    corroboratingLeads: [{ ...supporting, severity: { level: "low" } }],
  };
  const path = join(scanDir, "findings.json");
  await writeFile(
    path,
    JSON.stringify({ findings: [{ ...issue, summary, provenance }] }),
  );
  await command("complete-scan", { scanId });
  const [saved] = JSON.parse(await readFile(path, "utf8")).findings;
  assert.equal(saved.summary, summary);
  assert.deepEqual(saved.provenance, provenance);
  const report = await readFile(join(scanDir, "report.md"), "utf8");
  const { export: csv } = await command("export-findings", {
    scanId,
    format: "csv",
  });
  const rows = await readFile(csv.path, "utf8");
  const sarif = JSON.parse(
    await readFile(join(scanDir, "exports/results.sarif"), "utf8"),
  );
  const [result] = sarif.runs[0].results;
  assert.deepEqual(result.properties.leads, [primary, supporting]);
  for (const { ruleId } of [primary, supporting]) {
    for (const output of [report, rows, result.message.text])
      assert.match(output, new RegExp(`\\b${ruleId}\\b`));
    const scoped = await command("list-findings", {
      scanId,
      query: ruleId.toLowerCase(),
    });
    assert.equal(scoped.findingsPage.total, 1);
    const global = await command("list-global-findings", { query: ruleId });
    assert.equal(global.findings[0].scanId, scanId);
  }
});
