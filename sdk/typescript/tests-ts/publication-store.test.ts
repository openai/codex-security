import { Database, type SQLQueryBindings } from "bun:sqlite";
import { existsSync } from "node:fs";
import {
  chmod,
  cp,
  mkdir,
  mkdtemp,
  rm,
  readFile,
  readdir,
  stat,
  writeFile,
} from "node:fs/promises";
import * as os from "node:os";
import { join, toNamespacedPath } from "node:path";
import { afterEach, expect, spyOn, test, onTestFinished } from "bun:test";
import {
  inspectPublicationStore,
  preparePublicationStore,
  recordPublishedIssues,
} from "../src/publication-store.js";
import { prepareScanPublication } from "../src/publication.js";
import type { PublishedScanIssue } from "../src/publish.js";
import * as runtime from "../src/runtime.js";
import type { FindingsDocument } from "../src/models.js";
import { nodeCommand, runCommand } from "./support/shell.js";
import { buildNodeModule } from "./support/test-subprocess.js";
import { PLUGIN_ROOT } from "./plugin-root.js";
import { sha256 } from "./support/finding-identity.js";
import { readJson, writeJson } from "./support/json.js";
import {
  publicationHistory,
  copyPublicationScan,
  seedPublicationScan,
} from "./support/publication-history.js";
import { reseal } from "./support/sealed-scan.js";
import { createApiTestFixtures } from "./support/temporary-directories.js";

const scanId = "22222222-2222-4222-8222-222222222222";
const options = {
  destination: "linear",
  teamId: "team-example",
  projectId: "project-example",
} as const;
const { temporaryDirectory, cleanup } =
  createApiTestFixtures("publication-store-");
afterEach(cleanup);

async function fixture(settings?: Parameters<typeof publicationHistory>[2]) {
  const history = await publicationHistory(
    await temporaryDirectory(),
    scanId,
    settings,
  );
  const { environment, scanDirectory, databasePath } = history;
  const prepareScan = (directory = scanDirectory) =>
    prepareScanPublication(directory, { ...options, environment });
  const publication = await prepareScan();
  return {
    ...history,
    publication,
    prepareScan,
    issue(
      index: number,
      identifier = `EXAMPLE-${index + 1}`,
    ): PublishedScanIssue {
      const { findingId, occurrenceId } = publication.issues[index]!;
      return {
        findingId,
        occurrenceId,
        issueIdentifier: identifier,
        url: `https://linear.app/example/issue/${identifier}`,
      };
    },
    record(issues: PublishedScanIssue[], selected = publication) {
      return recordPublishedIssues(selected, issues, environment);
    },
    inspect(selected = publication) {
      return inspectPublicationStore(selected, environment);
    },
    prepare(selected = publication) {
      return preparePublicationStore(selected, environment);
    },
    sql(query: string, ...values: SQLQueryBindings[]) {
      using db = new Database(databasePath);
      return db.query(query).all(...values);
    },
  };
}

test("inspection reads uncheckpointed receipts from native paths without temporary files", async () => {
  const f = await fixture({ stateDirectoryName: "state #% data" });
  await f.record([f.issue(0, "EXAMPLE-401")]);
  const changed = f.issue(0, "EXAMPLE-402");
  // Leave the connection open so the commit remains in the WAL during inspection.
  using db = new Database(f.databasePath);
  db.run("PRAGMA wal_autocheckpoint = 0");
  const before = await readFile(f.databasePath);
  db.run(
    "UPDATE finding_issue_receipts SET external_id = ?, external_url = ?",
    [changed.issueIdentifier, changed.url!],
  );
  expect(existsSync(f.databasePath + "-wal")).toBe(true);
  expect(await readFile(f.databasePath)).toEqual(before);
  using _temporary = spyOn(os, "tmpdir").mockImplementation(() => {
    throw new Error("No temporary directory available");
  });
  expect(await f.inspect()).toEqual([changed]);
  if (process.platform === "win32") {
    expect(
      await inspectPublicationStore(f.publication, {
        ...f.environment,
        CODEX_SECURITY_STATE_DIR: toNamespacedPath(f.stateDirectory),
      }),
    ).toEqual([changed]);
  }
});

test("inspection rejects unusable issue identities from earlier publications", async () => {
  const f = await fixture();
  const issue = f.issue(0);
  issue.url = "https://app.linear.app/example/issue/EXAMPLE-1";
  await f.record([issue]);
  expect(await f.inspect()).toEqual([issue]);
  for (const [identifier, url] of [
    ["not-an-issue", null],
    [issue.issueIdentifier, "invalid:untrusted"],
    [issue.issueIdentifier, "https://example.invalid/example/issue/EXAMPLE-1"],
    [issue.issueIdentifier, "https://linear.app/example/issue/invalid"],
    [issue.issueIdentifier, "https://app.linear.app/example/issue/EXAMPLE-2"],
    [issue.issueIdentifier, "https://linear.app/example/issue/EXAMPLE-2"],
  ] as const) {
    f.sql(
      "UPDATE finding_issue_receipts SET external_id = ?, external_url = ?",
      identifier,
      url,
    );
    await expect(f.inspect()).rejects.toThrow(
      "invalid persisted Linear publication records",
    );
  }
});

test("resealing a finding cannot replace the manifest recorded at scan completion", async () => {
  const f = await fixture();
  const digest =
    "sha256:" +
    sha256(await readFile(join(f.scanDirectory, "scan-manifest.json")));
  f.sql("UPDATE scans SET seal_manifest_digest = ?", digest);
  expect(await f.inspect()).toEqual([]);
  const path = join(f.scanDirectory, "findings.json");
  const findings = await readJson<FindingsDocument>(path);
  findings.findings[0]!.summary = "Modified after sealing";
  await writeJson(path, findings);
  await reseal(f.scanDirectory);
  const changed = await f.prepareScan();
  expect(changed.issues[0]!.description).toContain("Modified after sealing");
  for (const action of [f.inspect, f.prepare])
    await expect(action(changed)).rejects.toThrow(
      "sealed scan manifest changed after completion",
    );
  expect(f.sql("SELECT seal_manifest_digest FROM scans")).toEqual([
    { seal_manifest_digest: digest },
  ]);
});

async function emptyDatabase() {
  const f = await fixture({ databaseVersion: "missing", count: 1 });
  await mkdir(f.stateDirectory, { mode: 0o700 });
  await writeFile(f.databasePath, "");
  return f;
}

test("inspection cancellation reaches interpreter discovery and the workbench", async () => {
  const f = await emptyDatabase();
  const controller = new AbortController();
  const reason = new Error("Canceled during inspection");
  using python = spyOn(runtime, "resolvePluginPython").mockResolvedValue(
    "unused",
  );
  using _workbench = spyOn(runtime, "runWorkbench").mockImplementation(
    async ({ signal }) => {
      controller.abort(reason);
      signal?.throwIfAborted();
      return {};
    },
  );
  await expect(
    inspectPublicationStore(f.publication, f.environment, controller.signal),
  ).rejects.toBe(reason);
  expect(python.mock.calls[0]?.[0]?.signal).toBe(controller.signal);
});

test("the workbench must acknowledge the selected occurrence, destination and accepted issue", async () => {
  const f = await emptyDatabase();
  const issue = f.issue(0);
  const receipt = { ...issue, scanId };
  const destination = { ...f.publication.destination };
  const response = {
    scanId,
    destination,
    findingCount: 1,
    receipts: [receipt],
  };
  using _runtime = spyOn(runtime, "resolveWorkbenchRuntime").mockResolvedValue([
    "unused",
    PLUGIN_ROOT,
  ]);
  using workbench = spyOn(runtime, "runWorkbench");
  const invalid = "invalid persisted Linear publication records";
  for (const patch of [
    { scanId: "other-scan" },
    { findingCount: 2 },
    { destination: { ...destination, teamId: "other-team" } },
    { receipts: [{ ...receipt, occurrenceId: "other-occurrence" }] },
    { receipts: [{ ...receipt, findingId: "other-finding" }] },
  ]) {
    workbench.mockResolvedValue({ ...response, ...patch });
    await expect(f.inspect()).rejects.toThrow(invalid);
  }
  for (const receipts of [
    [],
    [{ ...receipt, scanId: "other-scan" }],
    [{ ...receipt, issueIdentifier: "EXAMPLE-2" }],
    [{ ...receipt, url: "https://linear.app/example/issue/EXAMPLE-2" }],
  ]) {
    workbench.mockResolvedValue({ ...response, receipts });
    await expect(f.record([issue])).rejects.toThrow(invalid);
  }
});

test("missing or nonregular history cannot be initialized by publication", async () => {
  const f = await fixture({ databaseVersion: "missing" });
  const reason = new Error("Already canceled");
  await expect(
    inspectPublicationStore(
      f.publication,
      f.environment,
      AbortSignal.abort(reason),
    ),
  ).rejects.toBe(reason);
  for (const action of [f.inspect, f.prepare])
    await expect(action()).rejects.toThrow(
      "scan-history database does not exist",
    );
  expect(existsSync(f.stateDirectory)).toBe(false);
  await mkdir(f.databasePath, { recursive: true });
  await expect(f.prepare()).rejects.toThrow("not a regular file");
});

test.skipIf(process.platform === "win32" || process.getuid?.() === 0)(
  "preserves permission errors when opening publication history",
  async () => {
    const f = await emptyDatabase();
    await chmod(f.stateDirectory, 0);
    try {
      for (const action of [f.inspect, f.prepare, () => f.record([])])
        await expect(action()).rejects.toMatchObject({
          code: "EACCES",
          message: expect.stringContaining("workbench.sqlite3"),
        });
    } finally {
      await chmod(f.stateDirectory, 0o700);
    }
  },
);

test("inspecting v7 history without manifest digests or receipt tables is read-only", async () => {
  const f = await fixture({ databaseVersion: 7 });
  const before = await readFile(f.databasePath);
  const mode = (await stat(f.databasePath)).mode;
  const entries = await readdir(f.stateDirectory);
  expect(await f.inspect()).toEqual([]);
  expect(await readFile(f.databasePath)).toEqual(before);
  expect((await stat(f.databasePath)).mode).toBe(mode);
  expect(await readdir(f.stateDirectory)).toEqual(entries);
});

test("legacy Linear receipts survive preparation and the upgrade to shared tracking", async () => {
  const f = await fixture({ databaseVersion: 47 });
  const issue = f.issue(0);
  f.sql(
    `INSERT INTO finding_publications
     (scan_id, finding_id, occurrence_id, destination_type, team_id, project_id, external_id, external_url, created_at)
     VALUES (?, ?, ?, 'linear', ?, ?, ?, ?, '2026-08-01T00:00:00Z')`,
    scanId,
    issue.findingId,
    issue.occurrenceId,
    options.teamId,
    options.projectId,
    issue.issueIdentifier,
    issue.url!,
  );
  const before = await readFile(f.databasePath);
  expect(await f.inspect()).toEqual([issue]);
  expect(await readFile(f.databasePath)).toEqual(before);
  await f.prepare();
  expect(await f.inspect()).toEqual([issue]);
  expect(
    f.sql(
      "SELECT operation, external_id, external_url FROM finding_issue_receipts",
    ),
  ).toEqual([
    {
      operation: "create",
      external_id: issue.issueIdentifier,
      external_url: issue.url,
    },
  ]);
  expect(
    f.sql("SELECT name FROM sqlite_master WHERE name = 'finding_publications'"),
  ).toEqual([]);
});

test("preparing v30 history adds the stopped-result columns to the populated database", async () => {
  const f = await fixture({ databaseVersion: 30 });
  await f.prepare();
  expect(f.sql("SELECT id, retained_source_digests_json FROM scans")).toEqual([
    { id: scanId, retained_source_digests_json: null },
  ]);
  expect(f.sql("SELECT publication_error_message FROM deep_scan_runs")).toEqual(
    [],
  );
});

test("exact replays have one receipt, and distinct issues stay in history in finding order", async () => {
  const f = await fixture();
  const first = f.issue(0);
  const second = f.issue(1);
  const replacement = f.issue(0, "EXAMPLE-3");
  await f.record([first]);
  for (let attempt = 0; attempt < 2; attempt++)
    expect(await f.record([second, replacement])).toEqual([
      replacement,
      second,
    ]);
  expect(await f.inspect()).toEqual([first, second]);
  expect(
    await f.inspect({ ...f.publication, issues: [f.publication.issues[0]!] }),
  ).toEqual([first]);
  const directory = join(f.stateDirectory, "next-scan");
  await copyPublicationScan(
    directory,
    "33333333-3333-4333-8333-333333333333",
    2,
  );
  const next = await f.prepareScan(directory);
  await seedPublicationScan(f.databasePath, directory);
  expect(next.issues[0]!.findingId).toBe(first.findingId);
  expect(await f.inspect(next)).toEqual([]);
  const tracked = await f.workbench(
    ["finding-issues"],
    JSON.stringify({
      action: "inspect",
      scanDirectory: directory,
      destination: next.destination,
      findingIds: [first.findingId],
    }),
  );
  expect(tracked["receipts"]).toEqual(
    [first, replacement].map((issue) => ({
      ...issue,
      scanId,
      operation: "create",
    })),
  );
  expect(f.sql("SELECT COUNT(*) AS count FROM finding_issue_receipts")).toEqual(
    [{ count: 3 }],
  );
});

test("a team-only receipt can reuse a project issue identifier for a different finding", async () => {
  const f = await fixture();
  const first = f.issue(0);
  const second = f.issue(1, first.issueIdentifier);
  delete second.url;
  const destination = { type: "linear" as const, teamId: options.teamId };
  const teamOnly = { ...f.publication, destination };
  await f.record([first]);
  await f.prepare(teamOnly);
  expect(await f.record([second], teamOnly)).toEqual([second]);
  await f.record([second], teamOnly);
  expect(await f.inspect()).toEqual([first]);
  expect(await f.inspect(teamOnly)).toEqual([second]);
  for (const other of [
    { ...f.publication.destination, teamId: "another-team" },
    { ...destination, projectId: "another-project" },
  ])
    expect(await f.inspect({ ...f.publication, destination: other })).toEqual(
      [],
    );
  expect(
    f.sql(
      "SELECT json_extract(destination_key, '$[2]') AS project, external_url AS url FROM finding_issue_receipts WHERE finding_id = ?",
      second.findingId,
    ),
  ).toEqual([{ project: null, url: null }]);
});

test("publication requires the completed scan at its recorded directory", async () => {
  const f = await fixture({ seedScan: false });
  await expect(f.prepare()).rejects.toThrow("scan is not present in the local");
  await seedPublicationScan(f.databasePath, f.scanDirectory);
  f.sql("UPDATE scans SET status='running'");
  await expect(f.prepare()).rejects.toThrow("Only completed scans");
  f.sql("UPDATE scans SET status='complete'");
  const copy = join(f.stateDirectory, "copy");
  await cp(f.scanDirectory, copy, { recursive: true });
  if (process.platform !== "win32") await chmod(copy, 0o700);
  await expect(
    f.prepare({ ...f.publication, scanDirectory: copy }),
  ).rejects.toThrow("directory does not match");
  await expect(
    f.prepare({ ...f.publication, scanId: "other-scan" }),
  ).rejects.toThrow("do not match the selected scan identifier");
});

test("a partial selection still requires every sealed occurrence in local history", async () => {
  const f = await fixture();
  const first = f.issue(0);
  const excluded = f.issue(1);
  const selected = { ...f.publication, issues: [f.publication.issues[0]!] };
  const missing = { ...selected.issues[0]!, findingId: "missing" };
  await expect(f.prepare({ ...selected, issues: [missing] })).rejects.toThrow(
    "must belong to the sealed scan",
  );
  await expect(f.record([first, excluded], selected)).rejects.toThrow(
    "selected sealed findings",
  );
  expect(await f.inspect()).toEqual([]);
  expect(await f.record([first], selected)).toEqual([first]);
  expect(await f.inspect(selected)).toEqual([first]);
  f.sql(
    "UPDATE finding_occurrences SET id = 'other-occurrence' WHERE id = ?",
    excluded.occurrenceId,
  );
  await expect(f.prepare(selected)).rejects.toThrow(
    "do not exactly match local",
  );
  f.sql("DELETE FROM finding_occurrences WHERE id = 'other-occurrence'");
  const extra = f.issue(0, "EXAMPLE-NEW");
  for (const action of [
    () => f.inspect(selected),
    () => f.prepare(selected),
    () => f.record([extra], selected),
  ])
    await expect(action()).rejects.toThrow("do not exactly match local");
  expect(f.sql("SELECT external_id FROM finding_issue_receipts")).toEqual([
    { external_id: first.issueIdentifier },
  ]);
});

test("a conflicting second issue rolls back the first accepted receipt", async () => {
  const f = await fixture();
  const first = f.issue(0);
  const second = f.issue(1);
  await expect(
    f.record([{ ...first, occurrenceId: second.occurrenceId }]),
  ).rejects.toThrow("selected sealed findings");
  await expect(f.record([{ ...first, issueIdentifier: "  " }])).rejects.toThrow(
    "missing its source or issue identity",
  );
  await expect(
    f.record([first, { ...second, issueIdentifier: first.issueIdentifier }]),
  ).rejects.toThrow("already associated with another finding");
  expect(await f.inspect()).toEqual([]);
});

test.skipIf(process.platform !== "linux")(
  "bundled Node publishes only matching history and reads older Linear receipts without Python",
  async () => {
    const f = await fixture({ databaseVersion: 47 });
    const old = f.issue(0);
    const issue = f.issue(1);
    f.sql(
      `INSERT INTO finding_publications
      (scan_id,finding_id,occurrence_id,destination_type,team_id,project_id,external_id,external_url,created_at)
      VALUES (?, ?, ?, 'linear', ?, ?, ?, ?, '2026-08-01T00:00:00Z')`,
      scanId,
      old.findingId,
      old.occurrenceId,
      options.teamId,
      options.projectId,
      old.issueIdentifier,
      old.url!,
    );
    const bundle = await mkdtemp(join(import.meta.dir, "..", ".publication-"));
    onTestFinished(() => rm(bundle, { recursive: true, force: true }));
    const module = await buildNodeModule(
      join(import.meta.dir, "../src/publication-store.ts"),
      bundle,
    );
    const node = nodeCommand().command;
    const run = async (checks: string) => {
      const result = await runCommand(
        node,
        [
          "--input-type=module",
          "-e",
          `
        import { strict as assert } from 'node:assert';
        import { inspectPublicationStore, preparePublicationStore, recordPublishedIssues } from ${JSON.stringify(module)};
        const { publication, old, issue } = ${JSON.stringify({ publication: f.publication, old, issue })};
        const inspect = (selected = publication) => inspectPublicationStore(selected, process.env);
        const record = (issues, keys) => recordPublishedIssues(publication, issues, process.env, keys);
        ${checks}
      `,
        ],
        {
          timeout: 120_000,
          env: {
            ...f.environment,
            PATH: "",
            PYTHON: join(f.stateDirectory, "missing-python"),
          },
        },
      );
      expect(result.status, result.stderr).toBe(0);
    };
    const before = await readFile(f.databasePath);
    await run("assert.deepEqual(await inspect(), [old]);");
    expect(await readFile(f.databasePath)).toEqual(before);
    await run(`
      await preparePublicationStore(publication, process.env);
      await assert.rejects(record([issue, {...issue, issueIdentifier: old.issueIdentifier}]), /already associated/);
      assert.deepEqual(await inspect(), [old]);
      assert.deepEqual(await record([issue], new Set([issue.issueIdentifier])), [issue]);
      assert.deepEqual(await record([issue]), [issue]);
      assert.deepEqual(await inspect(), [old,issue]);
    `);
    expect(await f.inspect()).toEqual([old, issue]);
    expect(
      f.sql("SELECT handoff_only FROM finding_issue_receipts ORDER BY id"),
    ).toEqual([{ handoff_only: 0 }, { handoff_only: 0 }]);
    f.sql("UPDATE scans SET seal_manifest_digest = 'changed'");
    await run(
      "await assert.rejects(record([issue]), /manifest changed after completion/);",
    );
    f.sql(
      "UPDATE scans SET seal_manifest_digest = ?",
      "sha256:" +
        sha256(await readFile(join(f.scanDirectory, "scan-manifest.json"))),
    );
    f.sql("DELETE FROM finding_occurrences WHERE id=?", issue.occurrenceId);
    await run(`await assert.rejects(inspect({...publication,issues:publication.issues.slice(0,1)}),
      /do not exactly match local Codex Security scan history/);`);
  },
);
