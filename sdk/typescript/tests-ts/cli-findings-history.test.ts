import { expect, test } from "bun:test";
import type { JsonObject } from "../src/index.js";
import { main } from "../src/cli.js";
import {
  prepareNormalizedLocalImport,
  recordExternalFindingPublications,
} from "../src/external-findings-local.js";
import { dependencies, mustNotInitializeCodex } from "./cli-fixtures.js";
import { localFindingsFixture } from "./external-findings-local-helpers.js";
import { createCliTest } from "./support/cli-run.js";
import { rejecting } from "./support/errors.js";

async function fixture(withScan = true) {
  const local = await localFindingsFixture();
  const { repository, environment } = local;
  const scan = {
    occurrenceId: "occ_1",
    title: "Scanned",
    severity: { level: "high" },
    status: "open",
  };
  const deps = {
    ...dependencies({
      environment,
      currentDirectory: repository,
      onConfig: mustNotInitializeCodex,
      onWorkbench: (args): JsonObject => {
        if (args[0] === "list-scans") return { scans: [] };
        expect(args[0]).toBe("list-global-findings");
        return { findings: withScan ? [scan] : [] };
      },
    }),
    cloudFetch: rejecting("Unexpected network access"),
  };
  async function run(args: string[], tty = false, code = 0) {
    const cli = createCliTest(main, { stdout: tty });
    expect(
      await cli.runCli(["findings", ...args], deps),
      cli.stderr.text(),
    ).toBe(code);
    return cli.stdout.text();
  }
  const save = async (title = "Imported") =>
    (
      await prepareNormalizedLocalImport(
        {
          read: 2,
          excluded: [],
          findings: [
            {
              source_finding_id: "vendor-1",
              evidence: {
                title,
                severity: "medium",
                description: "Full scanner evidence",
              },
            },
            {
              source_finding_id: "vendor-2",
              evidence: { title: "Second", severity: "low" },
            },
          ],
        },
        { repository, provider: "example", sourceKey: "project/main" },
        { environment },
      )
    ).import();
  return {
    ...local,
    scan,
    save,
    run,
    json: async (...args: string[]) =>
      JSON.parse(await run([...args, "--json"])),
  };
}

test("local history associates receipts only with the uploaded versions and destination", async () => {
  await using f = await fixture();
  const saved = await f.save();
  const [first, second] = saved.findings;
  const receipt = (id: string, receiptId: string, destinationId = "dest-a") =>
    recordExternalFindingPublications(
      {
        repository: f.repository,
        cloudApiUrl: "https://cloud.example.test",
        accountId: "example",
        destinationId,
        entries: [{ id, version: 1, receiptId, outcome: "created" }],
      },
      { environment: f.environment },
    );
  await receipt(first!.id, "r1");
  await receipt(first!.id, "r2");
  await receipt(second!.id, "r3", "dest-b");
  const unchanged = await f.save();
  const updated = await f.save("Updated");
  const { imports } = await f.json("imports");
  expect(imports.map((item: { importId: string }) => item.importId)).toEqual([
    updated.importId,
    unchanged.importId,
    saved.importId,
  ]);
  expect(imports[0]).toMatchObject({
    count: 2,
    superseded: 0,
    uploads: [{ destinationId: "dest-b", acknowledged: 1 }],
  });
  for (const batch of imports.slice(1)) {
    expect(batch.superseded).toBe(1);
    expect(batch.uploads).toHaveLength(2);
    expect(
      batch.uploads.map((item: { acknowledged: number }) => item.acknowledged),
    ).toEqual([1, 1]);
  }
  const rendered = await f.run(["imports"], true);
  expect(rendered).toContain("1/2 acknowledged");
  expect(rendered).toContain("superseded");
  const scope = "dest-a · account example · https://cloud.example.test";
  expect(rendered).toContain(scope);
  expect(await f.run(["show", first!.id], true)).toContain(scope);
  const shown = await f.json("show", first!.id);
  expect(shown.finding.version).toBe(2);
  expect(shown.uploads.map((r: { version: number }) => r.version)).toEqual([
    1, 1,
  ]);
  await f.run(["export", "--import-id", saved.importId!], false, 2);
});

test("findings list separates unassessed imports from scan occurrences and export preserves vendor evidence", async () => {
  await using f = await fixture();
  const saved = await f.save();
  const { id } = saved.findings[0]!;
  const listed = await f.json("list");
  expect(listed.findings).toEqual([f.scan]);
  expect(listed.importedFindings).toHaveLength(2);
  expect(
    listed.importedFindings.find((item: { id: string }) => item.id === id),
  ).toMatchObject({ assessment: { state: "not_assessed" }, title: "Imported" });
  expect(JSON.stringify(listed)).not.toContain("Full scanner evidence");
  const rendered = await f.run(["list"], true);
  expect(rendered).toContain("Scanned");
  expect(rendered).toContain(id);
  expect(rendered).toContain("unassessed");
  expect(await f.json("show", f.scan.occurrenceId)).toEqual({
    kind: "scan",
    finding: f.scan,
  });
  expect(await f.json("show", id)).toMatchObject({
    kind: "imported",
    finding: saved.findings[0],
    uploads: [],
  });
  expect(
    JSON.parse(await f.run(["export", "--import-id", saved.importId!])),
  ).toMatchObject({ findings: saved.findings });
  expect(JSON.parse(await f.run(["export"])).findings).toHaveLength(2);
  await using other = await localFindingsFixture();
  await f.run(["show", id, "--repository", other.repository], false, 2);
  expect(await f.json("imports", other.repository)).toMatchObject({
    imports: [],
  });
});

test("an import-only checkout shows the local ID needed by show", async () => {
  await using f = await fixture(false);
  const saved = await f.save();
  const id = saved.findings[0]!.id;
  const listed = await f.run(["list"], true);
  expect(listed).toStartWith("2 imported findings");
  expect(listed).toContain(id);
  const shown = await f.run(["show", id], true);
  expect(shown).toContain(`Local ID: ${id}`);
  expect(shown).toContain("Vendor ID: vendor-1");
  expect(await f.run(["imported"], true)).toContain(`Local ID: ${id}`);
});
