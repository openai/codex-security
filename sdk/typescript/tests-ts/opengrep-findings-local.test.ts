import { expect, test } from "bun:test";
import { gzipSync } from "node:zlib";
import { writeFile } from "node:fs/promises";
import { normalizeOpenGrepFindings } from "../src/opengrep-findings.js";
import { localReportFixture } from "./external-findings-local-helpers.js";
import { opengrepTraceJson } from "./support/opengrep-import-fixtures.js";

const remote = "https://github.com/example/project";
const options = {
  provider: "opengrep",
  sourceKey: "project",
  sourceRepositoryUrl: "https://github.com/Example/PROJECT",
} as const;

test("stores and updates a single grouped occurrence even when the combined traces exceed Cloud limits", async () => {
  await using f = await localReportFixture("report", options, { remote });
  const input = opengrepTraceJson();
  const { results, ...report } = input;
  for (const trace of results) {
    trace.extra.metavars.$VALUE.abstract_content = "x".repeat(140_000);
    expect(
      normalizeOpenGrepFindings({ ...input, results: [trace] }, options)
        .findings,
    ).toHaveLength(1);
  }
  const cloud = normalizeOpenGrepFindings(input, options);
  expect(cloud.findings).toEqual([]);
  expect(cloud.excluded).toMatchObject(
    [1, 2].map((position) => ({
      position,
      reason: expect.stringContaining("256 KiB"),
    })),
  );
  const ingest = async () => {
    await writeFile(f.file, gzipSync("\uFEFF" + JSON.stringify(input)));
    return (await f.prepare()).import();
  };
  expect(await ingest()).toMatchObject({
    read: 2,
    report,
    excluded: [],
    counts: { created: 1 },
  });
  const [stored] = await f.read();
  expect(stored).toMatchObject({
    provider: "semgrep",
    sourceKey: options.sourceKey,
    version: 1,
    assessment: { state: "not_assessed" },
    evidence: {
      details: { scanner_origin: "OpenGrep" },
      source_data: {
        scan_error_count: 1,
        results: expect.arrayContaining(results),
      },
    },
  });
  expect(stored!.evidence).not.toHaveProperty("confidence");
  results.reverse();
  expect((await ingest()).counts.unchanged).toBe(1);
  results[0]!.extra.message = "Updated scanner evidence";
  results[0]!.extra.fingerprint = "new-scanner-fingerprint_9";
  expect((await ingest()).counts.updated).toBe(1);
  const records = await f.read();
  expect(records).toMatchObject([
    { id: stored!.id, sourceFindingId: stored!.sourceFindingId, version: 2 },
  ]);
  const traces = records[0]!.evidence.source_data!["results"];
  expect(traces).toHaveLength(2);
  expect(traces).toEqual(expect.arrayContaining(results));
});

test("checks repository binding and scanner errors even when no observations were returned", async () => {
  await using f = await localReportFixture("report", options, { remote });
  const input = { ...opengrepTraceJson(), results: [] };
  await f.writeJson(input);
  await expect(
    f.prepare({ sourceRepositoryUrl: remote + "-other" }),
  ).rejects.toThrow("does not match");
  const prepared = await f.prepare();
  await expect(prepared.import()).rejects.toMatchObject({
    selection: { report: { errors: input.errors } },
    message: expect.stringContaining(input.errors[0]!.message),
  });
});
