import { expect, test } from "bun:test";
import { mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import example from "../../../examples/modelscan/report.json";
import { readModelScanFindings } from "../src/modelscan-findings.js";
import { localReportFixture } from "./external-findings-local-helpers.js";
import { fileReader, localOnlyPreview } from "./support/local-only-import.js";

const repositoryUrl = "https://github.com/example/project";
const source = {
  provider: "modelscan",
  sourceKey: "example/project/models",
  sourceRepositoryUrl: repositoryUrl,
} as const;
const [pickle, archive] = example.issues;
const single = { ...example, issues: [pickle] };

const read = fileReader(readModelScanFindings, source);

async function checkout(...files: string[]) {
  const fixture = await localReportFixture("modelscan.json", source, {
    remote: repositoryUrl,
  });
  for (const file of files) {
    const path = join(fixture.repository, ...file.split("/"));
    await mkdir(join(path, ".."), { recursive: true });
    await writeFile(path, "synthetic model");
  }
  return fixture;
}

test("ModelScan maps issue sources, including archive members, to checkout paths", async () => {
  const { findings, excluded } = await read(example);
  expect(excluded).toEqual([]);
  expect(findings.map(({ evidence }) => evidence)).toMatchObject([
    {
      title: pickle!.description,
      severity: "critical",
      description: null,
      locations: [{ path: "models/classifier.pkl" }],
      source_data: { issue: pickle },
    },
    {
      title: archive!.description,
      severity: "critical",
      description: "Found in archive member archive/data.pkl.",
      locations: [{ path: "models/encoder.pt" }],
      source_data: { issue: archive },
    },
  ]);
});

test("ModelScan resolves paths from a scanned directory or file and rejects an absolute scan path", async () => {
  const scanned = (input_path: string, absolute_path: string, issue = {}) =>
    read({
      ...single,
      summary: { ...example.summary, input_path, absolute_path },
      issues: [{ ...pickle, ...issue }],
    });
  for (const [input, absolute, issue] of [
    ["models", "/home/runner/work/project/project/models", "classifier.pkl"],
    ["./models/", "/home/runner/work/project/project/models", "classifier.pkl"],
    ["models\\", "D:\\a\\project\\project\\models", "classifier.pkl"],
    [
      "models/classifier.pkl",
      "/home/runner/work/project/project/models",
      "classifier.pkl",
    ],
  ] as const) {
    const { findings } = await scanned(input, absolute, { source: issue });
    expect(findings[0]?.evidence.locations).toMatchObject([
      { path: "models/classifier.pkl" },
    ]);
  }
  await expect(
    scanned("/home/runner/work/project/project", "/home/runner/work"),
  ).rejects.toThrow("checkout root");
  const outside = await scanned(".", "/project", { source: "../model.pkl" });
  expect(outside.findings).toEqual([]);
  expect(outside.excluded).toHaveLength(1);
});

test("ModelScan rejects other JSON and excludes ambiguous issues", async () => {
  await expect(read({ summary: example.summary })).rejects.toThrow("-r json");
  await expect(read([pickle])).rejects.toThrow("ModelScan report");
  const result = await read({ ...example, issues: [pickle, pickle, archive] });
  expect(result.findings.map(({ evidence }) => evidence.title)).toEqual([
    archive!.description,
  ]);
  expect(result.excluded.map(({ position }) => position)).toEqual([1, 2]);
});

test("a local-only ModelScan preview imports and updates a finding", async () => {
  await using fixture = await checkout("models/classifier.pkl");
  await fixture.writeJson(single);
  const preview = await localOnlyPreview(fixture, source);
  expect(
    (await (await fixture.prepareNormalized(preview)).import()).counts,
  ).toMatchObject({ created: 1 });
  await fixture.writeJson({
    ...single,
    issues: [{ ...pickle, severity: "HIGH" }],
  });
  expect((await (await fixture.prepare()).import()).counts.updated).toBe(1);
  expect(await fixture.read()).toMatchObject([
    {
      provider: "modelscan",
      sourceKey: source.sourceKey,
      version: 2,
      evidence: {
        severity: "high",
        locations: [{ path: "models/classifier.pkl" }],
      },
    },
  ]);
});

test("ModelScan requires the scanned file, its location and the declared repository", async () => {
  await using fixture = await checkout("models/classifier.pkl");
  await fixture.writeJson(example);
  await expect(fixture.prepare()).rejects.toThrow(
    '"models/encoder.pt" is not in',
  );
  await fixture.writeJson(single);
  await expect(
    fixture.prepare({ sourceRepositoryUrl: undefined }),
  ).rejects.toThrow(/source-repository-url/u);
  const { preview } = await fixture.prepare();
  const moved = structuredClone(preview);
  moved.findings[0]!.evidence.locations = [{ path: "models/other.pkl" }];
  await expect(fixture.prepareNormalized(moved)).rejects.toThrow(
    "native issue source",
  );
  const foreign = structuredClone(preview);
  foreign.report!["repositoryUrl"] = "https://github.com/example/other";
  await expect(fixture.prepareNormalized(foreign)).rejects.toThrow(
    "does not match",
  );
  fixture.git(
    "remote",
    "set-url",
    "origin",
    "https://github.com/example/other",
  );
  await expect(fixture.prepare()).rejects.toThrow(/fetch remote/u);
});
