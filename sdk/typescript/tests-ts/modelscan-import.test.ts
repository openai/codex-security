import { expect, test } from "bun:test";
import { symlink, writeFile } from "node:fs/promises";
import { join } from "node:path";
import example from "../../../examples/modelscan/report.json";
import { readModelScanFindings } from "../src/modelscan-findings.js";
import {
  createAndReplayFinding,
  localReportFixture,
  updateStoredFinding,
} from "./external-findings-local-helpers.js";
import { fileReader, localOnlyPreview } from "./support/local-only-import.js";

const source = {
  provider: "modelscan",
  sourceKey: "example/project/models",
  sourceRepositoryUrl: "https://github.com/example/project",
} as const;
const issue = example.issues[0]!;
const read = fileReader(readModelScanFindings, source);
const checkout = () =>
  localReportFixture("modelscan.json", source, {
    remote: source.sourceRepositoryUrl,
  });

test("repeated Keras layers share a stable local finding and retain their count", async () => {
  await using fixture = await checkout();
  await writeFile(join(fixture.repository, "encoder.keras"), "");
  await fixture.writeJson({ ...example, issues: [issue, issue] });
  const preview = await localOnlyPreview(fixture, source);
  expect(preview.report).toMatchObject({ issue_count: 2 });
  const stored = await createAndReplayFinding(fixture, preview);
  expect(stored.evidence).toMatchObject({
    title: issue.description,
    severity: "medium",
    description: "Found in archive member config.json.",
    locations: [{ path: "encoder.keras" }],
    source_data: { issue, occurrences: 2 },
  });
  await fixture.writeJson(example);
  const updated = await updateStoredFinding(fixture, stored);
  expect(updated.evidence.source_data).toMatchObject({ occurrences: 1 });
});

test("file and directory scans resolve to the same checkout-relative identity", async () => {
  const scan = (input_path: string, absolute_path: string, source: string) =>
    read({
      summary: { input_path, absolute_path },
      issues: [{ ...issue, source }],
    });
  const path = "models/encoder.h5";
  const {
    findings: [first],
  } = await scan(".", "/project", path);
  expect(first?.evidence.locations?.[0]?.path).toBe(path);
  for (const [input, absolute] of [
    ["./models/", "/project/models"],
    ["models\\", "D:\\project\\models"],
    [path, "/project/models"],
  ] as const) {
    const {
      findings: [row],
    } = await scan(input, absolute, "encoder.h5");
    expect(row?.source_finding_id).toBe(first!.source_finding_id);
  }
  await expect(scan("/models", "/models", path)).rejects.toThrow(
    "relative --path",
  );
  for (const source of ["../encoder.h5", "/encoder.h5", "D:\\encoder.h5"])
    expect(
      (await scan("models", "/project/models", source)).excluded,
    ).toHaveLength(1);
});

test("conflicting issues stay excluded and scan errors remain visible", async () => {
  const errors = [{ description: "Model could not be scanned" }];
  const result = await read({
    ...example,
    issues: [issue, { ...issue, severity: "HIGH" }],
    errors,
  });
  expect(result.findings).toEqual([]);
  expect(result.excluded).toHaveLength(2);
  expect(result.report?.["errors"]).toEqual(errors);
});

test("normalized imports verify the native identity, location and checkout", async () => {
  await using fixture = await checkout();
  await fixture.writeJson(example);
  await expect(fixture.prepare()).rejects.toThrow('"encoder.keras" is not in');
  await writeFile(join(fixture.repository, "encoder.keras"), "");
  const { preview } = await fixture.prepare();
  const reject = (input: typeof preview) =>
    expect(fixture.prepareNormalized(input)).rejects.toThrow("native issue");
  const moved = structuredClone(preview);
  moved.findings[0]!.evidence.locations = [{ path: "other.keras" }];
  await reject(moved);
  const renamed = structuredClone(preview);
  renamed.findings[0]!.source_finding_id = "other";
  await reject(renamed);
  const foreign = "https://github.com/example/other";
  await expect(
    fixture.prepareNormalized(preview, { sourceRepositoryUrl: foreign }),
  ).rejects.toThrow("does not match");
  fixture.git("remote", "set-url", "origin", foreign);
  await expect(fixture.prepare()).rejects.toThrow("fetch remote");
});

test("a model under a directory link must resolve inside the selected checkout", async () => {
  await using fixture = await checkout();
  await writeFile(join(fixture.root, "encoder.keras"), "synthetic model");
  await symlink(fixture.root, join(fixture.repository, "models"), "junction");
  await fixture.writeJson({
    ...example,
    issues: [{ ...issue, source: `models/${issue.source}` }],
  });
  await expect(fixture.prepare()).rejects.toThrow(
    '"models/encoder.keras" is not in',
  );
});

test.skipIf(process.platform === "win32")(
  "distinguishes literal POSIX filenames from archive members",
  async () => {
    await using fixture = await checkout();
    const source = "layer\\encoder.keras:config.json";
    await fixture.writeJson({ ...example, issues: [{ ...issue, source }] });
    await writeFile(join(fixture.repository, source), "");
    const { preview } = await fixture.prepare();
    const { evidence } = preview.findings[0]!;
    expect(evidence.locations?.[0]?.path).toBe(source);
    await writeFile(join(fixture.repository, "layer\\encoder.keras"), "");
    await expect(fixture.prepare()).rejects.toThrow("Ambiguous");
  },
);
