import { expect, test } from "bun:test";
import { mkdir, symlink, writeFile } from "node:fs/promises";
import { join } from "node:path";
import example from "../../../examples/modelscan/report.json";
import {
  createAndReplayFinding,
  localReportFixture,
  updateStoredFinding,
} from "./external-findings-local-helpers.js";
import { localOnlyPreview } from "./support/local-only-import.js";

const source = {
  provider: "modelscan",
  sourceKey: "example/project/models",
  sourceRepositoryUrl: "https://github.com/example/project",
} as const;
const issue = example.issues[0]!;
const checkout = () =>
  localReportFixture("modelscan.json", source, {
    remote: source.sourceRepositoryUrl,
  });

test("repeated Keras layers share a stable local finding and retain their count", async () => {
  await using fixture = await checkout();
  await writeFile(join(fixture.repository, "encoder.keras"), "");
  const errors = [{ description: "Model could not be scanned" }];
  await fixture.writeJson({ ...example, issues: [issue, issue], errors });
  const preview = await localOnlyPreview(fixture, source);
  expect(preview.report).toMatchObject({ issue_count: 2, errors });
  await expect(fixture.prepareNormalized(preview)).rejects.toThrow(
    "native JSON report",
  );
  const stored = await createAndReplayFinding(fixture);
  expect(stored.evidence).toMatchObject({
    title: issue.description,
    severity: "medium",
    description: "Found in archive member config.json.",
    locations: [{ path: "encoder.keras" }],
    source_data: { issue, occurrences: 2 },
  });
  await fixture.writeJson({
    ...example,
    summary: {
      input_path: "encoder.keras",
      absolute_path: "/project/encoder.keras",
    },
  });
  const updated = await updateStoredFinding(fixture, stored);
  expect(updated.evidence.source_data).toMatchObject({ occurrences: 1 });
});

test("file and directory scans resolve to the same checkout-relative identity", async () => {
  await using fixture = await checkout();
  const path = "models/encoder.h5";
  const { repository } = fixture;
  await mkdir(join(repository, "models"));
  await writeFile(join(repository, path), "");
  const ids = new Set();
  for (const [input_path, source] of [
    [".", path],
    ["models\\", "encoder.h5"],
    [path, "encoder.h5"],
  ]) {
    await fixture.writeJson({
      summary: { input_path, absolute_path: "D:\\project\\models" },
      issues: [{ ...issue, source }],
    });
    const [row] = (await fixture.prepare()).preview.findings;
    expect(row?.evidence.locations?.[0]?.path).toBe(path);
    ids.add(row!.source_finding_id);
  }
  expect(ids.size).toBe(1);
  fixture.git("remote", "remove", "origin");
  await expect(fixture.prepare()).rejects.toThrow("fetch remote");
  await fixture.writeJson({
    ...example,
    summary: { input_path: "/models", absolute_path: "/models" },
  });
  await expect(fixture.prepare()).rejects.toThrow("relative --path");
});

test("a model under a directory link must resolve inside the selected checkout", async () => {
  await using fixture = await checkout();
  const directory =
    process.platform === "win32" ? "models" : "encoder.pt:models";
  await writeFile(join(fixture.repository, "encoder.pt"), "");
  await writeFile(join(fixture.root, "encoder.keras"), "synthetic model");
  await symlink(fixture.root, join(fixture.repository, directory), "junction");
  await fixture.writeJson({
    ...example,
    issues: [{ ...issue, source: `${directory}/${issue.source}` }],
  });
  await expect(fixture.prepare()).rejects.toThrow(
    "selected ModelScan checkout",
  );
});

test.skipIf(process.platform === "win32")(
  "distinguishes literal POSIX filenames from archive members",
  async () => {
    await using fixture = await checkout();
    const model = "layer\\encoder.pt";
    const source = model + ":x:y.pkl";
    await fixture.writeJson({ ...example, issues: [{ ...issue, source }] });
    await writeFile(join(fixture.repository, source), "");
    const { preview } = await fixture.prepare();
    const { evidence } = preview.findings[0]!;
    expect(evidence.locations?.[0]?.path).toBe(source);
    await writeFile(join(fixture.repository, model), "");
    await symlink("z".repeat(256), join(fixture.repository, model + ":x"));
    await expect(fixture.prepare()).rejects.toThrow("Ambiguous");
  },
);
