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

test("checkout, directory and file imports update one finding for repeated layers", async () => {
  await using fixture = await checkout();
  const path = "models/encoder.keras";
  await mkdir(join(fixture.repository, "models"));
  await writeFile(join(fixture.repository, path), "");
  const errors = [{ description: "Model could not be scanned" }];
  const rooted = { ...issue, source: "models/" + issue.source };
  await fixture.writeJson({ ...example, issues: [rooted, rooted], errors });
  const preview = await localOnlyPreview(fixture, source);
  expect(preview.report).toMatchObject({ issue_count: 2, errors });
  for (const input of [
    { ...preview, report: undefined },
    { ...preview, read: 0, findings: [] },
  ])
    await expect(fixture.prepareNormalized(input)).rejects.toThrow(
      "native JSON report",
    );
  const stored = await createAndReplayFinding(fixture);
  expect(stored.evidence).toMatchObject({
    title: issue.description,
    severity: "medium",
    description: "Found in archive member config.json.",
    locations: [{ path }],
    source_data: { issue: rooted, occurrences: 2 },
  });
  for (const input_path of ["models\\", path]) {
    await fixture.writeJson({
      ...example,
      summary: { input_path, absolute_path: "D:\\project\\models" },
    });
    const [row] = (await fixture.prepare()).preview.findings;
    expect(row?.source_finding_id).toBe(stored.sourceFindingId);
  }
  const updated = await updateStoredFinding(fixture, stored);
  expect(updated.evidence.source_data).toMatchObject({ occurrences: 1 });
  fixture.git("remote", "remove", "origin");
  await expect(fixture.prepare()).rejects.toThrow("fetch remote");
  await fixture.writeJson({
    ...example,
    summary: { input_path: "/models", absolute_path: "/models" },
  });
  await expect(fixture.prepare()).rejects.toThrow(
    "checkout-relative input_path",
  );
});

test("a single-file report splits at the selected filename and rejects other sources", async () => {
  await using fixture = await checkout();
  const filename = "encoder.pt";
  await writeFile(join(fixture.repository, filename), "");
  const member = "layer:".repeat(10_000) + "weights.pkl";
  const report = (source: string) =>
    fixture.writeJson({
      summary: { ...example.summary, input_path: filename },
      issues: [{ ...issue, source }],
    });
  await report(filename + ":" + member);
  const [finding] = (await fixture.prepare()).preview.findings;
  expect(finding?.evidence).toMatchObject({
    locations: [{ path: filename }],
    description: "Found in archive member " + member + ".",
  });
  await report(filename + ".bak:" + member);
  await expect(fixture.prepare()).rejects.toThrow("ModelScan input file");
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

test("a directory scope cannot turn absolute paths or traversal into local matches", async () => {
  await using fixture = await checkout();
  await mkdir(join(fixture.repository, "models"));
  await writeFile(join(fixture.repository, "models", "C"), "");
  for (const source of ["C:/model.pkl", "/C", "../models/C"]) {
    await fixture.writeJson({
      summary: { ...example.summary, input_path: "models" },
      issues: [{ ...issue, source }],
    });
    await expect(fixture.prepare()).rejects.toThrow(
      /relative paths|selected ModelScan checkout/,
    );
  }
});

test.skipIf(process.platform === "win32")(
  "keeps POSIX file identities across checkout, directory and file scopes",
  async () => {
    await using fixture = await checkout();
    await mkdir(join(fixture.repository, "models"));
    for (const name of ["~x.pkl", "x:layer.pkl"]) {
      const path = "models/" + name;
      await writeFile(join(fixture.repository, path), "");
      const ids = new Set<string>();
      for (const input_path of [".", "models", path]) {
        await fixture.writeJson({
          summary: { ...example.summary, input_path },
          issues: [{ ...issue, source: input_path === "." ? path : name }],
        });
        const [finding] = (await fixture.prepare()).preview.findings;
        expect(finding?.evidence.locations?.[0]?.path).toBe(path);
        ids.add(finding!.source_finding_id);
      }
      expect(ids.size).toBe(1);
    }
  },
);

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
