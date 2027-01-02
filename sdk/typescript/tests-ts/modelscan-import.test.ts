import { expect, spyOn, test } from "bun:test";
import * as fs from "node:fs/promises";
import { join } from "node:path";
import example from "../../../examples/modelscan/report.json";
import {
  createAndReplayFinding,
  expectLookupCancellation,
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

async function checkout() {
  const f = await localReportFixture("modelscan.json", source, {
    remote: source.sourceRepositoryUrl,
  });
  const fileAt = (path: string) => fs.writeFile(join(f.repository, path), "");
  async function locate(source: string, input = ".", root = "/project") {
    await f.writeJson({
      summary: { input_path: input, absolute_path: root },
      issues: [{ ...issue, source }],
    });
    return (await f.prepare()).preview.findings[0]!;
  }
  return { ...f, fileAt, locate };
}

test("rejects contradictory ModelScan counts even with confirmed coverage", async () => {
  await using f = await checkout();
  const summary = { ...example.summary, scanned: { total_scanned: 1 } };
  for (const counts of [
    { total_issues: 1 },
    { total_issues_by_severity: { CRITICAL: 1 } },
    { scanned: { total_scanned: 1, scanned_files: [] } },
    { skipped: { total_skipped: 0, skipped_files: ["file"] } },
    { scanned: { total_scanned: "1" } },
    { scanned: { total_scanned: -1 } },
    { skipped: { total_skipped: 0.5 } },
  ]) {
    await f.writeJson({ summary: { ...summary, ...counts }, issues: [] });
    await expect(f.prepare()).rejects.toThrow(/total_\w+ (must|disagrees)/u);
  }
});

test("checkout, directory and file imports update one finding for repeated layers", async () => {
  await using f = await checkout();
  const path = "models/encoder.keras";
  await fs.mkdir(join(f.repository, "models"));
  await f.fileAt(path);
  const rooted = { ...issue, source: "models/" + issue.source };
  await f.writeJson({ ...example, issues: [rooted] });
  await expect(f.prepare({ sourceRepositoryUrl: undefined })).rejects.toThrow(
    "--source-repository-url",
  );
  const preview = await localOnlyPreview(f, source);
  for (const input of [
    { ...preview, report: undefined },
    { ...preview, read: 0, findings: [] },
  ])
    await expect(f.prepareNormalized(input)).rejects.toThrow(/native JSON/);
  await f.writeJson({ ...example, issues: [rooted, rooted] });
  const stored = await createAndReplayFinding(f);
  expect(stored.evidence).toMatchObject({
    severity: "medium",
    description: "Found in archive member config.json.",
    locations: [{ path }],
    source_data: { issue: rooted, occurrences: 2 },
  });
  for (const scope of ["models\\", path]) {
    const row = await f.locate(issue.source, scope, "D:\\models");
    expect(row.source_finding_id).toBe(stored.sourceFindingId);
  }
  const updated = await updateStoredFinding(f, stored);
  expect(updated.evidence.source_data).toMatchObject({ occurrences: 1 });
  f.git("remote", "remove", "origin");
  await expect(f.prepare()).rejects.toThrow("fetch remote");
});

test("cancelling a model lookup stops further filesystem checks", async () => {
  await using f = await checkout();
  const path = join(f.repository, "models");
  await fs.symlink(f.repository, path, "junction");
  const summary = { ...example.summary, input_path: "models" };
  await f.writeJson({ ...example, summary });
  const controller = new AbortController();
  using lookups = spyOn(fs, "realpath");
  await expectLookupCancellation("lstat", path, controller, () =>
    f.prepare({ signal: controller.signal }),
  );
  expect(lookups.mock.calls.map(([file]) => file)).not.toContain(path);
});

test("a single-file report only splits at the selected filename", async () => {
  await using f = await checkout();
  const file = "encoder.pt";
  await f.fileAt(file);
  const member = "layer:".repeat(10_000) + "weights.pkl";
  const { evidence } = await f.locate(file + ":" + member, file);
  expect(evidence.locations).toEqual([{ path: file, line: null }]);
  expect(evidence.description).toContain(member);
  await expect(f.locate(file + ".bak", file)).rejects.toThrow(/input file/);
});

test("a missing directory rules out longer archive names", async () => {
  await using f = await checkout();
  using lookups = spyOn(fs, "lstat");
  await expect(f.locate("missing/a:b:c:weights.pkl")).rejects.toThrow(/not in/);
  const missing = join(f.repository, "missing");
  const calls = lookups.mock.calls.filter(([path]) => path === missing);
  expect(calls).toHaveLength(1);
});

test("rejects absolute inputs, traversal and links outside the checkout", async () => {
  await using f = await checkout();
  const { locate, fileAt, repository, root } = f;
  await fs.mkdir(join(repository, "models"));
  await fileAt("models/C");
  await fileAt("models/\uFFFD.pkl");
  const malformed = "models/\uD800.pkl";
  await expect(locate(malformed)).rejects.toThrow(/Unicode/);
  await expect(locate("\uFFFD.pkl", malformed)).rejects.toThrow(/Unicode/);
  await expect(locate("C", "/models")).rejects.toThrow(/input_path/);
  for (const source of ["C:/model.pkl", "/C", "../models/C"])
    await expect(locate(source, "models")).rejects.toThrow(
      /relative paths|not in the checkout/,
    );
  await fs.symlink(
    join(repository, "models"),
    join(repository, "alias"),
    "junction",
  );
  const alias = await locate("alias/C");
  expect(alias.evidence.locations?.[0]?.path).toBe("alias/C");
  const link = process.platform === "win32" ? "link" : "encoder.pt:link";
  await fileAt("encoder.pt");
  await fs.symlink(root, join(repository, link), "junction");
  // An escaping directory invalidates the source even if the child is missing.
  await expect(locate(link + "/" + issue.source)).rejects.toThrow(/outside/);
  await fs.writeFile(join(root, "encoder.keras"), "");
  await expect(locate(link + "/" + issue.source)).rejects.toThrow(/outside/);
});

test.skipIf(process.platform !== "linux")(
  "rejects a link whose raw target decodes to a different file",
  async () => {
    await using f = await checkout();
    const raw = Buffer.concat([
      Buffer.from(f.repository + "/"),
      Buffer.from([255]),
    ]);
    await fs.mkdir(raw);
    await fs.symlink(raw, join(f.repository, "encoder.pt"));
    await f.fileAt("\uFFFD");
    await expect(f.locate("encoder.pt")).rejects.toThrow(/UTF-8/);
  },
);

test.skipIf(process.platform === "win32")(
  "resolves POSIX names consistently and rejects ambiguous archive members",
  async () => {
    await using f = await checkout();
    const { locate, fileAt, repository } = f;
    await fs.mkdir(join(repository, "models"));
    for (const name of ["~x.pkl", "x:layer.pkl"]) {
      const path = "models/" + name;
      await fileAt(path);
      const row = await locate(path);
      expect(row.evidence.locations?.[0]?.path).toBe(path);
      for (const scope of ["models", path]) {
        const { source_finding_id } = await locate(name, scope);
        expect(source_finding_id).toBe(row.source_finding_id);
      }
    }
    const model = "layer\\encoder.pt";
    const literal = model + ":x:y.pkl";
    await fileAt(literal);
    expect((await locate(literal)).evidence.locations?.[0]?.path).toBe(literal);
    const member = model + ":layer/.:weights.pkl";
    await fileAt(model + ":layer");
    await expect(locate(member)).rejects.toThrow(/not in/);
    await fileAt(model);
    expect((await locate(member)).evidence.locations?.[0]?.path).toBe(model);
    await fs.symlink("z".repeat(256), join(repository, model + ":x"));
    await expect(locate(literal)).rejects.toThrow("Ambiguous");
    await fs.mkdir(join(repository, model + ":dir"));
    for (const suffix of [":layer\\..\\weights.pkl", ":dir/..:weights.pkl"]) {
      await fileAt(model + suffix);
      await expect(locate(model + suffix)).rejects.toThrow("Ambiguous");
    }
  },
);
