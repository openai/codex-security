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

async function checkout() {
  const fixture = await localReportFixture("modelscan.json", source, {
    remote: source.sourceRepositoryUrl,
  });
  const fileAt = (path: string) =>
    writeFile(join(fixture.repository, path), "");
  async function locate(
    source: string,
    input_path = ".",
    absolute_path = "/project",
  ) {
    await fixture.writeJson({
      summary: { input_path, absolute_path },
      issues: [{ ...issue, source }],
    });
    return (await fixture.prepare()).preview.findings[0]!;
  }
  return { ...fixture, fileAt, locate };
}

test("checkout, directory and file imports update one finding for repeated layers", async () => {
  await using fixture = await checkout();
  const path = "models/encoder.keras";
  await mkdir(join(fixture.repository, "models"));
  await fixture.fileAt(path);
  const rooted = { ...issue, source: "models/" + issue.source };
  await fixture.writeJson({ ...example, issues: [rooted, rooted] });
  await expect(
    fixture.prepare({ sourceRepositoryUrl: undefined }),
  ).rejects.toThrow("--source-repository-url");
  const preview = await localOnlyPreview(fixture, source);
  expect(preview.report?.["issue_count"]).toBe(2);
  for (const input of [
    { ...preview, report: undefined },
    { ...preview, read: 0, findings: [] },
  ])
    await expect(fixture.prepareNormalized(input)).rejects.toThrow(
      "native JSON report",
    );
  const stored = await createAndReplayFinding(fixture);
  expect(stored.evidence).toMatchObject({
    severity: "medium",
    description: "Found in archive member config.json.",
    locations: [{ path }],
    source_data: { issue: rooted, occurrences: 2 },
  });
  for (const scope of ["models\\", path]) {
    const row = await fixture.locate(issue.source, scope, "D:\\models");
    expect(row.source_finding_id).toBe(stored.sourceFindingId);
  }
  const updated = await updateStoredFinding(fixture, stored);
  expect(updated.evidence.source_data).toMatchObject({ occurrences: 1 });
  fixture.git("remote", "remove", "origin");
  await expect(fixture.prepare()).rejects.toThrow("fetch remote");
});

test("a single-file report only splits at the selected filename", async () => {
  await using fixture = await checkout();
  const file = "encoder.pt";
  await fixture.fileAt(file);
  const member = "layer:".repeat(10_000) + "weights.pkl";
  const { evidence } = await fixture.locate(file + ":" + member, file);
  expect(evidence.locations).toEqual([{ path: file, line: null }]);
  expect(evidence.description).toContain(member);
  await expect(fixture.locate(file + ".bak", file)).rejects.toThrow(
    "ModelScan input file",
  );
});

test("rejects absolute inputs, traversal and links outside the checkout", async () => {
  await using fixture = await checkout();
  const { locate, fileAt, repository, root } = fixture;
  await mkdir(join(repository, "models"));
  await fileAt("models/C");
  await fileAt("models/\uFFFD.pkl");
  const malformed = "models/\uD800.pkl";
  await expect(locate(malformed)).rejects.toThrow(/Unicode/);
  await expect(locate("\uFFFD.pkl", malformed)).rejects.toThrow(/Unicode/);
  await expect(locate("C", "/models")).rejects.toThrow(
    "checkout-relative input_path",
  );
  for (const source of ["C:/model.pkl", "/C", "../models/C"])
    await expect(locate(source, "models")).rejects.toThrow(
      /relative paths|selected ModelScan checkout/,
    );
  const link = process.platform === "win32" ? "link" : "encoder.pt:link";
  await fileAt("encoder.pt");
  await writeFile(join(root, "encoder.keras"), "");
  await symlink(root, join(repository, link), "junction");
  await expect(locate(link + "/" + issue.source)).rejects.toThrow(
    "selected ModelScan checkout",
  );
});

test.skipIf(process.platform === "win32")(
  "resolves POSIX names consistently and rejects ambiguous archive members",
  async () => {
    await using fixture = await checkout();
    const { locate, fileAt, repository } = fixture;
    await mkdir(join(repository, "models"));
    for (const name of ["~x.pkl", "x:layer.pkl"]) {
      const path = "models/" + name;
      await fileAt(path);
      const row = await locate(path);
      expect(row.evidence.locations?.[0]?.path).toBe(path);
      for (const scope of ["models", path])
        expect((await locate(name, scope)).source_finding_id).toBe(
          row.source_finding_id,
        );
    }
    const model = "layer\\encoder.pt";
    const literal = model + ":x:y.pkl";
    await fileAt(literal);
    expect((await locate(literal)).evidence.locations?.[0]?.path).toBe(literal);
    await fileAt(model);
    await symlink("z".repeat(256), join(repository, model + ":x"));
    await expect(locate(literal)).rejects.toThrow("Ambiguous");
    await mkdir(join(repository, model + ":dir"));
    for (const suffix of [":layer\\..\\weights.pkl", ":dir/..:weights.pkl"]) {
      await fileAt(model + suffix);
      await expect(locate(model + suffix)).rejects.toThrow("Ambiguous");
    }
  },
);
