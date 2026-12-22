import { describe, expect, test } from "bun:test";
import { mkdir, rm, symlink, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { ScanResult, type SeverityLevel } from "../src/index.js";
import { deferredReviewCount } from "../src/result.js";
import { fakeResult } from "./cli-fixtures.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";

const { manifest, findings, review, mode, threadId, turnResult } = fakeResult();
const options = { manifest, findings, review, mode, threadId, turnResult };

test.each([-1, 1.5, Number.MAX_SAFE_INTEGER + 1, true, "3", null])(
  "ignores invalid deferred counts in older review metadata (%p)",
  (count) => {
    const legacy = { ...review };
    Object.assign(legacy, { deferredCount: count });
    expect(deferredReviewCount(legacy)).toBeUndefined();
  },
);

describe("ScanResult", () => {
  test("resolves explicit and manifest metadata independently before legacy coverage", () => {
    const inline = {
      ...manifest,
      scan: {
        ...manifest.scan,
        mode: "diff" as const,
        review: { excludedPaths: ["vendor"] },
      },
    };
    const input = {
      manifest: inline,
      findings,
      threadId,
      turnResult,
      scanDir: "/tmp/scan",
    };
    expect(new ScanResult(input).mode).toBe("diff");
    const overridden = new ScanResult({ ...input, mode });
    expect(overridden.mode).toBe(mode);
    expect(overridden.toJSON().review).toEqual(inline.scan.review);
    expect(new ScanResult({ ...input, review }).review).toEqual(review);
  });

  test("identifies missing result metadata without dereferencing absent coverage", () => {
    const legacy = {
      manifest,
      findings,
      threadId,
      turnResult,
      scanDir: "/tmp/scan",
    };
    expect(() => new ScanResult({ ...legacy, review })).toThrow("scan mode");
    expect(() => new ScanResult({ ...legacy, mode })).toThrow(
      "review metadata",
    );
  });

  test("distinguishes an empty legacy deferred list from an unreported count", () => {
    expect(fakeResult().toJSON()["review"]).toEqual({
      excludedPaths: [],
      deferredCount: 0,
    });
    const inline = new ScanResult({
      ...options,
      review: { excludedPaths: [] },
      scanDir: "/tmp/scan",
    });
    expect(inline.toJSON()["review"]).toEqual({ excludedPaths: [] });
  });

  test("validates the threshold even when there are no findings", () => {
    expect(() =>
      fakeResult().hasFindingsAtOrAbove("hihg" as SeverityLevel),
    ).toThrow("Unknown severity threshold");
  });
  test("evaluates a severity threshold without filtering findings or changing serialization", () => {
    const result = fakeResult(["informational", "medium"]);
    expect(result.hasFindingsAtOrAbove("high")).toBe(false);
    expect(result.hasFindingsAtOrAbove("medium")).toBe(true);
    expect(result.hasFindingsAtOrAbove("low")).toBe(true);
    expect(fakeResult(["informational"]).hasFindingsAtOrAbove("low")).toBe(
      false,
    );
    expect(
      fakeResult(["informational"]).hasFindingsAtOrAbove("informational"),
    ).toBe(true);
    expect(fakeResult([]).hasFindingsAtOrAbove("informational")).toBe(false);
    expect(result.toJSON()["findings"]).toMatchObject({
      findings: [
        { severity: { level: "informational" } },
        { severity: { level: "medium" } },
      ],
    });
  });

  test("serializes the estimated cost range and the model that produced it", () => {
    const result = fakeResult([], undefined, {
      input_tokens: 1_250,
      cached_input_tokens: 200,
      output_tokens: 30,
    });
    expect(JSON.parse(JSON.stringify(result))).toMatchObject({
      turn: { model: "gpt-5.6-sol" },
      cost: {
        estimatedUsd: 0.00625,
        estimatedUsdRange: { min: 0.00625, max: 0.014675, context: "unknown" },
      },
    });
  });

  test("retained model content only gets a Markdown path when the caller verifies the export", async () => {
    await using fixture = await scopedTemporaryDirectory("model-");
    const scanDir = fixture.path;
    const threatModel = {
      format: "markdown" as const,
      content: "# Component model\n",
      scope: { includePaths: ["services/api"] },
      origin: "generated" as const,
    };
    const retained = {
      ...options,
      scanDir,
      manifest: { ...manifest, scan: { ...manifest.scan, threatModel } },
    };
    const original = join(scanDir, "artifacts", "01_context");
    await mkdir(original, { recursive: true });
    await writeFile(join(original, "threat_model.md"), "# Legacy model\n");
    const legacy = new ScanResult({ ...options, scanDir });
    expect(legacy.toJSON()).toMatchObject({
      threatModel: null,
      threatModelPath: null,
    });
    const path = join(scanDir, "threatmodel.md");
    await writeFile(path, "# Earlier model\n");
    expect(new ScanResult(retained).toJSON()).toMatchObject({
      threatModel,
      threatModelPath: null,
    });
    await writeFile(path, threatModel.content);
    const result = new ScanResult({ ...retained, threatModelPath: path });
    expect(result.pluginVersion).toBe(manifest.scan.producer.version);
    expect(result.manifestPath).toBe(join(scanDir, "scan-manifest.json"));
    expect(result.toJSON()).toMatchObject({
      scanDir,
      threadId,
      threatModel,
      threatModelPath: path,
      artifactsDir: join(scanDir, "artifacts"),
      cost: null,
    });
  });

  test("discovers only a regular SARIF export and respects an explicit absent result", async () => {
    await using fixture = await scopedTemporaryDirectory("sarif-");
    const scanDir = fixture.path;
    const file = join(scanDir, "exports", "results.sarif");
    const result = (sarifPath?: null) =>
      new ScanResult({ ...options, scanDir, sarifPath }).toJSON()["sarifPath"];
    await mkdir(file, { recursive: true });
    expect(result()).toBeNull();
    await rm(file, { recursive: true });
    await writeFile(file, "{}");
    expect(result()).toBe(file);
    expect(result(null)).toBeNull();
    if (process.platform !== "win32") {
      await rm(file);
      await symlink("results.sarif", file);
      expect(result()).toBeNull();
    }
  });
});
