import { copyCompletedScanFixture } from "./plugin-root.js";
import {
  readFile,
  mkdir,
  mkdtemp,
  rm,
  symlink,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, test } from "bun:test";
import {
  diffScanFindings,
  findingIdentityKey,
  tryLoadScanDiffFromPath,
} from "../src/scan-diff.js";
import { CodexSecurityError } from "../src/errors.js";

const fixtureRoot = join(import.meta.dir, "fixtures", "scan-diff");
const scanBPath = join(fixtureRoot, "scan-b");

describe("scan finding identity", () => {
  test("uses findingId and ignores blank values", () => {
    expect(
      findingIdentityKey({ findingId: "csf_852f90d6e1177502ff113d4a" }),
    ).toBe("csf_852f90d6e1177502ff113d4a");
    expect(findingIdentityKey({ findingId: "  csf_1  " })).toBe("csf_1");
    expect(findingIdentityKey({ findingId: "   " })).toBeUndefined();
    expect(findingIdentityKey({ title: "No identity" })).toBeUndefined();
  });
});

describe("diffScanFindings", () => {
  test("does not treat a rewritten title as a new finding", () => {
    const diff = diffScanFindings(
      {
        scanId: "before",
        findings: [
          {
            findingId: "csf_aaaaaaaaaaaaaaaaaaaaaaaa",
            occurrenceId: "occ_before",
            title: "Original title",
            severity: { level: "high" },
            locations: [{ path: "src/a.ts", startLine: 1 }],
          },
        ],
      },
      {
        scanId: "after",
        findings: [
          {
            findingId: "csf_aaaaaaaaaaaaaaaaaaaaaaaa",
            occurrenceId: "occ_after",
            title: "Completely rewritten title",
            severity: { level: "high" },
            locations: [{ path: "src/a.ts", startLine: 4 }],
          },
        ],
      },
    );
    expect(diff.summary).toEqual({ new: 0, not_observed: 0, persisting: 1 });
    expect(diff.findings).toEqual([
      {
        status: "persisting",
        findingId: "csf_aaaaaaaaaaaaaaaaaaaaaaaa",
        title: "Completely rewritten title",
        severity: "high",
        path: "src/a.ts",
        beforeOccurrenceId: "occ_before",
        afterOccurrenceId: "occ_after",
      },
    ]);
  });

  test("groups multiple occurrences that share a findingId", () => {
    const diff = diffScanFindings(
      {
        scanId: "before",
        findings: [
          { findingId: "csf_1", occurrenceId: "occ_a1", title: "One" },
          { findingId: "csf_1", occurrenceId: "occ_a2", title: "One" },
        ],
      },
      {
        scanId: "after",
        findings: [
          { findingId: "csf_1", occurrenceId: "occ_b1", title: "One" },
        ],
      },
    );
    expect(diff.summary.persisting).toBe(1);
    expect(diff.findings[0]).toMatchObject({
      status: "persisting",
      beforeOccurrenceIds: ["occ_a1", "occ_a2"],
      afterOccurrenceId: "occ_b1",
    });
  });

  test("rejects a diff of the same scan", () => {
    expect(() =>
      diffScanFindings(
        { scanId: "scan_same", findings: [] },
        { scanId: "scan_same", findings: [] },
      ),
    ).toThrow(CodexSecurityError);
  });

  test("treats findings without findingId as unmatched", () => {
    const diff = diffScanFindings(
      {
        scanId: "before",
        findings: [{ occurrenceId: "occ_only_before", title: "Orphan" }],
      },
      {
        scanId: "after",
        findings: [{ occurrenceId: "occ_only_after", title: "Orphan" }],
      },
    );
    expect(diff.summary).toEqual({ new: 1, not_observed: 1, persisting: 0 });
  });
});

describe("saved scan fixtures", () => {
  const tempDirs: string[] = [];
  afterEach(async () => {
    await Promise.all(
      tempDirs.splice(0).map((directory) => rm(directory, { recursive: true })),
    );
  });

  test("loads findings.json from a scan directory or file", async () => {
    const directory = await mkdtemp(join(tmpdir(), "scan-diff-"));
    tempDirs.push(directory);
    await copyCompletedScanFixture(directory);
    const fromDirectory = await tryLoadScanDiffFromPath(directory, fixtureRoot);
    const fromFile = await tryLoadScanDiffFromPath(
      join(scanBPath, "findings.json"),
      fixtureRoot,
    );
    expect(fromDirectory?.scanId).toBe("scan_example_001");
    expect(fromDirectory?.findings).toHaveLength(1);
    expect(fromDirectory?.completionVerified).toBe(true);
    const findingsPath = join(directory, "findings.json");
    expect(await tryLoadScanDiffFromPath(findingsPath, directory)).toEqual(
      fromDirectory,
    );
    const manifestPath = join(directory, "scan-manifest.json");
    const manifest = JSON.parse(await readFile(manifestPath, "utf8"));
    manifest.scan.status = "interrupted";
    await writeFile(manifestPath, JSON.stringify(manifest));
    for (const path of [directory, findingsPath])
      await expect(tryLoadScanDiffFromPath(path, directory)).rejects.toThrow();
    manifest.scan.status = "completed";
    await writeFile(manifestPath, JSON.stringify(manifest));
    await writeFile(
      findingsPath,
      JSON.stringify({ scanId: manifest.scan.id, findings: [] }),
    );
    await expect(
      tryLoadScanDiffFromPath(directory, directory),
    ).rejects.toThrow();
    expect(fromFile?.completionVerified).toBe(false);
    expect(fromFile?.scanId).toBe("scan_diff_fixture_b");
    expect(fromFile?.findings.map(findingIdentityKey)).toEqual([
      "csf_852f90d6e1177502ff113d4a",
      "csf_222222222222222222222222",
    ]);
  });

  test("reads the selected scan directory when a parent follows a directory link", async () => {
    const directory = await mkdtemp(
      join(tmpdir(), "codex-security-scan-diff-"),
    );
    tempDirs.push(directory);
    const physical = join(directory, "physical");
    const child = join(physical, "child");
    await mkdir(child, { recursive: true });
    const link = join(directory, "link");
    await symlink(
      child,
      link,
      process.platform === "win32" ? "junction" : "dir",
    );
    for (const [parent, scanId] of [
      [directory, "lexical"],
      [physical, "physical"],
    ] as const) {
      await writeFile(
        join(parent, "findings.json"),
        JSON.stringify({ scanId, findings: [] }),
      );
    }
    const scan = await tryLoadScanDiffFromPath(
      `${link}/../findings.json`,
      directory,
    );
    expect(scan?.scanId).toBe(
      process.platform === "win32" ? "lexical" : "physical",
    );
  });

  test("leaves bare scan identifiers to the workbench even when a directory has the same name", async () => {
    expect(
      await tryLoadScanDiffFromPath("scan-a", fixtureRoot),
    ).toBeUndefined();
  });

  test("rejects a missing filesystem scan", async () => {
    await expect(
      tryLoadScanDiffFromPath("./missing-scan", fixtureRoot),
    ).rejects.toThrow(/was not found/);
  });

  test("rejects invalid findings JSON", async () => {
    const directory = await mkdtemp(
      join(tmpdir(), "codex-security-scan-diff-"),
    );
    tempDirs.push(directory);
    const path = join(directory, "findings.json");
    await writeFile(path, "{");
    await expect(tryLoadScanDiffFromPath(path, directory)).rejects.toThrow(
      /Could not parse findings/,
    );
    await writeFile(path, JSON.stringify({ findings: ["nope"] }));
    await expect(tryLoadScanDiffFromPath(path, directory)).rejects.toThrow(
      /invalid finding/,
    );
    await writeFile(path, JSON.stringify({ findings: [] }));
    await expect(tryLoadScanDiffFromPath(path, directory)).rejects.toThrow(
      /does not contain a scan ID/,
    );
    const records = { scanId: "after", targetId: "other", findings: [] };
    for (const metadata of [
      { documentType: "codex-security.coverage", schemaVersion: "1.0" },
      { documentType: "codex-security.findings", schemaVersion: "2.0" },
    ]) {
      await writeFile(path, JSON.stringify({ ...records, ...metadata }));
      await expect(tryLoadScanDiffFromPath(path, directory)).rejects.toThrow(
        /unsupported findings document/,
      );
    }
    await writeFile(path, JSON.stringify(records));
    const after = await tryLoadScanDiffFromPath(path, directory);
    expect(() =>
      diffScanFindings(
        { ...records, scanId: "before", targetId: "repo" },
        after!,
      ),
    ).toThrow(/same target/);
  });
});
