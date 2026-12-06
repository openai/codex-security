import { join } from "node:path";
import { describe, expect, test } from "bun:test";
import { main } from "../src/cli.js";
import type { JsonObject } from "../src/config.js";
import {
  SCAN_DIFF_IDENTITY_FIELD,
  SCAN_DIFF_IDENTITY_RULE,
} from "../src/scan-diff.js";
import { dependencies } from "./cli-fixtures.js";
import { captureCli } from "./support/cli-run.js";
import { rejecting, throwing } from "./support/errors.js";

const fixtureRoot = join(import.meta.dir, "fixtures", "scan-diff");
const scanA = join(fixtureRoot, "scan-a", "findings.json");
const scanB = join(fixtureRoot, "scan-b", "findings.json");

describe("CLI scans diff", () => {
  test("rejects a provisional directory even if it contains findings", async () => {
    const stderr = captureCli(main, "stderr");
    expect(
      await stderr.run(
        ["scans", "diff", scanA, join(fixtureRoot, "scan-b"), "--json"],
        dependencies({ currentDirectory: fixtureRoot }),
      ),
    ).toBe(2);
    expect(stderr.text()).toContain("scan-manifest.json");
  });

  test("diffs fixture findings files without the workbench or model", async () => {
    const calls: Array<readonly string[]> = [];
    const stdout = captureCli(main, "stdout");
    const deps = dependencies({
      currentDirectory: fixtureRoot,
      onWorkbench: (args) => {
        calls.push(args);
        return {};
      },
      onMatch: rejecting("scan diff must not call the model"),
    });
    deps.createSecurity = throwing("scan diff must not initialize Codex");
    expect(
      await stdout.run(["scans", "diff", scanA, scanB, "--json"], deps),
    ).toBe(0);
    expect(calls).toEqual([]);
    expect(JSON.parse(stdout.text())).toEqual({
      completionVerified: false,
      beforeScanId: "scan_diff_fixture_a",
      afterScanId: "scan_diff_fixture_b",
      identity: {
        field: SCAN_DIFF_IDENTITY_FIELD,
        rule: SCAN_DIFF_IDENTITY_RULE,
      },
      summary: { new: 1, not_observed: 1, persisting: 1 },
      findings: [
        {
          status: "new",
          findingId: "csf_222222222222222222222222",
          title: "Comment bodies are rendered without escaping",
          severity: "medium",
          path: "src/comments.py",
          afterOccurrenceId: "occ_dddddddddddddddddddddddd",
        },
        {
          status: "not_observed",
          findingId: "csf_111111111111111111111111",
          title: "User filters are concatenated into SQL",
          severity: "critical",
          path: "src/query.py",
          beforeOccurrenceId: "occ_bbbbbbbbbbbbbbbbbbbbbbbb",
        },
        {
          status: "persisting",
          findingId: "csf_852f90d6e1177502ff113d4a",
          title: "Archive extraction writes outside the output directory",
          severity: "high",
          path: "src/extract.py",
          beforeOccurrenceId: "occ_aaaaaaaaaaaaaaaaaaaaaaaa",
          afterOccurrenceId: "occ_cccccccccccccccccccccccc",
        },
      ],
    });
  });

  test("matches rewritten descriptions when diffing saved scan IDs", async () => {
    const calls: Array<readonly string[]> = [];
    const stdout = captureCli(main, "stdout");
    const beforeFindings = [
      {
        findingId: "csf_aaaaaaaaaaaaaaaaaaaaaaaa",
        occurrenceId: "occ_before",
        title: "Original title",
        severity: { level: "high" },
        locations: [{ path: "src/a.ts", startLine: 1 }],
      },
    ];
    const afterFindings = [
      {
        findingId: "csf_aaaaaaaaaaaaaaaaaaaaaaaa",
        occurrenceId: "occ_after",
        title: "Completely rewritten title",
        severity: { level: "high" },
        locations: [{ path: "src/a.ts", startLine: 4 }],
      },
    ];
    expect(
      await stdout.run(
        ["scans", "diff", "scan-before", "scan-after", "--json"],
        dependencies({
          onWorkbench: (args): JsonObject => {
            calls.push(args);
            const scanId = args[2] ?? "";
            return {
              scan: {
                scanId,
                progress: { status: "complete" },
                // A reused output directory now belongs to a different saved scan.
                scanDir: join(fixtureRoot, "scan-a"),
                findings:
                  scanId === "scan-before" ? beforeFindings : afterFindings,
              },
            };
          },
          onMatch: rejecting("scan diff must not call the model"),
        }),
      ),
    ).toBe(0);
    expect(calls).toEqual([
      ["get-scan", "--scan-id", "scan-before"],
      ["get-scan", "--scan-id", "scan-after"],
    ]);
    expect(JSON.parse(stdout.text())).toMatchObject({
      completionVerified: true,
      beforeScanId: "scan-before",
      afterScanId: "scan-after",
      summary: { new: 0, not_observed: 0, persisting: 1 },
      findings: [
        {
          status: "persisting",
          findingId: "csf_aaaaaaaaaaaaaaaaaaaaaaaa",
          title: "Completely rewritten title",
        },
      ],
    });
  });

  test("renders a human-readable diff in the terminal", async () => {
    const stdout = captureCli(main, "stdout", true);
    expect(
      await stdout.run(
        ["scans", "diff", scanA, scanB],
        dependencies({
          currentDirectory: fixtureRoot,
          onWorkbench: throwing("fixture diffs must not use the workbench"),
          onMatch: rejecting("scan diff must not call the model"),
        }),
      ),
    ).toBe(0);
    expect(stdout.text()).toContain("SCAN DIFF");
    expect(stdout.text()).toContain("findingId");
    expect(stdout.text()).toContain("completion is unverified");
    for (const status of ["new", "not observed", "persisting"]) {
      expect(stdout.text()).toContain(`1 ${status}`);
    }
    expect(stdout.text()).toContain(
      "Archive extraction writes outside the output directory",
    );
    expect(stdout.text()).toContain(
      "Comment bodies are rendered without escaping",
    );
    expect(stdout.text()).toContain("User filters are concatenated into SQL");
  });

  test("renders a saved finding without a severity in the terminal", async () => {
    const stdout = captureCli(main, "stdout", true);
    const code = await stdout.run(
      ["scans", "diff", "scan-before", "scan-after"],
      dependencies({
        onWorkbench: (args) => ({
          scan: {
            scanId: args[2]!,
            progress: { status: "complete" },
            findings:
              args[2] === "scan-before"
                ? []
                : [{ findingId: "csf_1", title: "Legacy finding" }],
          },
        }),
      }),
    );
    expect(code).toBe(0);
    expect(stdout.text()).toContain("Legacy finding");
    expect(stdout.text()).not.toContain("undefined");
  });

  test("rejects saved scans from different targets", async () => {
    const stderr = captureCli(main, "stderr");
    const code = await stderr.run(
      ["scans", "diff", "before", "after", "--json"],
      dependencies({
        onWorkbench: (args) => ({
          scan: {
            scanId: args[2]!,
            contract: { target: { targetId: args[2]! } },
            progress: { status: "complete" },
            findings: [],
          },
        }),
      }),
    );
    expect(code).toBe(2);
    expect(stderr.text()).toContain("same target");
  });

  test("reports an incomplete saved scan without calling the model", async () => {
    const stderr = captureCli(main, "stderr");
    expect(
      await stderr.run(
        ["scans", "diff", "running-scan", "scan-after"],
        dependencies({
          onWorkbench: () => ({
            scan: {
              scanId: "running-scan",
              progress: { status: "running" },
              findings: [],
            },
          }),
          onMatch: rejecting("scan diff must not call the model"),
        }),
      ),
    ).toBe(2);
    expect(stderr.text()).toContain("Scan running-scan is not complete.");
  });

  test("pages truncated workbench findings", async () => {
    const calls: Array<readonly string[]> = [];
    const stdout = captureCli(main, "stdout");
    expect(
      await stdout.run(
        ["scans", "diff", "scan-before", "scan-after", "--json"],
        dependencies({
          onWorkbench: (args): JsonObject => {
            calls.push(args);
            if (args[0] === "list-findings") {
              return {
                findingsPage: {
                  findings: [
                    {
                      findingId: "csf_paged",
                      occurrenceId: "occ_after",
                      title: "Paged finding",
                    },
                  ],
                },
              };
            }
            const scanId = args[2] ?? "";
            return {
              scan: {
                scanId,
                progress: { status: "complete" },
                findingsTruncated: scanId === "scan-after",
                findings:
                  scanId === "scan-before"
                    ? [
                        {
                          findingId: "csf_paged",
                          occurrenceId: "occ_before",
                          title: "Paged finding",
                        },
                      ]
                    : [
                        {
                          findingId: "csf_truncated",
                          title: "Should be replaced by the paged list",
                        },
                      ],
              },
            };
          },
        }),
      ),
    ).toBe(0);
    expect(calls.map((args) => args[0])).toEqual([
      "get-scan",
      "get-scan",
      "list-findings",
    ]);
    expect(JSON.parse(stdout.text()).summary).toEqual({
      new: 0,
      not_observed: 0,
      persisting: 1,
    });
  });
});
