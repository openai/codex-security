import { expect, test } from "bun:test";
import { indexLeadReports, type LeadReport } from "../src/lead-reports.js";
import { checkLeadEvidence, sarifLeadContext } from "../src/sarif-leads.js";

test("an uncited release can connect aliases, regardless of report order", () => {
  const aliases = [
    ["CVE-A", "X"],
    ["x", "Y"],
    ["CVE-B", "y"],
  ];
  for (const groups of [aliases, aliases.toReversed()]) {
    const results = groups.map(([id], result) => ({ ruleId: id!, result }));
    const inputs = indexLeadReports(
      new Map<string, LeadReport>([
        [
          "osv",
          {
            hasScores: false,
            matches: groups.map((ids) => ({ ids, copies: [] })),
            runs: [results],
          },
        ],
      ]),
    );
    const ends = [results[0]!, results[2]!].map((row) => ({
      report: "osv",
      run: 0,
      ...row,
    }));
    expect(() => inputs.resolveChain(ends)).toThrow("same advisory");
  }
});

test("the same scanner rule can match two independent defects", () => {
  const results = [0, 1].map((result) => ({ result, ruleId: "example.rule" }));
  const inputs = indexLeadReports(
    new Map([["scanner", { sha256: "a".repeat(64), runs: [results] }]]),
  );
  expect(
    inputs.resolveChain(
      results.map((row) => ({ report: "scanner", run: 0, ...row })),
    ),
  ).toHaveLength(2);
});

test("an indexed OpenGrep result requires evidence at its literal source path and lines", () => {
  const locations = [
    {
      physicalLocation: {
        artifactLocation: { index: 0 },
        region: { startLine: 9, endLine: 10 },
      },
    },
  ];
  const path = "src/views/%20.ts";
  const location = { uri: path, uriBaseId: "%SRCROOT%" };
  const run = { artifacts: [{ location }] };
  const { sites } = sarifLeadContext({ locations }, run, "OpenGrep");
  expect(() => checkLeadEvidence(sites, [{ path, startLine: 11 }])).toThrow(
    "src/views/%20.ts:9",
  );
  checkLeadEvidence(sites, [{ path, startLine: 10 }]);

  const remote = {
    ...run,
    originalUriBaseIds: { "%SRCROOT%": { uri: "file:///elsewhere/" } },
  };
  expect(
    sarifLeadContext({ locations }, remote, "OpenGrep").sites,
  ).toBeUndefined();
});
