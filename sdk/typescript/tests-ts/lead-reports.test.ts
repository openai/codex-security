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

test("an imported finding cites two advisories without making them aliases", () => {
  const cve = "CVE-2099-1234";
  const ghsa = "GHSA-2345-6789-2345";
  const ruleId = "example.rule";
  const results = [
    {
      ruleId,
      context: sarifLeadContext(
        {
          properties: {
            leads: [{ ruleId, cveIds: [cve], advisoryIds: [ghsa] }],
          },
        },
        {},
        "Codex Security",
      ),
    },
    { ruleId: cve },
    { ruleId: ghsa.toLowerCase() },
    { ruleId },
  ].map((row, result) => ({ ...row, result }));
  const inputs = indexLeadReports(
    new Map([["scanner", { sha256: "a".repeat(64), runs: [results] }]]),
  );
  const [chain, left, right, independent] = results.map(
    ({ result, ruleId }) => ({
      report: "scanner",
      run: 0,
      result,
      ruleId,
    }),
  );
  expect(() => inputs.resolveChain([chain!, left!])).toThrow("same advisory");
  expect(() => inputs.resolveChain([chain!, right!])).toThrow("same advisory");
  expect(inputs.resolveChain([left!, right!])).toHaveLength(2);
  expect(inputs.resolveChain([chain!, independent!])).toHaveLength(2);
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
