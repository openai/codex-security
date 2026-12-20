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
    expect(inputs.canChain).toBe(false);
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
            leads: [{ ruleId: ghsa, cveIds: [cve] }],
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
  expect(inputs.canChain).toBe(false);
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

test("alternative attacks in one finding do not establish a longer chain", () => {
  const a = "CVE-2099-1234";
  const b = "CVE-2099-5678";
  const ref = { report: "saved.sarif", run: 0, result: 0, ruleId: "decoder" };
  const cite = (...paths: string[][]) => {
    const context = sarifLeadContext(
      { properties: { leads: paths.map((cveIds) => ({ cveIds })) } },
      { properties: { codexSecurityScanId: "saved" } },
      "Codex Security",
    );
    const input = { sha256: "a".repeat(64), runs: [[{ ...ref, context }]] };
    return indexLeadReports(new Map([[ref.report, input]])).resolveChain([
      ref,
    ])[0]!.citation;
  };
  const c = "CVE-2099-9000";
  expect(cite([a, c], [c], [a, b, c], [b], [c])).toMatchObject({
    cveIds: [],
    advisoryIds: [a, b, c],
  });
  expect(cite([b.toLowerCase()], [b]).cveIds).toEqual([b]);
  expect(cite([], [b])).toMatchObject({ cveIds: [], advisoryIds: [b] });
  for (const ambiguous of [cite([b], [a]), cite([b, a], [a, b])])
    expect(ambiguous).toMatchObject({ cveIds: [], advisoryIds: [a, b] });
});

test("a legacy Codex export does not turn the finding's rule into a cited CVE", () => {
  const ref = {
    report: "old.sarif",
    run: 0,
    result: 0,
    ruleId: "cve-2099-1234",
  };
  const context = sarifLeadContext(
    { ruleId: ref.ruleId },
    {
      automationDetails: { id: "scan_example_001" },
      properties: { codexSecuritySchemaVersion: "1.0" },
    },
    "Codex Security",
  );
  const input = { sha256: "a".repeat(64), runs: [[{ ...ref, context }]] };
  const [step] = indexLeadReports(new Map([[ref.report, input]])).resolveChain([
    ref,
  ]);
  expect(step?.citation).toMatchObject({ cveIds: [], advisoryIds: [] });
});

test("a saved alias group cannot invent an uncited advisory", () => {
  const a = "CVE-2099-1234",
    b = "CVE-2099-5678";
  const ref = { report: "saved.sarif", run: 0, result: 0, ruleId: "decoder" };
  const context = sarifLeadContext(
    {
      properties: {
        leads: [{ advisoryIds: [a], advisoryAliasGroups: [[a, b]] }],
      },
    },
    { properties: { codexSecurityScanId: "saved" } },
    "Codex Security",
  );
  const other = { ...ref, result: 1, ruleId: b };
  const input = {
    sha256: "a".repeat(64),
    runs: [[{ ...ref, context }, other]],
  };
  const steps = indexLeadReports(new Map([[ref.report, input]])).resolveChain([
    ref,
    other,
  ]);
  expect(steps[0]!.citation.advisoryIds).toEqual([a]);
});
