import { expect, test } from "bun:test";
import { mkdir } from "node:fs/promises";
import { join } from "node:path";
import { prepareScanLeads } from "../src/scan-leads.js";
import { reviewLeads } from "../src/lead-review.js";
import { writeJson } from "./support/json.js";
import { exampleLeadFinding, toolServer } from "./support/lead-tools.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";

test("lead citations resolve named SARIF extensions and reject conflicting references", async () => {
  await using tmp = await scopedTemporaryDirectory("codex-security-leads-");
  const file = join(tmp.path, "input.sarif");
  const guid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
  const extension = {
    name: "checks",
    rules: [{ id: "extension-a", guid }, { id: "extension-b" }],
  };
  const toolComponent = { name: extension.name };
  const read = async (results: object[], extensions = [extension]) => {
    const driver = { name: "scanner", rules: [{ id: "driver" }] };
    const message = { text: "Check the decoder." };
    await writeJson(file, {
      version: "2.1.0",
      runs: [
        {
          tool: { driver, extensions },
          results: results.map((result) => ({ ...result, message })),
        },
      ],
    });
    return prepareScanLeads({ leadSources: [file] }, tmp.path);
  };
  const leads = await read([
    { ruleIndex: 0 },
    { rule: { toolComponent, index: 0 } },
    { rule: { toolComponent: { index: 0 }, guid: guid.toUpperCase() } },
    { ruleId: "standalone" },
    {},
  ]);
  const [report] = leads!.supplied.values();
  expect(report!.runs[0]!.map((result) => result.ruleId)).toEqual([
    "driver",
    "extension-a",
    "extension-a",
    "standalone",
    null,
  ]);

  const rule = { toolComponent, index: 0 };
  for (const result of [
    { ruleId: "conflict", ruleIndex: 0 },
    { rule: { index: 1 } },
    { rule: { toolComponent, index: 1, guid } },
    { rule: { ...rule, toolComponent: { index: 0, name: "scanner" } } },
    { rule: { ...rule, toolComponent: { name: "missing" } } },
    { rule: { ...rule, toolComponent: { id: "checks" } } },
    { rule: { ...rule, toolComponent: "checks" } },
    { rule: { ...rule, index: "0" } },
    { rule: { guid } },
    { rule: {} },
    { ruleId: 42 },
  ])
    await expect(read([result])).rejects.toThrow("Invalid SARIF");
  await expect(read([{ rule }], [extension, extension])).rejects.toThrow(
    "Invalid SARIF",
  );
});

test("lead reviewer can correct invalid submissions and cite original filtered and unnamed alerts", async () => {
  await using tmp = await scopedTemporaryDirectory("codex-security-leads-");
  const repository = join(tmp.path, "repo");
  await mkdir(repository);
  const file = join(tmp.path, "input.sarif");
  const ruleId = "CVE-2099-1234";
  const markup = "![alert](https://example.invalid/image)";
  const tool = { driver: { name: "example", rules: [{ id: ruleId }] } };
  const message = { text: "Unsafe archive extraction" };
  await writeJson(file, {
    version: "2.1.0",
    runs: [
      { tool },
      {
        tool,
        results: [
          { kind: "pass" },
          { message, ruleIndex: 0 },
          { message },
          { message, ruleId: markup },
          { message, ruleId: ":" },
        ],
      },
    ],
  });
  const leads = (await prepareScanLeads(
    { leadSources: [file], leadWorkers: "50%" },
    repository,
  ))!;
  const [report] = leads.supplied.values();
  const finding = await exampleLeadFinding();
  const first = { report: "report.sarif", run: 1, result: 0, ruleId, finding };
  const rows = await reviewLeads({
    reports: new Map([[first.report, report!]]),
    percentage: leads.recipe.leadWorkers,
    standardWorkers: 3,
    signal: new AbortController().signal,
    context: "",
    async run(prompt, overrides) {
      // 50% of three rounds up to two, including the reviewer.
      expect(prompt).toContain("Delegate 1 ");
      const call = toolServer(overrides)!;
      const submit = (...findings: unknown[]) =>
        call("submit_lead_findings", { findings });
      for (const row of [
        { ...first, run: 0 },
        { ...first, result: 1 },
        { ...first, ruleId: "invented" },
        { ...first, finding: { ...finding, codeEvidence: [] } },
        {
          ...first,
          finding: { ...finding, validation: { disposition: "deferred" } },
        },
        { ...first, finding: { ...finding, identity: undefined } },
        {
          ...first,
          finding: { ...finding, identity: { anchor: "not a slug" } },
        },
        { ...first, finding: { ...finding, findingId: "forged" } },
        { ...first, finding: { ...finding, provenance: { source: "forged" } } },
        { ...first, finding: { ...finding, ruleId: ruleId.toLowerCase() } },
        {
          ...first,
          finding: {
            ...finding,
            locations: [{ path: "../other", startLine: 1 }],
          },
        },
      ])
        await expect(submit(row)).rejects.toThrow();
      await expect(
        submit(first, {
          ...first,
          result: 1,
          ruleId: null,
          finding: { ...finding, validation: { disposition: "report" } },
        }),
      ).rejects.toThrow(
        'findings[1].finding.validation.disposition must be "reportable"',
      );
      expect(
        await submit(
          first,
          {
            ...first,
            result: 1,
            ruleId: null,
            finding: { ...finding, validation: { disposition: "reportable" } },
          },
          {
            ...first,
            result: 2,
            ruleId: markup,
            finding: { ...finding, summary: `Unsafe extraction per ${markup}` },
          },
          {
            ...first,
            result: 3,
            ruleId: ":",
            finding: { ...finding, summary: "Caller: host:8080" },
          },
        ),
      ).toBe(true);
    },
  });
  expect(rows[0]).toMatchObject({
    ruleId: finding["ruleId"],
    summary: expect.stringContaining(ruleId),
    provenance: {
      source: "local_plugin",
      lead: { run: 1, result: 1, ruleId, sha256: leads.recipe.leadsSha256 },
    },
  });
  expect(rows[1]).toMatchObject({
    summary: expect.stringContaining("runs[1].results[2]"),
    provenance: { lead: { run: 1, result: 2, ruleId: null } },
  });
  expect(rows[2]).toMatchObject({
    summary: "Unsafe extraction per report.sarif runs[1].results[3]",
    provenance: { lead: { run: 1, result: 3, ruleId: markup } },
  });
  expect(rows[3]).toMatchObject({
    summary: "Caller: host:8080 (report.sarif runs[1].results[4])",
    provenance: { lead: { ruleId: ":" } },
  });
});
