import { expect, test } from "bun:test";
import { renderDependencyReport } from "../src/exploitability/report/renderer.js";
import { renderDependencyReportMarkdown } from "../src/exploitability/report/text.js";
import { captureFixture } from "./support/dependency-stack-report-fixture.js";

test("a name-only debugger frame stays a lead without a fabricated search or package attribution", () => {
  const { output, analysis, sample, finding } = captureFixture();
  sample.origin = "debug<svg>.json";
  delete sample.query;
  delete finding.proof;
  sample.frames = [
    { rawIndex: 0, frame: { name: "decode" } },
    { rawIndex: 1, frame: { name: "open_file" } },
  ];
  sample.sinkMatches = [];
  sample.leads = [{ sinkId: "codec", rawIndex: 0 }];
  analysis.coverage!.observations = [sample];
  analysis.coverage!.dispositions = [];
  for (const render of [
    renderDependencyReport,
    renderDependencyReportMarkdown,
  ]) {
    const result = render(output);
    expect(result).toContain("open_file");
    expect(result).toContain("captures/0/stacks/0");
    expect(result).toMatch(/name-only lead/iu);
    expect(result).not.toContain("Search window");
    expect(result).not.toContain("local build record");
  }
  expect(renderDependencyReport(output)).not.toContain("debug<svg>.json");
});

test("reviewed exports preserve each decision, caller scope and frozen advisory", () => {
  const { output, analysis, sample, empty, cve } = captureFixture();
  const advisory = {
    id: cve,
    url: "https://example.org/decoder",
    body: "The decoder requires the optional mode.",
    affected: [],
  };
  const reviews = [
    {
      assessmentId: empty.assessmentId,
      reason: "No runtime observation for the job.",
    },
    {
      assessmentId: sample.assessmentId,
      reason: "Checked configuration and sampled binding.",
    },
  ];
  const callerScope = "Assess callers with upload access";
  analysis.coverage!.assumptions = [callerScope];
  analysis.audit = {
    ...analysis.audit,
    advisories: [advisory.url],
    advisoryDetails: [advisory],
    reviews,
  };
  for (const render of [
    renderDependencyReport,
    renderDependencyReportMarkdown,
  ]) {
    const result = render(output);
    for (const decision of reviews) expect(result).toContain(decision.reason);
    expect(result).toContain(callerScope);
    expect(result).toContain(advisory.body);
    expect(result).toContain("Which decoder mode ran?");
    expect(result).not.toContain("RAW_RECEIPT_CONTENT");
  }
});
