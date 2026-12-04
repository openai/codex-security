import { expect, test } from "bun:test";
import {
  renderPreparedDependencyReportMarkdown,
  summarizeDependencyReport,
} from "../src/exploitability/report/text.js";
import { runPreparedAnalyzers } from "../src/exploitability/check-output.js";
import { prepareDependencyReport } from "../src/exploitability/report/model.js";
import type { DependencySearch } from "../src/exploitability/reachability.js";
import {
  variantReport,
  repositoryBatch,
  repositoryReport,
  report,
  reviewedBatch,
  unresolved,
} from "./support/dependency-report-fixtures.js";

test("the terminal reports each missed MCP source until a lookup returns", async () => {
  const gap = "No evidence from the configured sources.";
  const input = report([]);
  const batch = repositoryBatch({ ...input, limitations: [gap] });
  const searches = batch.vulnerabilities[0]!.analyses[0]!.coverage!.searches;
  const failed: DependencySearch = {
    source: "builds",
    tool: "MCP startup",
    scope: [],
    startedAt: null,
    finishedAt: "2099-02-01T01:00:00Z",
    result: "not_run",
    completeness: "unavailable",
    details: ["Startup failed."],
    evidenceReferences: [],
  };
  const lookup = { ...failed, tool: "lookup", details: [] };
  searches.push(
    { ...failed, details: ["Earlier startup failure."] },
    failed,
    {
      ...failed,
      source: "deployments",
      tool: "MCP inventory",
      completeness: "skipped",
      details: ["No lookup."],
    },
    { ...lookup, result: "unknown", completeness: "error" },
  );
  const first = summarizeDependencyReport(
    prepareDependencyReport(reviewedBatch(input.cve, batch)),
  );
  expect(first).toContain(gap);
  expect(first.split("builds · unavailable at startup")).toHaveLength(2);
  expect(first).not.toContain("Earlier startup failure.");
  expect(first).toContain("Startup failed.");
  expect(first).toContain("deployments · skipped · No lookup.");

  searches.push({ ...lookup, result: "returned", completeness: "unknown" });
  const raw = await runPreparedAnalyzers(
    [{ name: "repository", run: async () => batch }],
    input.cve,
    () => {},
    new AbortController().signal,
    {
      async synthesize() {
        throw new Error("Synthesis unavailable");
      },
    },
  );
  const blocked = summarizeDependencyReport(prepareDependencyReport(raw));
  expect(blocked).toContain("Investigation blocked · Synthesis unavailable");
  expect(blocked).not.toContain("builds");
  expect(blocked).toContain("deployments · skipped · No lookup.");
  expect(raw.vulnerabilities[0]!.analyses[0]!.coverage!.searches).toEqual(
    searches,
  );
});

test("Markdown attaches the missing check and scoped exclusion to their respective uses", () => {
  const report = prepareDependencyReport(repositoryReport(variantReport()));
  const output = renderPreparedDependencyReportMarkdown(report);
  const [overview, ...parts] = output.split(/^## /mu);
  expect(overview).toContain("linux/amd64");
  expect(overview).toContain("linux/arm64");
  const stable = parts.find((part) => part.includes("linux/amd64"))!;
  const canary = parts.find((part) => part.includes("linux/arm64"))!;
  expect(stable).toContain("src/handler-1.ts:2");
  expect(stable).toContain("Read the admitted worker setting");
  expect(stable).toContain("before credential validation");
  expect(stable).not.toContain("verified vendor backport");
  expect(canary).toContain("verified vendor backport");
  expect(canary).not.toContain("admitted worker setting");
  expect(
    parts.filter((p) => p.includes("Shared document helper")),
  ).toHaveLength(1);
  expect(output).toContain("enabled implementation has not been linked");
});

test("a grouped handoff counts once and keeps both candidate locations in JSON", () => {
  const locations = [
    { path: "src/upload.ts", line: 3 },
    { path: "src/import.ts", line: 7 },
  ];
  const output = repositoryReport(report([], [unresolved(1, { locations })]));
  const json = JSON.parse(JSON.stringify(output));
  expect(
    json.vulnerabilities[0].analyses[0].coverage.dispositions[0].locations,
  ).toEqual(locations);
  const model = prepareDependencyReport(output);
  for (const render of [
    renderPreparedDependencyReportMarkdown,
    summarizeDependencyReport,
  ])
    expect(render(model)).toContain("1 unresolved coverage item");
});
