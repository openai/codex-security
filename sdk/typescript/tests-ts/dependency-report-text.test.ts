import { expect, test } from "bun:test";
import {
  renderDependencyReportMarkdown,
  renderPreparedDependencyReportMarkdown,
  summarizeDependencyReport,
} from "../src/exploitability/report/text.js";
import { prepareDependencyReport } from "../src/exploitability/report/model.js";
import { createDependencyBlockEvidence } from "../src/exploitability/analyzers/repository/blocked-evidence.js";
import { dependencyRecordHash } from "../src/exploitability/attempt-store.js";
import { dependencyLookupSearch } from "../src/exploitability/evidence-sources.js";
import type { DependencySearch } from "../src/exploitability/reachability.js";
import {
  variantReport,
  repositoryReport,
  report,
  unresolved,
} from "./support/dependency-report-fixtures.js";
import {
  stackReport,
  stacksReport,
} from "./support/dependency-stack-report-fixture.js";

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
    { candidateId: "upload", path: "src/upload.ts", line: 3 },
    { candidateId: "import", path: "src/import.ts", line: 7 },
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

test("a no-match keeps its search context but receives no sampled evidence", () => {
  const output = renderDependencyReportMarkdown(stacksReport(stackReport()));
  const [sampled, missing] = output.split("Search coverage records");
  expect(sampled).toContain("Which decoder mode ran?");
  expect(sampled).toContain("return decode(bytes);");
  expect(missing).toContain("scheduled-job");
  expect(missing).not.toContain("return decode(bytes);");
  expect(missing).not.toContain("Sampled copy 1.0");
  expect(output).not.toContain("RAW_RECEIPT_CONTENT");
});

test("Markdown annotates a caller only when its revision matches the cited code", () => {
  const raw = stackReport();
  const [sampled] = raw.assessments;
  const render = (sourceRevision: string) => {
    const frame = {
      name: "handle",
      location: "src/codec.ts:3",
      sourceRevision,
    };
    const stack = {
      ...sampled.stack,
      frames: [...sampled.stack.frames, { rawIndex: 2, frame }],
    };
    const output = renderDependencyReportMarkdown(
      stacksReport({
        ...raw,
        assessments: [{ ...sampled, stack }, raw.assessments[1]],
      }),
    );
    return output
      .split("**Captured stack**")[1]!
      .split("**Source review**")[0]!;
  };
  expect(render(raw.target.sha)).toContain("return decode(bytes);");
  expect(render("d".repeat(40))).not.toContain("return decode(bytes);");
});

test("the terminal summary identifies unavailable and skipped MCP sources", () => {
  const unavailable = "sample-release-catalog";
  const skipped = "sample-build-inventory";
  const block = createDependencyBlockEvidence(
    new Set([unavailable, skipped]),
    new Map(),
  );
  const startupReceipt = block.startup(
    unavailable,
    "failed",
    false,
    "Synthetic connection failure",
  )!;
  const searchBase = {
    scope: [],
    startedAt: null,
    finishedAt: "2099-02-01T01:00:00Z",
    result: "not_run" as const,
  };
  const searches: DependencySearch[] = [
    {
      ...searchBase,
      source: unavailable,
      tool: "MCP startup",
      completeness: "unavailable",
      details: ["The configured server could not start."],
      evidenceReferences: [startupReceipt],
    },
    {
      ...searchBase,
      source: skipped,
      tool: "MCP inventory",
      completeness: "skipped",
      details: ["No lookup from this source was recorded."],
      evidenceReferences: [],
    },
  ];
  const noEvidence =
    "The investigation obtained no evidence from the configured MCP sources.";
  const fixture = repositoryReport({
    ...report([]),
    limitations: [noEvidence],
    claimEvidence: {
      sources: {},
      receipts: Object.fromEntries(block.failures),
    },
  });
  const repository = fixture.vulnerabilities[0]!.analyses.find(
    (analysis) => analysis.analyzer === "repository",
  )!;
  repository.coverage!.searches.push(...searches);

  const prepared = prepareDependencyReport(fixture);
  expect(prepared.sections[0]?.repo?.coverage?.searches).toEqual(searches);
  const lines = summarizeDependencyReport(prepared).split("\n");
  expect(lines).toContain(`  Gap: ${noEvidence}`);
  const sourcesWithReasons = searches
    .filter(({ source, completeness, details }) =>
      lines.some(
        (line) =>
          line.includes(source) &&
          line.includes(completeness) &&
          details.every((reason) => line.includes(reason)),
      ),
    )
    .map(({ source }) => source);
  expect(sourcesWithReasons).toEqual([unavailable, skipped]);
});

test("the terminal summary identifies missed sources when another lookup succeeds", () => {
  const reply = {
    server: "sample-inventory",
    tool: "lookup_package",
    arguments: { package: "sample-codec" },
    result: { structuredContent: { status: "found" } },
  };
  const receipt = { ...reply, sha256: dependencyRecordHash(reply) };
  const records = new Map([[receipt.sha256, receipt]]);
  const unavailable = "sample-release-catalog";
  const skipped = "sample-deployment-history";
  const block = createDependencyBlockEvidence(
    new Set([reply.server, unavailable, skipped]),
    records,
  );
  const startupReceipt = block.startup(
    unavailable,
    "failed",
    false,
    "Synthetic connection failure",
  )!;
  const limitation =
    "The optional sample workspace was outside the review scope.";
  const output = repositoryReport({
    ...report([]),
    limitations: [limitation],
    claimEvidence: {
      sources: {},
      receipts: Object.fromEntries([...records, ...block.failures]),
    },
  });
  const repo = output.vulnerabilities[0]!.analyses.find(
    (analysis) => analysis.analyzer === "repository",
  )!;
  const finishedAt = "2099-02-01T01:00:00Z";
  repo.coverage!.searches.push(
    { ...dependencyLookupSearch(receipt), finishedAt },
    {
      source: unavailable,
      tool: "MCP startup",
      scope: [],
      startedAt: null,
      finishedAt,
      result: "not_run",
      completeness: "unavailable",
      details: ["The configured server could not start."],
      evidenceReferences: [startupReceipt],
    },
    {
      source: skipped,
      tool: "MCP inventory",
      scope: [],
      startedAt: null,
      finishedAt,
      result: "not_run",
      completeness: "skipped",
      details: ["No lookup from this source was recorded."],
      evidenceReferences: [],
    },
  );

  const summary = summarizeDependencyReport(prepareDependencyReport(output));
  expect(summary).not.toContain(reply.server);
  expect(summary).not.toContain(reply.tool);
  expect(summary).not.toContain(
    "The investigation obtained no evidence from the configured MCP sources.",
  );
  expect(summary.split("\n")).toContain(`  Gap: ${limitation}`);
  expect(
    summary
      .split("\n")
      .filter((line) =>
        [unavailable, skipped].some((text) => line.includes(text)),
      ),
  ).toEqual([
    `  Evidence source · ${unavailable} · unavailable · The configured server could not start.`,
    `  Evidence source · ${skipped} · skipped · No lookup from this source was recorded.`,
  ]);
});
