import { expect, test } from "bun:test";
import {
  renderPreparedDependencyReportMarkdown,
  summarizeDependencyReport,
} from "../src/exploitability/report/text.js";
import { prepareDependencyReport } from "../src/exploitability/report/model.js";
import {
  variantReport,
  repositoryReport,
  report,
  unresolved,
} from "./support/dependency-report-fixtures.js";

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

test("Markdown retains repository and stack searches separately from report limitations", () => {
  const detail = "Could not inspect the installed version.";
  const limitation = "The optional workspace was outside the review scope.";
  const raw = repositoryReport({ ...report([]), limitations: [limitation] });
  const issue = raw.vulnerabilities[0]!;
  const coverage = issue.analyses[0]!.coverage!;
  const search = {
    source: "Checkout trace graph",
    tool: "trace_codex_security_code",
    scope: ["searched=lib/__init__.py", "C:\\sample\\trace`copy.ts"],
    startedAt: "2099-02-01T00:30:00Z",
    finishedAt: "2099-02-01T01:00:00Z",
    result: "unknown" as const,
    completeness: "partial" as const,
    details: [detail],
    evidenceReferences: ["receipt:lookup", "", "<span>`ref"],
  };
  coverage.searches.push(search);
  const stackDetail = "No scheduled-job stack was captured.";
  issue.analyses.push({
    analyzer: "stacks",
    status: "complete",
    coverage: {
      assumptions: [],
      dispositions: [],
      limitations: [],
      searches: [
        {
          ...search,
          source: "Stack capture",
          tool: "find_stack",
          result: "no_match",
          completeness: "complete",
          details: [stackDetail],
        },
      ],
    },
  });
  const markdown = renderPreparedDependencyReportMarkdown(
    prepareDependencyReport(raw),
  );
  const searches = markdown
    .split(/^#{1,6} /mu)
    .find((s) => s.includes(stackDetail));
  expect(searches).toContain(detail);
  expect(searches).toContain("`trace_codex_security_code`");
  expect(searches).toContain("`searched=lib/__init__.py`");
  expect(searches).toContain("``C:\\sample\\trace`copy.ts``");
  expect(searches).toContain('`receipt:lookup`, `""`, ``<span>`ref``');
  expect(searches).toContain(search.startedAt);
  expect(searches).toContain(search.finishedAt);
  expect(searches).toContain(search.result);
  expect(searches).toContain(search.completeness);
  expect(searches).not.toContain(limitation);
  expect(markdown).toContain(limitation);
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
