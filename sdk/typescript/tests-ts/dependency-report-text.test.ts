import { expect, test } from "bun:test";
import type { DependencySearch } from "../src/exploitability/reachability.js";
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

const traceResponseUrl = new URL(
  "../../../plugins/codex-security/mcp-app/src/dependency-trace/response.ts",
  import.meta.url,
).href;
const { traceSearch } = await import(traceResponseUrl);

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

function partialSearch(overrides: Partial<DependencySearch>): DependencySearch {
  return {
    source: "repository",
    tool: "dependency_discovery",
    scope: [],
    startedAt: null,
    finishedAt: "2099-02-01T01:00:00Z",
    result: "unknown",
    completeness: "partial",
    details: [],
    evidenceReferences: [],
    ...overrides,
  };
}

test.each(["complete", "blocked"] as const)(
  "the terminal shows distinct partial search reasons when synthesis is %s",
  (status) => {
    const gap = "Time budget reached.";
    const detail = "The installed version is unreadable.";
    const raw = repositoryReport({ ...report([]), limitations: [gap, gap] });
    const issue = raw.vulnerabilities[0]!;
    issue.analyses[0]!.coverage!.searches.push(
      partialSearch({ details: [gap, detail, detail] }),
      partialSearch({ details: [detail] }),
      partialSearch({ completeness: "complete", details: ["Finished."] }),
      partialSearch({ tool: "resolve-services", details: [" "] }),
    );
    if (status === "blocked") {
      raw.status = issue.status = status;
      raw.reason = "Synthesis unavailable";
      issue.result = null;
    }
    const text = summarizeDependencyReport(prepareDependencyReport(raw));
    expect(text.split(gap)).toHaveLength(2);
    expect(text.split(detail)).toHaveLength(2);
    expect(text).toContain("resolve-services");
    expect(text).not.toContain("Finished.");
    if (status === "blocked") expect(text).toContain(raw.reason!);
  },
);

test.each([1, 2])(
  "the terminal summarizes %i trace scopes from the persisted search producer",
  (size) => {
    const gap = "Time budget reached.";
    const search = partialSearch({
      tool: "trace-code",
      ...traceSearch(
        {
          coverage: {
            complete: false,
            limits: [gap],
            searched_paths: [],
            partial: [],
            frontier: Array.from({ length: size }, (_, i) => ({
              kind: "search",
              package: "sample-codec",
              path: `src/caller-${i}.ts`,
            })),
            discovery_omissions: Array.from({ length: size }, (_, i) => ({
              path: `tests/caller-${i}.ts`,
              excludedBy: "tests",
            })),
          },
        },
        {},
      ),
    });
    const raw = repositoryReport({ ...report([]), limitations: [gap, gap] });
    // Repeated searches must not inflate the count of distinct scopes.
    raw.vulnerabilities[0]!.analyses[0]!.coverage!.searches.push(
      search,
      search,
    );
    const text = summarizeDependencyReport(prepareDependencyReport(raw));
    expect(text.split(gap)).toHaveLength(2);
    const reasons = text
      .split("\n")
      .filter((line) => line.includes("Partial repository search"));
    expect(reasons).toHaveLength(2);
    if (size === 1) {
      expect(text).toContain("src/caller-0.ts");
      expect(text).toContain("tests/caller-0.ts");
    } else {
      expect(text).toContain(`${size} unvisited trace scopes`);
      expect(text).toContain(`${size} source search omissions`);
      expect(text).not.toContain("caller-0.ts");
    }
    expect(text).not.toContain("structural trace entries");
  },
);

test("trace counts alone fall back to the search identity without filtering other tools", () => {
  const trace = partialSearch({ tool: "trace-code", ...traceSearch({}, {}) });
  const raw = repositoryReport(report([]));
  raw.vulnerabilities[0]!.analyses[0]!.coverage!.searches.push(
    trace,
    partialSearch({ details: trace.details }),
    partialSearch({ source: "", tool: "" }),
  );
  const text = summarizeDependencyReport(prepareDependencyReport(raw));
  expect(text).toContain("Checkout trace graph / trace-code");
  expect(text.split(trace.details[0]!)).toHaveLength(2);
  expect(text).toContain("No reason recorded");
});

test("saved legacy traces group omissions once across search details and limitations", () => {
  const aggregate = "2 source search omissions";
  const gap = "Budget exhausted";
  const raw = repositoryReport({
    ...report([]),
    limitations: [aggregate, gap],
  });
  raw.vulnerabilities[0]!.analyses[0]!.coverage!.searches.push(
    partialSearch({
      tool: "trace_codex_security_code",
      details: [
        ` ${gap} `,
        "Not visited: path=src/caller.ts",
        "Not visited: path=src/caller.ts ",
        "Broad discovery omission: path=a.test.ts",
        "Broad discovery omission: path=b.test.ts",
        "2 structural trace entries and 1 text match groups.",
      ],
    }),
  );
  const summary = summarizeDependencyReport(prepareDependencyReport(raw));
  expect(summary.split(aggregate)).toHaveLength(2);
  expect(summary.split(gap)).toHaveLength(2);
  expect(summary.split("src/caller.ts")).toHaveLength(2);
  expect(summary).not.toContain("Broad discovery omission");
  expect(summary).not.toContain("structural trace entries");
});
