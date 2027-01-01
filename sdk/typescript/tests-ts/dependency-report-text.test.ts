import { expect, test } from "bun:test";
import {
  renderDependencyReportMarkdown,
  renderDependencyReportSummary,
} from "../src/validation/report/text.js";
import {
  partialSearch,
  reviewed,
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
  const output = renderDependencyReportMarkdown(
    repositoryReport(variantReport()),
  );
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

test("the results index distinguishes repeated callers at the same site in input order", () => {
  const uses = [
    reviewed(1, { location: "Upload" }),
    reviewed(2),
    reviewed(1, { location: "Download" }),
  ];
  const [overview] = renderDependencyReportMarkdown(
    repositoryReport(report(uses)),
  ).split(/^## /mu);
  expect(overview).toMatch(
    /handler-1\.ts:2.*Upload\n.*handler-2\.ts:3.*\n.*handler-1\.ts:2.*Download/u,
  );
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
  for (const render of [
    renderDependencyReportMarkdown,
    renderDependencyReportSummary,
  ])
    expect(render(output)).toContain("1 unresolved coverage item");
});

function searchSummary(
  searches: ReturnType<typeof partialSearch>[],
  limitations: string[] = [],
  status: "complete" | "blocked" = "complete",
) {
  const raw = repositoryReport({ ...report([]), searches, limitations });
  if (status === "blocked") {
    const issue = raw.vulnerabilities[0]!;
    raw.status = issue.status = status;
    raw.reason = "Synthesis unavailable";
    issue.result = null;
  }
  return renderDependencyReportSummary(raw);
}

test.each(["complete", "blocked"] as const)(
  "the terminal shows distinct partial search reasons when synthesis is %s",
  (status) => {
    const gap = "Time budget reached.";
    const detail = "The installed version is unreadable.";
    const text = searchSummary(
      [
        partialSearch({ details: [gap, detail, detail] }),
        partialSearch({ source: "Registry", details: [detail] }),
        partialSearch({ completeness: "complete", details: ["Finished."] }),
        partialSearch({ tool: "resolve-services", details: [" "] }),
      ],
      [gap, gap],
      status,
    );
    expect(text.split(gap)).toHaveLength(2);
    expect(text.split(detail)).toHaveLength(2);
    expect(text).toContain("repository, Registry · " + detail);
    expect(text).toContain("resolve-services");
    expect(text).not.toContain("Finished.");
    if (status === "blocked") expect(text).toContain("Synthesis unavailable");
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
            partial: Array.from({ length: size }, (_, i) => ({
              kind: "search",
              path: `lib/caller-${i}.ts`,
              reason: "Lookup did not finish.",
            })),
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
    const text = searchSummary([search, search], [gap, gap]);
    expect(text.split(gap)).toHaveLength(2);
    const reasons = text
      .split("\n")
      .filter((line) => line.includes("Partial repository search"));
    expect(reasons).toHaveLength(3);
    for (const reason of reasons) expect(reason).toContain(search.source);
    expect(text.split("Lookup did not finish.")).toHaveLength(2);
    if (size === 1) {
      expect(text).toContain("src/caller-0.ts");
      expect(text).toContain("lib/caller-0.ts");
      expect(text).toContain("tests/caller-0.ts");
    } else {
      expect(text).toContain(`${size} recorded unvisited trace scopes`);
      expect(text).toContain(`${size} incomplete trace scopes`);
      expect(text).toContain(`${size} source search omissions`);
      expect(text).not.toContain("caller-0.ts");
    }
    expect(text).not.toContain("structural trace entries");
  },
);

test("trace context alone falls back to the search identity without filtering other tools", () => {
  const trace = partialSearch({ tool: "trace-code", ...traceSearch({}, {}) });
  const text = searchSummary([
    trace,
    partialSearch({ details: trace.details }),
    partialSearch({ source: "", tool: "" }),
  ]);
  expect(text).toContain("Checkout trace graph / trace-code");
  for (const detail of trace.details)
    expect(text.split(detail)).toHaveLength(2);
  expect(text).toContain("No reason recorded");
});

test("saved legacy traces group omissions once across search details and limitations", () => {
  const aggregate = "2 source search omissions";
  const gap = "Budget exhausted";
  const summary = searchSummary(
    [
      partialSearch({
        tool: "trace_codex_security_code",
        details: [
          ` ${gap} `,
          "Not visited: path=src/caller.ts",
          "Not visited: path=src/caller.ts ",
          "Broad discovery omission: path=a.test.ts",
          "Broad discovery omission: path=b.test.ts",
          "Incomplete: Legacy reason",
          'Incomplete: {"reason":"Missing manifest."}',
          "2 structural trace entries and 1 text match groups.",
        ],
      }),
      partialSearch({
        tool: "trace-code",
        details: ["Source search omission: path=a.test.ts"],
      }),
    ],
    [aggregate, gap],
  );
  expect(summary).toContain("Legacy reason");
  expect(summary).toContain("Missing manifest.");
  expect(summary).not.toContain("3 source search omissions");
  expect(summary.split(aggregate)).toHaveLength(2);
  expect(summary.split(gap)).toHaveLength(2);
  expect(summary.split("src/caller.ts")).toHaveLength(2);
  expect(summary).not.toContain("Broad discovery omission");
  expect(summary).not.toContain("structural trace entries");
});

test.each([
  "404. Package metadata was unavailable.",
  "2) Check the manifest.",
  "1.",
])("Markdown keeps the saved reason %s in a paragraph", (reason) => {
  const markdown = renderDependencyReportMarkdown(
    repositoryReport(report([], [unresolved(1, { reason })])),
  );
  expect(Bun.markdown.html(markdown)).toContain(`<p>${reason}</p>`);
});

test("Markdown renders saved identifiers literally and keeps links and code spans", () => {
  const names = "_only_ src/pkg/__init__.py merge_deep __proto__";
  const url = "https://example.org/_next_/guide";
  const quoted = "https://example.org/`name`/_next_/guide";
  const addresses =
    "www.module.merge(__proto__) www._role@example.org `contact`_role@example.org team.__role@éxample.org www.example.org/`with __len__ here`";
  const reason = `${names}=\`team@example.org __len__ here\` [www.module.__proto__](${url}) ${addresses} ${quoted} __proto__=${url} https://example.org/\`_next_`;
  const markdown = renderDependencyReportMarkdown(
    repositoryReport(report([], [unresolved(1, { reason })])),
  );
  const html = Bun.markdown.html(markdown, { autolinks: true });
  expect(html).toContain(`${names}=<code>team@example.org __len__ here</code>`);
  expect(html).toContain(`<a href="${url}"`);
  expect(markdown).toContain(`${addresses} ${quoted}`);
  expect(markdown).toContain(`\\_\\_proto\\_\\_=${url}`);
  expect(markdown).toContain("https://example.org/\\`_next_");
});

test("trace compatibility labels leave unrelated diagnostics intact", () => {
  const old = "Broad discovery omission: path=a.test.ts";
  const text = searchSummary(
    [
      partialSearch({ source: "catalog", tool: "list", details: [old] }),
      partialSearch({
        tool: "trace-code",
        details: [old, "Source search omission: path=b.test.ts"],
      }),
    ],
    ["Broad discovery omission: custom limit"],
  );
  expect(text).toContain("Gap: Broad discovery omission: custom limit");
  expect(text).toContain("catalog · " + old);
  expect(text).toContain("repository · 2 source search omissions");
});
