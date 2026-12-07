import { expect, test } from "bun:test";
import {
  renderDependencyReportMarkdown,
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

test("Markdown keeps underscores in saved report text literal", () => {
  const links =
    "参照https://example.org/__init__.py URL=https://example.org/_next/ www.example.org/a_b";
  const reason =
    "__proto__ _only_ merge_deep `__len__` src/www.app.__init__.py www.module.__proto__() " +
    links;
  const markdown = renderDependencyReportMarkdown(
    repositoryReport(report([], [unresolved(1, { reason })])),
  );
  expect(markdown).toContain(
    "\\_\\_proto\\_\\_ \\_only\\_ merge_deep `__len__` src/www.app.\\_\\_init\\_\\_.py www.module.\\_\\_proto\\_\\_() " +
      links,
  );
});

test.each([
  [
    "(https://example.org/~sample/?q=x&k=_next_),",
    "(<https://example.org/~sample/?q=x&k=_next_>),",
  ],
  [
    '"www.example.org/a_b_".',
    String.raw`"[www\.example.org/a\_b\_](<http://www.example.org/a_b_>)".`,
  ],
  ["ftp://example.org/_a_", "<ftp://example.org/_a_>"],
  ["https://example.org/wiki/(_a_)", "https://example.org/wiki/(_a_)"],
  [
    "https://www.example.org/?q=&copy;_end_",
    String.raw`[https\://www\.example.org/?q=&amp;copy;\_end\_](<https://www.example.org/?q=&amp;copy;_end_>)`,
  ],
  [
    "(https://example.org/a_b?literal=&copy;).",
    String.raw`([https\://example.org/a\_b?literal=&amp;copy;](<https://example.org/a_b?literal=&amp;copy;>)).`,
  ],
  ["sec__team@example.org", "<sec__team@example.org>"],
  [
    '"https://example.org/_tail_","_next_"',
    String.raw`"<https://example.org/_tail_>","\_next\_"`,
  ],
])(
  "keeps links and their surrounding prose intact in %s",
  (reason, expected) => {
    const markdown = renderDependencyReportMarkdown(
      repositoryReport(report([], [unresolved(1, { reason })])),
    );
    expect(markdown).toContain(expected);
  },
);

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
