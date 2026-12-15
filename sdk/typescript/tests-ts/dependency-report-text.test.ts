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

test("Markdown renders saved identifiers literally and keeps links and code spans", () => {
  const names = "_only_ src/pkg/__init__.py merge_deep __proto__";
  const url = "https://example.org/_next_/guide";
  const quoted = "https://example.org/`name`/_next_/guide";
  const addresses =
    "www.module.merge(__proto__) www._role@example.org `contact`_role@example.org team.__role@éxample.org www.example.org/`with __len__ here`";
  const reason = `${names}=\`team@example.org __len__ here\` [www.module.__proto__](${url}) ${addresses} ${quoted} __proto__=${url} https://example.org/\`_next_`;
  const model = prepareDependencyReport(
    repositoryReport(report([], [unresolved(1, { reason })])),
  );
  const markdown = renderPreparedDependencyReportMarkdown(model);
  const html = Bun.markdown.html(markdown, { autolinks: true });
  expect(html).toContain(`${names}=<code>team@example.org __len__ here</code>`);
  expect(html).toContain(`<a href="${url}"`);
  expect(markdown).toContain(`${addresses} ${quoted}`);
  expect(markdown).toContain(`\\_\\_proto\\_\\_=${url}`);
  expect(markdown).toContain("https://example.org/\\`_next_");
});
