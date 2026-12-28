import { expect, spyOn, test } from "bun:test";
import * as fs from "node:fs/promises";
import { readFile, readdir, stat, symlink, writeFile } from "node:fs/promises";
import { join } from "node:path";
import {
  assembleExploitabilityReport,
  completedVulnerability,
  incompleteVulnerability,
  runPreparedAnalyzers,
  withDependencyCheckOutput,
  writeDependencyReportFile,
} from "../src/validation/check-output.js";
import { exploitabilityReportSchema } from "../src/validation/report/schema.js";
import { synthesizeVulnerabilityResult } from "../src/validation/report/synthesis.js";
import { renderDependencyReport } from "../src/validation/report/renderer.js";
import {
  renderDependencyReportMarkdown,
  summarizeDependencyReport,
} from "../src/validation/report/text.js";
import { prepareDependencyReport } from "../src/validation/report/model.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";
import {
  partialSearch,
  repositoryReport,
  repositoryBatch,
  reviewedBatch,
  terminalSummary,
  reviewed,
  report,
  unresolved,
} from "./support/dependency-report-fixtures.js";

const signal = new AbortController().signal;

const searchDetail = "Could not inspect src/__init__.py.";
const startedAt = "2099-02-01T00:30:00Z";
const search = partialSearch({
  source: "Checkout trace graph",
  tool: "trace_codex_security_code",
  scope: ["searched=lib/__init__.py", "C:\\sample\\trace`copy.ts"],
  startedAt,
  details: [searchDetail, " quoted path "],
  evidenceReferences: ["receipt:lookup", "", "<span>`ref"],
});

test("batch assembly preserves first-seen order and separates matching advisory IDs and descriptions", () => {
  const batch = repositoryBatch(report([]));
  const advisory = batch.vulnerabilities[0]!;
  const hypothesis = completedVulnerability(
    { kind: "hypothesis", description: "CVE-2099-44001" },
    { analyzer: "stacks", status: "complete" },
    [],
  );
  const second = { ...batch, vulnerabilities: [hypothesis, advisory] };
  batch.vulnerabilities.push(hypothesis);
  const result = assembleExploitabilityReport("npm:sample", [batch, second]);
  expect(result.vulnerabilities.map((v) => v.kind)).toEqual([
    "advisory",
    "hypothesis",
  ]);
  for (const issue of result.vulnerabilities)
    expect(issue.analyses).toHaveLength(2);
  expect(advisory.analyses).toHaveLength(1);
});

test("an unrecognized analyzer entry stays visible to report validation", () => {
  const batch = repositoryBatch(report([]));
  const hypothesis = completedVulnerability(
    { kind: "hypothesis", description: "unknown dependency" },
    { analyzer: "stacks", status: "complete" },
    [],
  );
  const invalid = structuredClone(hypothesis);
  Reflect.set(invalid, "kind", "unknown");
  batch.vulnerabilities = [hypothesis, invalid, invalid];
  const draft = assembleExploitabilityReport("npm:sample", [batch]);
  expect(draft.vulnerabilities).toEqual([hypothesis, invalid, invalid]);
});

test("Markdown retains repository and stack searches separately from report limitations", () => {
  const limitation = "The optional workspace was outside the review scope.";
  const input = report([]);
  input.limitations.push(limitation);
  input.searches.push(search);
  const raw = repositoryReport(input);
  const stackDetail = "No scheduled-job stack was captured.";
  raw.vulnerabilities[0]!.analyses.push({
    analyzer: "stacks",
    status: "complete",
    coverage: {
      assumptions: [],
      dispositions: [],
      limitations: [],
      searches: [
        {
          ...search,
          // Both analyzers may use the same source and tool.
          result: "no_match",
          completeness: "complete",
          details: [stackDetail],
        },
      ],
    },
  });
  const markdown = renderDependencyReportMarkdown(raw);
  const sections = markdown.split(/^#{1,6} /mu);
  const searches = sections.find((s) => s.includes(searchDetail));
  const stacks = sections.find((s) => s.includes(stackDetail));
  expect(searches).toMatch(/^[^\n]*\brepository\b/iu);
  expect(stacks).toMatch(/^[^\n]*\bstacks\b/iu);
  expect(searches).not.toContain(stackDetail);
  expect(searches).toContain("`" + searchDetail + "`");
  expect(searches).toContain("`  quoted path  `");
  expect(searches).toContain("`trace_codex_security_code`");
  expect(searches).toContain("`searched=lib/__init__.py`");
  expect(searches).toContain("``C:\\sample\\trace`copy.ts``");
  expect(searches).toContain('`receipt:lookup`, `""`, ``<span>`ref``');
  expect(searches).toContain(startedAt);
  expect(searches).toContain(search.finishedAt);
  expect(searches).toContain(search.result);
  expect(searches).toContain(search.completeness);
  expect(searches).not.toContain(limitation);
  expect(markdown).toContain(limitation);
});

test("failed synthesis retains completed searches and its reason when another analyzer was skipped", async () => {
  const input = report([]);
  input.searches.push(search);
  const batch = repositoryBatch(input);
  const reason = "Synthesis unavailable";
  const output = await runPreparedAnalyzers(
    [{ name: "repository", run: async () => batch }],
    input.cve,
    () => {},
    signal,
    {
      skipped: ["stacks"],
      async synthesize() {
        throw new Error(reason);
      },
    },
  );
  const model = prepareDependencyReport(output);
  expect(summarizeDependencyReport(model)).toContain(
    "Investigation blocked · " + reason,
  );
  await using dir = await scopedTemporaryDirectory("blocked-search-");
  for (const format of ["md", "json"] as const) {
    const path = join(dir.path, "report." + format);
    await writeDependencyReportFile(path, output, signal, format);
    const saved = await readFile(path, "utf8");
    expect(saved).toContain(reason);
    expect(saved).toContain(searchDetail);
    expect(saved).toContain("receipt:lookup");
  }
});

test("only the blocked advisory shows its escaped scope and evidence", () => {
  const block = {
    status: "blocked" as const,
    code: "INVESTIGATION_BLOCKED" as const,
    reason: "Lookup unavailable.",
    affectedScope: "<worker>",
    evidenceReferences: ["<receipt>", "record-2"],
  };
  const raw = reviewedBatch("npm:fixture-parser", {
    status: "blocked",
    reason: block.reason,
    vulnerabilities: [
      incompleteVulnerability(
        { kind: "advisory", id: "issue-a" },
        "repository",
        { block },
      ),
      incompleteVulnerability(
        { kind: "advisory", id: "issue-b" },
        "repository",
        { pending: "Not started." },
      ),
    ],
  });
  const html = renderDependencyReport(raw).split(/<section class="advisory" /u);
  const markdown = renderDependencyReportMarkdown(raw).split(/^## /mu);
  for (const [sections, scope, receipt] of [
    [html, "&lt;worker&gt;", "&lt;receipt&gt;"],
    [markdown, "\\<worker\\>", "\\<receipt\\>"],
  ] as const) {
    expect(sections).toHaveLength(3);
    for (const value of [
      "Affected scope",
      scope,
      "Evidence references",
      receipt,
      "record-2",
    ]) {
      expect(sections[1]).toContain(value);
      expect(sections[2]).not.toContain(value);
    }
  }
});

test("a blocked analyzer preserves completed findings without publishing a complete report", async () => {
  await using dir = await scopedTemporaryDirectory("blocked-analyzer-");
  const completed = report([reviewed(1)]);
  const subject = completed.cve;
  const reportFile = join(dir.path, "report.json");
  const progressEvents = join(dir.path, "progress.jsonl");
  const result = await withDependencyCheckOutput(
    { subject, reportFile, progressEvents, signal, warn: () => {} },
    (emit) =>
      runPreparedAnalyzers(
        [
          {
            name: "repository",
            async run(progress) {
              progress("stage", subject, { stage: "investigate" });
              return repositoryBatch(completed);
            },
          },
          {
            name: "stacks",
            async run() {
              throw new Error("capture unavailable");
            },
          },
        ],
        subject,
        emit,
        signal,
        {
          async synthesize() {
            throw Error("Incomplete results cannot be synthesized.");
          },
        },
      ),
  );
  expect(result).toMatchObject({
    status: "blocked",
    reason: expect.stringContaining("capture unavailable"),
    vulnerabilities: [
      {
        status: "blocked",
        result: null,
        analyses: [
          { analyzer: "repository", status: "complete" },
          {
            analyzer: "stacks",
            status: "blocked",
            reason: "capture unavailable",
          },
        ],
        findings: [{ analyzer: "repository", location: "Handler 1" }],
      },
    ],
  });
  expect(await readdir(dir.path)).toEqual(["progress.jsonl"]);
  const events = (await readFile(progressEvents, "utf8"))
    .trim()
    .split("\n")
    .map((line) => JSON.parse(line));
  expect(events).toContainEqual(
    expect.objectContaining({ type: "stage", analyzer: "repository" }),
  );
  expect(events.at(-1)).toMatchObject({ type: "finished", outcome: "blocked" });
});

test("synthesis and independent review can page through oversized coverage", async () => {
  const coverage = Array.from({ length: 4000 }, (_, i) => unresolved(i + 1));
  const native = report([reviewed(1)], coverage);
  native.limitations = [
    ...coverage.map((item) => item.reason),
    "Independent coverage gap.",
  ];
  const proposal = {
    verdict: "unknown",
    reason: "The final parser handoff is unresolved.",
    questions: ["Does the parser reach the affected decoder?"],
    findingRefs: [0],
  };
  const review = { status: "approved", reason: "The handoff is unverified." };
  const responses = [proposal, review];
  const lengths: number[] = [];
  const pages: unknown[] = [];
  const output = await runPreparedAnalyzers(
    [{ name: "repository", run: async () => repositoryBatch(native) }],
    native.cve,
    () => {},
    signal,
    {
      synthesize: (entry) =>
        synthesizeVulnerabilityResult(entry, {
          directory: ".",
          signal,
          async runAgent({ prompt, investigationTools }) {
            lengths.push(prompt.length);
            const index = JSON.parse(
              prompt
                .split("Original findings and coverage:\n")[1]!
                .split("\n")[0]!,
            );
            expect(index.analyses[0].coverage).toMatchObject({
              dispositions: {
                paged: true,
                length: coverage.length,
                unresolved: coverage.length,
              },
              limitations: ["Independent coverage gap."],
            });
            const id = /read-evidence with id ([0-9a-f]{64})/u.exec(prompt)![1];
            const { call } = await investigationTools!();
            const page = (await call("read-evidence", {
              id,
              path: [
                "analyses",
                0,
                "coverage",
                "dispositions",
                coverage.length - 1,
              ],
            })) as { text: string };
            pages.push(JSON.parse(page.text));
            return JSON.stringify(responses.shift());
          },
        }),
    },
  );
  for (const length of lengths) expect(length).toBeLessThanOrEqual(1_048_576);
  expect(pages).toEqual([coverage.at(-1), coverage.at(-1)]);
  expect(output.status).toBe("complete");
  const issue = output.vulnerabilities[0]!;
  expect(issue.result).toMatchObject({ ...proposal, review });
  expect(issue.analyses[0]!.coverage).toMatchObject({
    dispositions: coverage,
    limitations: native.limitations,
  });
});

test("an oversized proposal is pageable even when the original findings fit", async () => {
  const entry = repositoryBatch(report([reviewed(1)])).vulnerabilities[0]!;
  const reason = "Unresolved handoff. ".repeat(53_000);
  let calls = 0;
  const result = await synthesizeVulnerabilityResult(entry, {
    directory: ".",
    signal,
    async runAgent({ prompt, investigationTools }) {
      expect(prompt.length).toBeLessThanOrEqual(1_048_576);
      if (++calls === 1) {
        expect(investigationTools).toBeUndefined();
        return JSON.stringify({
          verdict: "unknown",
          reason,
          questions: [],
          findingRefs: [0],
        });
      }
      const id = /read-evidence with id ([0-9a-f]{64})/u.exec(prompt)![1];
      const { call } = await investigationTools!();
      const value = JSON.stringify(reason.trim());
      const offset = value.length - 100;
      expect(
        await call("read-evidence", {
          id,
          path: ["proposal", "reason"],
          offset,
        }),
      ).toMatchObject({
        text: value.slice(offset),
        next: null,
      });
      return JSON.stringify({ status: "approved", reason: "Verified." });
    },
  });
  expect(result.review.status).toBe("approved");
});

test.each([
  ["exploitable", "ruled_out", /contradicts/u, 1],
  ["potentially_exploitable", "ruled_out", /contradicts/u, 1],
  ["potentially_exploitable", "unknown", /contradicts/u, 1],
  ["potentially_exploitable", "potentially_exploitable", /rejected/u, 0],
  ["exploitable", "exploitable", /rejected.*Wrong copy/u, 0],
] as const)(
  "synthesis checks finding %s against proposal %s",
  async (finding, verdict, reason, remaining) => {
    const native = report([reviewed(1, { verdict: finding })]);
    const entry = repositoryBatch(native).vulnerabilities[0]!;
    const responses = [
      { verdict, reason: "Review the codec.", questions: [], findingRefs: [0] },
      { status: "rejected", reason: "Wrong copy." },
    ];
    await expect(
      synthesizeVulnerabilityResult(entry, {
        directory: ".",
        signal,
        async runAgent(request) {
          expect(request.readOnly).toBe(true);
          expect(request.coordinator).toBe(false);
          return JSON.stringify(responses.shift());
        },
      }),
    ).rejects.toThrow(reason);
    expect(responses).toHaveLength(remaining);
  },
);

test("report and progress aliases are rejected before investigation", async () => {
  await using dir = await scopedTemporaryDirectory("report-progress-");
  const reportFile = join(dir.path, "output.json");
  const options = { subject: "npm:sample", reportFile, signal, warn: () => {} };
  const alias = join(dir.path, "alias");
  await symlink(
    dir.path,
    alias,
    process.platform === "win32" ? "junction" : "dir",
  );
  for (const progressEvents of [reportFile, join(alias, "output.json")]) {
    await expect(
      withDependencyCheckOutput({ ...options, progressEvents }, async () => {
        throw new Error("Unexpected investigation");
      }),
    ).rejects.toThrow(/different paths/u);
    expect(await readdir(dir.path)).toEqual(["alias"]);
  }
});

test("an unavailable progress log and warning stream do not prevent a retry", async () => {
  await using dir = await scopedTemporaryDirectory("report-retry-");
  const progressEvents = join(dir.path, "progress.jsonl");
  const reportFile = join(dir.path, "output.json");
  await writeFile(progressEvents, "previous run\n");
  const data = exploitabilityReportSchema.parse(repositoryReport(report([])));
  const warnings: string[] = [];
  const warn = (message: string) => {
    warnings.push(message);
    throw new Error("Closed warning stream");
  };
  await withDependencyCheckOutput(
    { subject: "npm:sample", signal, reportFile, progressEvents, warn },
    async () => data,
  );
  expect(warnings).toEqual([
    expect.stringContaining("Could not write dependency progress"),
  ]);
  expect(await readFile(progressEvents, "utf8")).toBe("previous run\n");
  expect(JSON.parse(await readFile(reportFile, "utf8"))).toEqual(data);
});

test("canceling a report save before publication leaves the name available", async () => {
  await using dir = await scopedTemporaryDirectory("report-cancel-");
  const path = join(dir.path, "output.json");
  const controller = new AbortController();
  const data = repositoryReport(report([]));
  const save = writeDependencyReportFile(path, data, controller.signal);
  controller.abort(new Error("Save canceled"));
  await expect(save).rejects.toThrow("Save canceled");
  expect(await readdir(dir.path)).toEqual([]);
  await writeDependencyReportFile(path, data, signal);
  expect(JSON.parse(await readFile(path, "utf8"))).toEqual(data);
});

test("a finished report is saved on a drive without hard links", async () => {
  await using dir = await scopedTemporaryDirectory("report-links-");
  const reportFile = join(dir.path, "output.json");
  const data = exploitabilityReportSchema.parse(repositoryReport(report([])));
  using _link = spyOn(fs, "link").mockRejectedValue(
    Object.assign(new Error("Links unsupported"), { code: "ENOTSUP" }),
  );
  await withDependencyCheckOutput(
    { subject: "npm:sample", signal, reportFile, warn() {} },
    async () => data,
  );
  // Another run that started before the save must not replace this report.
  await expect(
    writeDependencyReportFile(reportFile, "other", signal),
  ).rejects.toMatchObject({ code: "EEXIST" });
  expect(JSON.parse(await readFile(reportFile, "utf8"))).toEqual(data);
  if (process.platform !== "win32")
    expect((await stat(reportFile)).mode & 0o077).toBe(0);
  expect(await readdir(dir.path)).toEqual(["output.json"]);
});

test("failed rendering and concurrent saves do not replace another report", async () => {
  await using dir = await scopedTemporaryDirectory("report-files-");
  const path = join(dir.path, "report.html");
  const save = (data: unknown) =>
    writeDependencyReportFile(path, data, signal, "html");
  await expect(save({ wrong: "shape" })).rejects.toThrow();
  expect(await readdir(dir.path)).toEqual([]);
  const results = await Promise.allSettled(
    [
      repositoryReport(report([reviewed(1)])),
      repositoryReport(report([reviewed(2)])),
    ].map(save),
  );
  expect(results.filter((r) => r.status === "fulfilled")).toHaveLength(1);
  const published = await readFile(path, "utf8");
  expect(published.trimEnd().endsWith("</html>")).toBe(true);
  if (process.platform !== "win32")
    expect((await stat(path)).mode & 0o077).toBe(0);
  expect(await readdir(dir.path)).toEqual(["report.html"]);
});

test("a deployed revision cannot stand in for the checkout in report headers", () => {
  const checkout = {
    repository: "example/document-preview",
    sha: "0123456789abcdef0123456789abcdef01234567",
  };
  const deployed = "a".repeat(40);
  const use = reviewed(1);
  use.place.revision = deployed;
  use.evidence[0]!.commit = deployed;
  const output = repositoryReport({ ...report([use]), target: checkout });
  const header = renderDependencyReport(output).match(
    /<header class="masthead">([\s\S]*?)<\/header>/u,
  )![1]!;
  const md = renderDependencyReportMarkdown(output).split("\n\n")[1]!;
  for (const text of [header, md]) {
    expect(text).toContain(checkout.repository);
    expect(text).toContain(checkout.sha);
    expect(text).not.toContain(deployed);
  }
});

test("the terminal clears a missed MCP source after a successful lookup", async () => {
  const gap = "No evidence from the configured sources.";
  const input = report([]);
  const failed: (typeof input.searches)[number] = {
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
  input.searches.push(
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
    {
      ...failed,
      tool: "MCP inventory",
      completeness: "skipped",
      details: ["Skipped after the startup failure."],
    },
  );
  const batch = repositoryBatch({ ...input, limitations: [gap] });
  const original = structuredClone(input.searches);
  const first = terminalSummary(reviewedBatch(input.cve, batch));
  expect(first).toContain(gap);
  expect(first.split("builds · unavailable at startup")).toHaveLength(2);
  expect(first).not.toContain("Earlier startup failure.");
  expect(first).toContain("Startup failed.");
  expect(first).not.toContain("Skipped after the startup failure.");
  expect(first).toContain("deployments · skipped · No lookup.");

  for (const result of ["returned", "matches", "no_match"] as const) {
    const later = repositoryBatch({
      ...input,
      claimEvidence: {
        sources: {},
        receipts: { reply: { server: lookup.source, tool: lookup.tool } },
      },
      searches: [
        {
          ...lookup,
          finishedAt: "2099-02-01T01:00:00.000001Z",
          result,
          completeness: "unknown",
          evidenceReferences: ["reply"],
        },
      ],
    });
    const raw = await runPreparedAnalyzers(
      [batch, later].map((value) => ({
        name: "repository" as const,
        run: async () => value,
      })),
      input.cve,
      () => {},
      signal,
      {
        async synthesize() {
          throw new Error("Synthesis unavailable");
        },
      },
    );
    const blocked = terminalSummary(raw);
    expect(blocked).toContain("Investigation blocked · Synthesis unavailable");
    expect(blocked).not.toContain("builds");
    expect(blocked).toContain("deployments · skipped · No lookup.");
    expect(raw.vulnerabilities[0]!.analyses[0]!.coverage!.searches).toEqual(
      original,
    );
    raw.vulnerabilities[0]!.analyses.reverse();
    expect(terminalSummary(raw)).toEqual(blocked);
  }
});

test("an unrelated or failed receipt cannot clear an unavailable evidence source", () => {
  const source = "builds",
    tool = "lookup";
  const failure = partialSearch({
    source,
    tool: "MCP startup",
    result: "not_run",
    completeness: "unavailable",
  });
  const replies: Record<string, string>[] = [
    { server: "catalog", tool },
    { server: source, tool: "other" },
    { server: source, tool, hostStatus: "failed" },
  ];
  for (const reply of replies) {
    const raw = repositoryReport({
      ...report([]),
      claimEvidence: { sources: {}, receipts: { reply } },
      searches: [
        failure,
        partialSearch({
          source,
          tool,
          result: "returned",
          completeness: "unknown",
          evidenceReferences: ["reply"],
        }),
      ],
    });
    expect(terminalSummary(raw)).toContain("builds · unavailable at startup");
  }
});
