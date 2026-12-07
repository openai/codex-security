import { expect, test } from "bun:test";
import { readFile, readdir, stat } from "node:fs/promises";
import { join } from "node:path";
import {
  runPreparedAnalyzers,
  withDependencyCheckOutput,
  writeDependencyReportFile,
} from "../src/exploitability/check-output.js";
import { synthesizeVulnerabilityResult } from "../src/exploitability/report/synthesis.js";
import { renderDependencyReport } from "../src/exploitability/report/renderer.js";
import { renderDependencyReportMarkdown } from "../src/exploitability/report/text.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";
import {
  repositoryReport,
  repositoryBatch,
  reviewedBatch,
  terminalSummary,
  reviewed,
  report,
  unresolved,
} from "./support/dependency-report-fixtures.js";

const signal = new AbortController().signal;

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

test("synthesis cannot discard an exploitable finding or publish a rejected result", async () => {
  const native = report([reviewed(1, { verdict: "exploitable" })]);
  const entry = repositoryBatch(native).vulnerabilities[0]!;
  const proposal = {
    verdict: "exploitable",
    reason: "Attacker input reaches decode.",
    questions: [],
    findingRefs: [0],
  };
  for (const [verdict, reason] of [
    ["ruled_out", /contradicts/u],
    ["exploitable", /rejected.*Wrong copy/u],
  ] as const) {
    const responses = [
      { ...proposal, verdict },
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
    expect(responses.length).toBe(verdict === "ruled_out" ? 1 : 0);
  }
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
  );
  const batch = repositoryBatch({ ...input, limitations: [gap] });
  const original = structuredClone(input.searches);
  const first = terminalSummary(reviewedBatch(input.cve, batch));
  expect(first).toContain(gap);
  expect(first.split("builds · unavailable at startup")).toHaveLength(2);
  expect(first).not.toContain("Earlier startup failure.");
  expect(first).toContain("Startup failed.");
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
