import {
  approval,
  approvedReview,
  reference,
  type ReviewClaim,
} from "./support/dependency-review-fixture.js";
import { byteBudget } from "../src/validation/schemas.js";
import { expect, test } from "bun:test";
import { git as runGit, initGitFixture } from "./git-fixture.js";
import { readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { reviewedBatch } from "./support/dependency-report-fixtures";
import { defaultDependencyCallerScope } from "../src/validation/caller-scope";
import { scopedTemporaryDirectory } from "./support/temporary-directories";
import {
  DependencyAttemptStore,
  dependencyRecordHash,
} from "../src/validation/attempt-store";
import {
  createPremiseQueue,
  currentApproval,
  premiseKey,
  type PremiseRef,
} from "../src/validation/analyzers/repository/review-queue";
import {
  dependencyAgentPrompt,
  evidencePreviews,
} from "../src/validation/investigation-session";
import { renderDependencyReport } from "../src/validation/report/renderer";
import { prepareDependencyReport } from "../src/validation/report/model";
import {
  renderDependencyReportMarkdown,
  renderDependencyReportSummary,
} from "../src/validation/report/text";
import {
  runPreparedAnalyzers,
  type AnalyzerBatch,
  withDependencyCheckOutput,
} from "../src/validation/check-output";
import {
  approveDependencyClaims,
  reportedDeployment,
  reportedUse,
  validateDraftFinding,
  verifyProposedUse,
  type Claim,
  type Proposal,
} from "../src/validation/analyzers/repository/claims";
import {
  DependencyInvestigationBlockedError,
  runReviewedDependencyCheck as runCheck,
  type ReviewedCheckOptions,
} from "../src/validation/analyzers/repository/check";
import {
  commandEvidenceTool,
  createDependencyEvidenceCapture,
  investigationServer,
  type DependencyEvidenceRecord,
} from "../src/validation/evidence-sources";

function firstIssue(batch: AnalyzerBatch) {
  const issue = batch.vulnerabilities[0]!;
  const analysis = issue.analyses.find((a) => a.analyzer === "repository");
  if (!analysis?.coverage || !analysis.claims || !analysis.evidence)
    throw Error(batch.reason ?? "Missing reviewed repository evidence.");
  return {
    findings: issue.findings.filter((f) => f.analyzer === "repository"),
    ...analysis.coverage,
    claims: analysis.claims,
    evidence: analysis.evidence,
  };
}
function published(batch: AnalyzerBatch) {
  return reviewedBatch("npm:fixture-parser", batch);
}

function agentInput(prompt: string) {
  return JSON.parse(prompt.split("\n\n").at(-1)!);
}

function proposalJson(...uses: Proposal["uses"]) {
  return JSON.stringify({ uses, limitations: [] });
}

const signal = new AbortController().signal;

// Feed every scripted coordinator answer through the same callback as the app server.
function runReviewedDependencyCheck(
  options: ReviewedCheckOptions,
  dependencies: Parameters<typeof runCheck>[1],
) {
  return runCheck(options, {
    ...dependencies,
    async runAgent(request) {
      const submit = request.onCoordinatorAnswer;
      if (!submit) return dependencies.runAgent(request);
      let turn = request;
      for (;;) {
        const answer = await dependencies.runAgent(turn);
        const correction = await submit(answer);
        if (!correction) return answer;
        turn = { ...request, prompt: correction };
      }
    },
  });
}

function context(
  directory: string,
  scope: Parameters<typeof validateDraftFinding>[0]["scope"],
  records: DependencyEvidenceRecord[] = [],
) {
  return {
    directory,
    scope,
    signal,
    records: new Map(records.map((r) => [r.sha256, r])),
    decidingPremiseEvidence: () => [],
  };
}

async function fixture(extraFiles: Record<string, string> = {}) {
  const directory = await scopedTemporaryDirectory("dependency-reviewed-test-");
  const { path } = directory;
  initGitFixture(path, {
    "app.js": 'import parse from "fixture-parser";\nparse(request.body);\n',
    "secondary.js": 'import parse from "fixture-parser";\nparse(other.body);\n',
    "package-lock.json": '{"version":"1.0.0"}\n',
    ...extraFiles,
  });
  const git = (...args: string[]) => runGit(path, ...args);
  const revision = git("rev-parse", "HEAD");
  const pkg = { ecosystem: "npm", name: "fixture-parser" };
  const scope = {
    id: "1.1",
    revision,
    component: pkg.name,
    ecosystem: pkg.ecosystem,
  };
  const use: Proposal["uses"][number] = {
    scope: "1.1",
    location: "example",
    verdict: "potentially_exploitable",
    version: "1.0.0",
    reason: "A caller passes the submitted body to the affected parser.",
    evidence: [
      {
        path: "app.js",
        startLine: 1,
        endLine: 2,
        supports: ["affected_use", "attacker_control"],
      },
      {
        path: "package-lock.json",
        startLine: 1,
        endLine: 1,
        supports: ["affected_copy"],
      },
    ],
    observations: [],
    proof: {
      sink: { function: "parse", callSite: { path: "app.js", line: 2 } },
      conditions: [
        {
          label: "Input reaches the parser",
          status: "met",
          explanation: "The request body is passed directly to parse.",
          citations: [{ path: "app.js", line: 2 }],
        },
      ],
    },
    remainingQuestions: ["Which revision is running?"],
  };
  return {
    ...directory,
    pkg,
    revision,
    scope,
    use,
    git,
    async check(
      options: Omit<ReviewedCheckOptions, "directory" | "subject" | "signal">,
      dependencies: Parameters<typeof runReviewedDependencyCheck>[1],
    ) {
      return runReviewedDependencyCheck(
        { directory: path, subject: "npm:fixture-parser", signal, ...options },
        dependencies,
      );
    },
  };
}

test("a rejected correction cannot hide the approved caller from a later disposition", async () => {
  await using f = await fixture();
  let replacement;
  const batch = await f.check(
    { vulnDescription: "Parser issue" },
    {
      async runAgent(req) {
        if (!req.coordinator) {
          const { claims } = agentInput(req.prompt);
          const [claim] = claims;
          if (claim.revision === 2) {
            const decision = approval(claim, "Caller not established.");
            decision.approved = false;
            return JSON.stringify({ decisions: [decision] });
          }
          if (claim.payload.kind === "disposition")
            replacement = claim.previousUse;
          return approvedReview(claims);
        }
        const { call } = await req.investigationTools!();
        const record = (expectedRevision: number, change: object) =>
          call("record-assessments", {
            assessments: [{ id: "handler", expectedRevision, ...change }],
          });
        const review = () =>
          call("query-claims", { ids: ["assessment:handler"], wait: true });
        await record(0, { use: f.use });
        expect(await review()).toMatchObject([{ state: "approved" }]);
        await record(1, { use: { ...f.use, location: "another handler" } });
        expect(await review()).toMatchObject([{ state: "rejected" }]);
        const dismiss = (path: string) =>
          record(2, {
            disposition: {
              kind: "dismissed",
              scope: f.use.scope,
              locations: [{ path, line: 2 }],
              reason: "Only called in a test fixture.",
              evidence: [
                { path, startLine: 1, endLine: 2, supports: ["context"] },
              ],
              observations: [],
            },
          });
        await expect(dismiss("secondary.js")).rejects.toThrow(
          "same scope and caller",
        );
        await dismiss("./app.js");
        return proposalJson();
      },
    },
  );
  expect(batch.status).toBe("complete");
  expect(replacement).toMatchObject({
    id: "assessment:handler",
    revision: 1,
    payload: { kind: "use", use: { proof: f.use.proof } },
  });
});

test("a large coverage review keeps every approved caller and can page the original source", async () => {
  const app =
    'import parse from "fixture-parser";\nparse(request.body); // ' +
    "x".repeat(360_000) +
    " end\n";
  await using f = await fixture({ "app.js": app });
  const locations = ["reader", "dispatch", "indexer"];
  let reviewed = false;
  const batch = await runReviewedDependencyCheck(
    {
      directory: f.path,
      subject: "npm:fixture-parser",
      vulnDescription: "Parser issue",
      signal,
    },
    {
      async runAgent(req) {
        expect(req.prompt.length).toBeLessThanOrEqual(1_048_576);
        const { call } = await req.investigationTools!();
        if (req.coordinator) {
          for (const location of locations) {
            await call("record-assessments", {
              assessments: [
                {
                  id: location,
                  expectedRevision: 0,
                  use: { ...f.use, location },
                },
              ],
            });
            await call("query-claims", {
              ids: ["assessment:" + location],
              wait: true,
            });
          }
          return proposalJson();
        }
        const { claims, approvedClaims } = agentInput(req.prompt);
        if (claims[0].payload.kind === "coverage") {
          reviewed = true;
          expect(
            approvedClaims
              .map((claim: { location: string }) => claim.location)
              .sort(),
          ).toEqual([...locations].sort());
          expect(approvedClaims.at(-1)).toMatchObject({
            verdict: f.use.verdict,
            conclusion: f.use.reason,
            sources: [
              { path: "app.js", startLine: 1, endLine: 2 },
              { path: "package-lock.json", startLine: 1, endLine: 1 },
            ],
          });
          const id = /read-evidence with id ([0-9a-f]{64})/u.exec(
            req.prompt,
          )![1];
          const offset = 360_000;
          const page = await call("read-evidence", {
            id,
            path: [
              "approvedClaims",
              2,
              "payload",
              "use",
              "evidence",
              0,
              "excerpt",
            ],
            offset,
          });
          expect(page).toMatchObject({
            text: JSON.stringify(app).slice(offset),
            next: null,
          });
          expect(await call("read-evidence", { tool: "agent_input" })).toEqual({
            receipts: [],
            next: null,
          });
        }
        return approvedReview(claims);
      },
    },
  );
  expect(reviewed, batch.reason).toBe(true);
});

test("paged input hashes the JSON snapshot and retains opaque result keys", () => {
  const text = "x".repeat(1_048_576);
  const result = { text, ["__proto__"]: { retained: true } };
  const { packet } = dependencyAgentPrompt([], {
    ...result,
    omitted: undefined,
  });
  const original = {
    server: investigationServer,
    tool: "agent_input",
    arguments: {},
    result,
  };
  expect(packet).toStrictEqual({
    ...original,
    sha256: dependencyRecordHash(original),
  });
  expect(() => dependencyAgentPrompt([], { toJSON: () => [text] })).toThrow(
    /result/u,
  );
});

test("paged coverage reviews distinguish dismissed and unresolved dispositions", () => {
  const excerpt = "x".repeat(530_000);
  const commit = "a".repeat(40);
  const hash = "b".repeat(64);
  const approvedClaims = (["dismissed", "unresolved"] as const).map((kind) => ({
    id: kind,
    hash,
    revision: 1,
    decision: undefined,
    payload: {
      kind: "disposition" as const,
      disposition: {
        kind,
        revision: commit,
        scope: "app",
        location: "app.js:1",
        locations: [{ path: "app.js", line: 1 }],
        observations: [],
        boundReceipts: [],
        findingEvidence: [],
        reason: "Reviewed the caller.",
        evidence: [
          {
            path: "app.js",
            startLine: 1,
            endLine: 1,
            excerpt,
            commit,
            blob: commit,
            contentSha256: hash,
            supports: [],
          },
        ],
      },
    },
  }));
  const { prompt, packet } = dependencyAgentPrompt([], { approvedClaims });
  expect(packet).toBeDefined();
  expect(prompt).not.toContain(excerpt);
  expect(packet?.result["approvedClaims"]).toEqual(
    JSON.parse(JSON.stringify(approvedClaims)),
  );
  expect(agentInput(prompt).approvedClaims).toMatchObject([
    {
      kind: "disposition",
      dispositionKind: "dismissed",
      location: "app.js:1",
      sources: [{ path: "app.js", startLine: 1, endLine: 1 }],
    },
    { kind: "disposition", dispositionKind: "unresolved" },
  ]);
});

test("reviewed trace and service citations keep their revision through publication and rendering", async () => {
  await using f = await fixture();
  const scope = f.scope;
  const site = { path: "secondary.js", line: 2 };
  f.use.trace = [
    {
      kind: "source",
      label: "Request body",
      site,
      argument: "request.body",
    },
  ];
  f.use.proof.sink!.argument = "request.body";
  await expect(
    validateDraftFinding({
      ...context(f.path, scope),
      use: f.use,
      affectedVersion: true,
    }),
  ).rejects.toThrow(/trace/u);
  site.path = "../app.js";
  await expect(
    validateDraftFinding({ ...context(f.path, scope), use: f.use }),
  ).rejects.toThrow(/safe scan-relative/i);
  site.path = "./app.js";
  f.use.proof.sink!.callSite.path = "./app.js";
  f.use.proof.conditions[0]!.citations[0]!.path = "./app.js";
  const evidence = [
    { kind: "source" as const, path: "./app.js", startLine: 2, endLine: 2 },
  ];
  const use = {
    ...f.use,
    services: [
      { id: "preview", name: "Preview service", source: "checkout", evidence },
    ],
  };
  const result = await f.check(
    { vulnDescription: "A parser issue." },
    {
      runAgent: async ({ prompt }) => {
        const input = agentInput(prompt);
        if (!input.claims) return proposalJson(use);
        const reviewed = input.claims[0].payload.use;
        expect(reviewed.findingEvidence).toContainEqual({
          field: "trace[0].site",
          keys: [dependencyRecordHash(reviewed.evidence[0])],
        });
        return approvedReview(input.claims);
      },
    },
  );
  const saved = firstIssue(result).findings[0]!;
  expect(saved.trace?.[0]).toMatchObject({
    site: { path: "app.js", commit: f.revision },
    argument: "request.body",
  });
  expect(saved.proof?.sink?.callSite).toMatchObject({
    path: "app.js",
    commit: f.revision,
  });
  expect(saved.proof?.conditions[0]?.citations[0]?.path).toBe("app.js");
  const expected = { ...evidence[0]!, path: "app.js", commit: f.revision };
  expect(saved.services?.[0]?.evidence[0]).toEqual(expected);
  for (const render of [
    renderDependencyReport,
    renderDependencyReportMarkdown,
  ]) {
    const output = render(published(result));
    expect(output).toContain("Preview service");
  }
  const ref = saved.services![0]!.evidence[0]!;
  if (ref.kind !== "source") throw new Error("Expected a source citation");
  ref.commit = "d".repeat(40);
  expect(renderDependencyReport(published(result))).not.toContain(
    "Preview service",
  );
});

test("repository investigators share pinned source notes without promoting assertions to reviewed claims", async () => {
  const captured = 'export const selectedMode = "archive";';
  const path = " modes.js";
  await using f = await fixture({
    [path]: captured + "\n",
    "modes.js": 'export const selectedMode = "live";\n',
  });
  f.git("remote", "add", "origin", "git@example.invalid:team/parser.git");
  const tool = "update-graph";
  const graph = "query-graph";
  const assertion = {
    question: "Which mode is configured?",
    scope: "parser",
    claim: "The checkout selects an archive mode.",
  };
  const range = { path, startLine: 1, endLine: 1 };
  const input = { ...assertion, evidence: [range] };
  let noteId = "";
  let reviewerRead = false;
  const result = await f.check(
    { vulnDescription: "Parser issue" },
    {
      async runAgent(req) {
        if (req.coordinator)
          f.git("commit", "--allow-empty", "-qm", "Advance checkout");
        const tools = await req.investigationTools!();
        if (!req.coordinator) {
          const packet = agentInput(req.prompt);
          expect(tools.definitions.some((d) => d.name === tool)).toBe(false);
          await expect(tools.call(tool, { note: input })).rejects.toThrow();
          expect(
            await tools.call(graph, { note: { id: noteId } }),
          ).toMatchObject({
            note: {
              id: noteId,
              value: {
                scope: assertion.scope,
                question: assertion.question,
                statement: assertion.claim,
                sources: [
                  { ...range, commit: f.revision, excerpt: captured + "\n" },
                ],
              },
            },
          });
          reviewerRead = true;
          return approvedReview(packet.claims);
        }
        const other = await req.investigationTools!();
        const query = (note: unknown) => other.call(graph, { note });
        await writeFile(
          join(f.path, path),
          "export const selectedMode = null;\n",
        );
        const written = (await tools.call(tool, { note: input })) as {
          note: { id: string };
        };
        noteId = written.note.id;
        expect(await other.call(tool, { note: input })).toEqual(written);
        for (const bad of [
          { ...range, commit: "0".repeat(40) },
          { ...range, path: "../outside.js" },
        ]) {
          await expect(
            tools.call(tool, {
              note: { ...input, claim: "Unverified.", evidence: [range, bad] },
            }),
          ).rejects.toThrow();
        }
        const listing = {
          notes: [
            {
              id: noteId,
              question: assertion.question,
              scope: assertion.scope,
              statement: assertion.claim,
            },
          ],
        };
        expect(await query({})).toMatchObject(listing);
        expect(await query({ search: "selectedMode" })).toMatchObject(listing);
        expect(await query({ id: noteId, search: "missing" })).toEqual({
          note: null,
        });
        expect(await other.call("query-claims", {})).toEqual([]);
        await expect(
          other.call("record-assessments", {
            assessments: [
              {
                id: "unsupported",
                expectedRevision: 0,
                use: {
                  ...f.use,
                  premises: [
                    {
                      id: noteId,
                      revision: 1,
                      hash: noteId.slice("note:".length),
                    },
                  ],
                },
              },
            ],
          }),
        ).rejects.toThrow("currently approved premise");
        return proposalJson(f.use);
      },
    },
  );
  expect(result.target).toEqual({ repository: "team/parser", sha: f.revision });
  expect(reviewerRead, result.reason).toBe(true);
  expect(
    firstIssue(result)
      .claims.map((c) => c.id)
      .sort(),
  ).toEqual(["coverage", "use-1"]);
});

test.each(["incomplete", "complete"] as const)(
  "source-work partitions share checkpoints and report %s coverage",
  async (completion) => {
    await using f = await fixture();
    const paths = ["app.js", "package-lock.json", "secondary.js"];
    const tool = "update-graph";
    let reviewedLimitations: string[] = [];
    const result = await f.check(
      { vulnDescription: "Parser issue" },
      {
        async runAgent(req) {
          const { call, definitions } = await req.investigationTools!();
          if (!req.coordinator) {
            const packet = agentInput(req.prompt);
            for (const claim of packet.claims) {
              if (claim.payload.kind !== "coverage") continue;
              reviewedLimitations = claim.payload.limitations;
              expect(definitions.some((d) => d.name === tool)).toBe(false);
              expect(
                await call("query-graph", { sourceWork: {} }),
              ).toMatchObject({
                source_work: {
                  remainingFileCount: completion === "complete" ? 0 : 1,
                },
              });
            }
            return approvedReview(packet.claims);
          }
          const other = await req.investigationTools!();
          const record = (sourceWork: unknown) => call(tool, { sourceWork });
          const query = (sourceWork: unknown) =>
            other.call("query-graph", { sourceWork });
          const roster = {
            operation: "append_roster_page",
            id: "imports",
            owner: "search",
            search: "Parser references",
            sourceRefs: ["checkout-search"],
          };
          await record({
            ...roster,
            paths,
            declaredComplete: false,
            gaps: [
              {
                id: "late-page",
                description: "Remaining import search timed out.",
              },
            ],
          });
          // A reader cannot remove the recorded references from later coverage.
          const snapshot = (await query({
            rosterId: "imports",
            page: { view: "pages", limit: 1 },
          })) as {
            source_work: { page: { items: { sourceRefs: string[] }[] } };
          };
          snapshot.source_work.page.items[0]!.sourceRefs.length = 0;
          const view = {
            rosterId: "imports",
            page: { view: "unassigned", limit: 2 },
          };
          const first = (await query(view)) as {
            source_work: { page: { items: string[]; nextCursor: unknown } };
          };
          expect(first.source_work.page.items).toEqual(paths.slice(0, 2));
          const next = {
            ...view,
            page: { ...view.page, cursor: first.source_work.page.nextCursor },
          };
          expect(await query(next)).toMatchObject({
            source_work: { page: { items: paths.slice(2), nextCursor: null } },
          });
          await record({
            operation: "assign_partition",
            id: "first",
            owner: "reader",
            rosterId: "imports",
            paths: paths.slice(0, 2),
          });
          await expect(query(next)).rejects.toThrow(
            "changed since this cursor",
          );
          const examine = {
            operation: "record_examined",
            partitionId: "first",
          };
          // Reject the whole batch without marking any of the valid paths.
          await expect(record({ ...examine, paths })).rejects.toThrow(
            "outside the source partition",
          );
          await record({ ...examine, paths: [paths[0]] });
          expect(
            await query({
              partitionId: "first",
              page: { view: "remaining", limit: 10 },
            }),
          ).toMatchObject({
            source_work: {
              owner: "reader",
              page: { items: [paths[1]] },
            },
          });
          if (completion === "complete") {
            await record({
              ...roster,
              expectedRevision: 1,
              declaredComplete: true,
              paths: [],
              gaps: [],
              resolutions: [{ id: "late-page", sourceRef: "retried-search" }],
            });
            await record({
              operation: "assign_partition",
              id: "last",
              rosterId: "imports",
              owner: "search",
              paths: [paths[2]],
            });
            for (const [partitionId, path] of [
              ["first", paths[1]],
              ["last", paths[2]],
            ])
              await other.call(tool, {
                sourceWork: {
                  operation: "record_examined",
                  partitionId,
                  paths: [path],
                },
              });
          }
          return proposalJson(f.use);
        },
      },
    );
    const report = firstIssue(result);
    expect(report.findings[0]!.verdict).toBe(f.use.verdict);
    expect(report.limitations).toEqual(reviewedLimitations);
    if (completion === "complete") expect(reviewedLimitations).toEqual([]);
    else {
      const limitation = reviewedLimitations.find((line) =>
        line.includes('roster "imports"'),
      )!;
      expect(limitation).toContain("Remaining import search timed out.");
      expect(limitation).toContain('unassigned files ["secondary.js"]');
      expect(limitation).toContain(
        'partition "first" has unexamined files ["package-lock.json"]',
      );
      expect(limitation).toContain("checkout-search");
    }
  },
);

test("package checks freeze each advisory independently and verify exact source and review references", async () => {
  await using f = await fixture();
  const events: {
    type: string;
    subject?: string;
    fields?: Record<string, unknown>;
  }[] = [];
  const result = await f.check(
    {
      onProgress(type, subject, fields) {
        events.push({ type, subject, fields });
      },
    },
    {
      lookupPackage: async () =>
        ["CVE-2099-0001", "CVE-2099-0002"].map((id) => ({
          id,
          advisories: [],
        })),
      runAgent: async (req) => {
        expect(req.readOnly).toBe(true);
        const input = agentInput(req.prompt);
        expect(input.sources).toBeUndefined();
        expect(input.sinks).toBeUndefined();
        expect(input.excludedSourcePaths).toBeUndefined();
        if (!input.claims) return proposalJson(f.use);
        expect(input.claims[0].payload.use.evidence[0].excerpt).toContain(
          "parse(request.body)",
        );
        expect(input.claims[0].payload.use.evidence[0].commit).toBe(f.revision);
        return approvedReview(input.claims);
      },
    },
  );
  expect(
    result.vulnerabilities.map((v) => v.kind === "advisory" && v.id),
  ).toEqual(["CVE-2099-0001", "CVE-2099-0002"]);
  expect(firstIssue(result).assumptions).toEqual([
    defaultDependencyCallerScope,
  ]);
  const [use] = firstIssue(result).findings;
  expect(use?.location).toBe("example");
  expect(use?.verdict).toBe("potentially_exploitable");
  const claim = firstIssue(result).claims.find(
    (c) => c.id === use?.conclusionClaim?.id,
  )!;
  expect(use?.conclusionClaim?.hash).toBe(claim.hash);
  expect(claim.state).toBe("approved");
  for (const advisoryId of ["CVE-2099-0001", "CVE-2099-0002"]) {
    const details = (type: string) =>
      events.find((e) => e.subject === advisoryId && e.type === type)?.fields;
    expect(details("reviewed")).toMatchObject({
      location: "app.js:2",
      verdict: "potentially_exploitable",
      component: "fixture-parser",
      version: "1.0.0",
    });
  }
});

test("caller descriptions stay scoped and a source-only positive is blocked", async () => {
  await using f = await fixture();
  await expect(
    f.check(
      { vulnDescription: "Incorrect length validation." },
      {
        lookupPackage: async () => {
          throw Error("Unexpected registry lookup");
        },
        runAgent: async ({ prompt }) => {
          const { issue } = agentInput(prompt);
          if (issue)
            expect(issue.description).toBe("Incorrect length validation.");
          return proposalJson({
            ...f.use,
            verdict: "exploitable",
            remainingQuestions: [],
          });
        },
      },
    ),
  ).resolves.toMatchObject({
    status: "blocked",
    reason: expect.stringContaining("running workload"),
  });
});

test("an empty sink list fails before advisory lookup, while an empty source list rules out a positive use", async () => {
  await using f = await fixture();
  const unexpected = async () => {
    throw new Error("Unexpected lookup or model call");
  };
  await expect(
    f.check(
      { endpointScope: { sinks: [] } },
      { lookupPackage: unexpected, runAgent: unexpected },
    ),
  ).rejects.toThrow("at least one sink endpoint");
  await expect(
    f.check(
      {
        vulnDescription: "Incorrect length validation.",
        endpointScope: { sources: [] },
      },
      { runAgent: async () => proposalJson(f.use) },
    ),
  ).resolves.toMatchObject({
    status: "blocked",
    reason: expect.stringContaining("explicitly empty source boundary"),
  });
});

test("caller scope narrows discovery and reaches both agents and the empty report", async () => {
  await using repo = await scopedTemporaryDirectory("scope-check-");
  initGitFixture(repo.path, {
    "tests/package.json": '{"dependencies":{"fixture-parser":"1.0.0"}}',
  });
  const limitation = "No matching call site was identified.";
  for (const scope of [undefined, "Include independent test utilities."]) {
    const expected = scope ?? defaultDependencyCallerScope;
    if (!scope)
      expect(expected).toMatch(
        /production.*independent test.*outside.*unless.*production runtime/iu,
      );
    const roles: string[] = [];
    const result = await runReviewedDependencyCheck(
      {
        directory: repo.path,
        subject: "npm:fixture-parser",
        signal,
        vulnDescription: "Unsafe parse.",
        scope,
        endpointScope: { sources: [], sinks: ["parse"] },
        excludePaths: ["examples"],
      },
      {
        runAgent: async ({ prompt, coordinator, investigationTools }) => {
          const input = agentInput(prompt);
          const { claims } = input;
          roles.push(coordinator ? "investigator" : "reviewer");
          expect(input.callerScope).toBe(expected);
          expect(input.scopes).toMatchObject([{ component: "fixture-parser" }]);
          expect(input.sources).toEqual([]);
          expect(input.sinks).toEqual([{ function: "parse" }]);
          expect(input.excludedSourcePaths).toEqual(["examples"]);
          if (claims) return approvedReview(claims);
          const { call } = await investigationTools!();
          await call("trace-code", {
            package: "fixture-parser",
            paths: ["."],
            source_only: true,
            max_hops: 1,
            time_budget_ms: 10000,
          });
          return JSON.stringify({ uses: [], limitations: [limitation] });
        },
      },
    );
    expect(roles).toEqual(["investigator", "reviewer"]);
    const report = firstIssue(result);
    expect(result.vulnerabilities[0]!.findings).toEqual([]);
    expect(report.limitations).toContain(limitation);
    expect(report.searches).toHaveLength(1);
    const search = report.searches[0]!;
    expect(search.tool).toBe("trace-code");
    if (Bun.which("rg")) {
      expect(search.completeness).toBe("complete");
      expect(search.result).toBe(scope ? "matches" : "no_match");
      if (!scope)
        expect(search.details.join("\n")).toContain("tests/package.json");
    } else {
      expect(search.completeness).toBe("partial");
      expect(search.result).toBe("unknown");
      expect(search.details.join("\n")).toContain("ripgrep is unavailable");
    }
    const [boundaries] = report.assumptions;
    expect(boundaries).toContain(expected);
    expect(boundaries).toContain("source boundary: []");
    expect(boundaries).toContain('sink boundary: [{"function":"parse"}]');
    expect(boundaries).toContain('broad source searches: ["examples"]');
  }
});

test("review gets the requested endpoints, resolved alias and opposing verdicts together", async () => {
  await using f = await fixture({
    "app.js":
      'import { decode as parse } from "fixture-parser";\nexport const handler = request => parse(request.body);\n',
    "secondary.js":
      'import { inspect as parse } from "fixture-parser";\nexport const handler = request => parse(request.body);\n',
  });
  const sources = [{ function: "handler" }];
  const sinks = [{ function: "decode" }];
  const exclusion = structuredClone(f.use);
  exclusion.verdict = "ruled_out";
  exclusion.reason = "The caller cannot supply input.";
  exclusion.evidence[0]!.supports.push("exclusion");
  exclusion.proof.conditions[0]!.status = "ruled_out";
  exclusion.proof.conditions[0]!.explanation = exclusion.reason;
  exclusion.remainingQuestions = [];
  const unrelated = structuredClone(f.use);
  unrelated.location = "secondary";
  unrelated.evidence[0]!.path = "secondary.js";
  unrelated.proof.sink!.callSite.path = "secondary.js";
  unrelated.proof.conditions[0]!.citations[0]!.path = "secondary.js";

  let reviews = 0;
  const reason =
    "Reconcile the handler verdicts and exclude the unrelated inspect call.";
  const result = await f.check(
    {
      vulnDescription: "Incorrect length validation.",
      endpointScope: { sources: ["handler"], sinks: ["decode"] },
    },
    {
      runAgent: async ({ prompt }) => {
        const { claims, feedback, ...input } = agentInput(prompt);
        if (feedback) {
          expect(feedback.reason).toContain(reason);
          return proposalJson(f.use);
        }
        expect(input).toMatchObject({ sources, sinks });
        if (!claims) return proposalJson(f.use, exclusion, unrelated);
        if (++reviews === 2) return approvedReview(claims);
        const [positive, negative, other] = claims;
        expect(positive.payload.use.proof.sink.function).toBe("parse");
        expect(positive.payload.use.evidence[0].excerpt).toContain(
          "decode as parse",
        );
        expect(negative.payload.use.verdict).toBe("ruled_out");
        expect(other.payload.use.evidence[0].excerpt).toContain(
          "inspect as parse",
        );
        return JSON.stringify({
          decisions: claims.map((claim: ReviewClaim) => ({
            ...approval(claim, reason),
            approved: false,
          })),
        });
      },
    },
  );
  expect(reviews).toBe(2);
  expect(firstIssue(result).findings.map((use) => use.verdict)).toEqual([
    "potentially_exploitable",
  ]);
});

test("Git repositories and an npm package sharing a name keep distinct package scopes", async () => {
  await using f = await fixture();
  const cve = "CVE-2099-0001";
  const first = "https://example.invalid/one/fixture-parser.git";
  const second = "https://example.invalid/two/fixture-parser.git";
  const annotated =
    "https://git@example.invalid/one/fixture-parser.git?ref=a#readme";
  const advisory = {
    id: cve,
    url: "https://example.invalid/advisory",
    affected: [
      { package: f.pkg },
      {
        ranges: [annotated, second, first, first].map((repo) => ({
          type: "GIT",
          repo,
          events: [{ introduced: "0" }],
        })),
      },
    ],
  };
  const result = await runReviewedDependencyCheck(
    { directory: f.path, subject: cve, signal },
    {
      lookupCve: async () => ({
        cve,
        advisories: [advisory],
      }),
      runAgent: async ({ prompt }) => {
        const { scopes, claims } = agentInput(prompt);
        if (claims) return approvedReview(claims);
        expect(scopes).toMatchObject([
          { component: f.pkg.name, ecosystem: "npm" },
          { component: f.pkg.name, ecosystem: "GIT", gitRepository: first },
          { component: f.pkg.name, ecosystem: "GIT", gitRepository: second },
        ]);
        return JSON.stringify({
          uses: [
            {
              ...f.use,
              scope: scopes[1].id,
              version: null,
              verdict: "unknown",
            },
          ],
          outOfScope: [scopes[0], scopes[2]].map(({ id }) => ({
            scope: id,
            reason: "The declared origin differs.",
          })),
          limitations: [],
        });
      },
    },
  );
  expect(firstIssue(result)).toMatchObject({
    findings: [
      { component: "fixture-parser", version: null, verdict: "unknown" },
    ],
  });
});

test("an investigator checks frozen versions and accounts for every package, including an unresolved handoff", async () => {
  await using f = await fixture({
    "package.json": JSON.stringify({
      name: "example",
      dependencies: { "fixture-parser": "1.0.0" },
    }),
    "secondary.js":
      'import adapt from "fixture-adapter";\nadapt(other.body);\n',
  });
  const adapter = { ecosystem: "npm", name: "fixture-adapter" };
  const cve = "CVE-2099-0001";
  const affected = [f.pkg, adapter].map((pkg) => ({
    package: pkg,
    versions: ["1.0.0"],
  }));
  const advisory = {
    id: cve,
    url: "https://example.invalid/advisories/fixture",
    affected,
  };
  const observedCaller = { path: "secondary.js", line: 2 };
  const explanation = {
    scope: "2.1",
    reason: "No adapter manifest or selected version was found.",
  };
  const handoff = "Determine which adapter implementation this caller selects.";
  const checked = await runCheck(
    { directory: f.path, subject: cve, signal },
    {
      lookupCve: async () => ({
        cve,
        advisories: [advisory],
      }),
      async runAgent(req) {
        const packet = agentInput(req.prompt);
        if (!req.coordinator) {
          return approvedReview(packet.claims);
        }
        const submit = (outOfScope: { scope: string; reason: string }[]) =>
          req.onCoordinatorAnswer!(
            JSON.stringify({ uses: [], limitations: [], outOfScope }),
          );
        const feedback = async (
          scope: (typeof explanation)[],
          reason: string,
        ) =>
          expect(JSON.parse((await submit(scope))!).feedback.reason).toContain(
            reason,
          );
        await feedback([explanation], "omitted fixture-parser");
        const { call } = await req.investigationTools!();
        expect(
          await call("is-version-affected", {
            package: "npm:fixture-parser",
            version: "1.0.0",
          }),
        ).toMatchObject({ affected: true, advisories: [{ id: cve }] });
        await call("record-assessments", {
          assessments: [
            { id: "parser", expectedRevision: 0, use: f.use },
            {
              id: "adapter",
              expectedRevision: 0,
              disposition: {
                kind: "unresolved",
                scope: explanation.scope,
                reason: handoff,
                locations: [],
                evidence: [
                  {
                    path: observedCaller.path,
                    startLine: 1,
                    endLine: 2,
                    supports: ["context"],
                  },
                ],
                observations: [],
              },
            },
          ],
        });
        expect(await submit([explanation])).toBeUndefined();
        return JSON.stringify({
          uses: [],
          limitations: [],
          outOfScope: [explanation],
        });
      },
    },
  );
  const result = firstIssue(checked);
  expect(checked.target?.sha).toBe(f.revision);
  expect(result.findings).toMatchObject([
    { conclusionClaim: { id: "assessment:parser", revision: 1 } },
  ]);
  expect(
    result.limitations.some(
      (text) =>
        text.includes(adapter.name) && text.includes(explanation.reason),
    ),
  ).toBe(true);
  expect(result.dispositions).toMatchObject([
    {
      kind: "unresolved",
      reason: handoff,
      conclusionClaim: { id: "assessment:adapter" },
      evidence: [
        {
          path: observedCaller.path,
          commit: f.revision,
          startLine: 1,
          endLine: 2,
        },
      ],
    },
  ]);
});

test("replacing an approved premise invalidates transitive users and preserves independent siblings", async () => {
  const store = new DependencyAttemptStore(":memory:");
  const evidence = "a".repeat(64);
  const queue = createPremiseQueue({
    store,
    signal,
    directory: ".",
    revision: "fixture",
    records: new Map(),
    review: async () => {},
    assertWritable() {},
  });
  function submit(
    id: string,
    dependencies: PremiseRef[],
    receiptIds: string[],
    expectedRevision = 0,
  ) {
    return store.recordClaim(
      "premise:" + id,
      {
        kind: "premise",
        scope: "fixture",
        statement: "Evidence for " + id + " at " + expectedRevision,
        sources: [],
        dependencies,
        receiptIds,
      },
      expectedRevision,
    );
  }
  function decision(claim: Claim, key: string, approved = true) {
    return {
      ...reference(claim),
      approved,
      reason: "Checked.",
      evidenceKeys: [key],
    };
  }
  function approve(claim: Claim, key: string) {
    approveDependencyClaims(store, [claim], [decision(claim, key)]);
  }
  try {
    const base = submit("binding", [], [evidence]);
    expect(() => approve(base, "foreign-receipt")).toThrow(
      "select the deciding evidence",
    );
    approve(base, evidence);

    const parent = submit("caller", [reference(base)], []);
    approve(parent, premiseKey(base));
    const leaf = submit("service", [reference(parent)], []);
    approve(leaf, premiseKey(parent));
    const sibling = submit("other-service", [], [evidence]);
    expect(currentApproval(store, leaf)?.approved).toBe(true);
    const corrected = submit("binding", [], [evidence], base.revision);
    approve(corrected, evidence);
    expect(() => approve(base, evidence)).toThrow("current claim revisions");
    expect(currentApproval(store, corrected)?.approved).toBe(true);
    expect(currentApproval(store, leaf)).toBeUndefined();
    expect(() =>
      approveDependencyClaims(
        store,
        [leaf, sibling],
        [decision(leaf, premiseKey(parent)), decision(sibling, evidence)],
      ),
    ).toThrow("currently approved premise");
    expect(currentApproval(store, leaf)).toBeUndefined();
    expect(await queue.query({ ids: [parent.id, leaf.id] })).toMatchObject([
      { state: "rejected" },
      { state: "rejected" },
    ]);
    expect(currentApproval(store, sibling)?.approved).toBe(true);
    const rejected = submit("missing", [], [evidence]);
    expect(() =>
      approveDependencyClaims(
        store,
        [sibling, rejected],
        [decision(sibling, evidence), decision(rejected, evidence, false)],
      ),
    ).toThrow("Independent review rejected");
    expect(currentApproval(store, sibling)?.approved).toBe(true);
    expect(currentApproval(store, rejected)).toBeUndefined();
  } finally {
    store.close();
  }
});

test("an unsuccessful report keeps its progress log and leaves no published report", async () => {
  await using f = await scopedTemporaryDirectory("dependency-output-test-");
  const progressEvents = join(f.path, "progress.jsonl");
  const failed = join(f.path, "failed.json");
  await expect(
    withDependencyCheckOutput(
      {
        subject: "npm:fixture-parser",
        signal,
        warn: () => {},
        reportFile: failed,
        progressEvents,
      },
      async (emit) => {
        emit("stage", "sample", { stage: "review" });
        throw Error("unavailable");
      },
    ),
  ).rejects.toThrow("unavailable");
  expect(
    (await readFile(progressEvents, "utf8"))
      .trim()
      .split("\n")
      .map((line) => JSON.parse(line).type),
  ).toEqual(["stage", "finished"]);
  await expect(readFile(failed)).rejects.toMatchObject({ code: "ENOENT" });
});

test("host feedback repairs a bad citation and an independent rejection requires approval of a new revision", async () => {
  await using f = await fixture();
  let investigations = 0,
    reviews = 0;
  const report = await f.check(
    {
      vulnDescription: "Untrusted input reaches the parser.",
    },
    {
      runAgent: async ({ prompt }) => {
        const input = agentInput(prompt);
        if (input.claims) {
          reviews++;
          return JSON.stringify({
            decisions: input.claims.map((claim: ReviewClaim) => ({
              ...approval(claim),
              approved: reviews > 1 || claim.id === "coverage",
              reason:
                reviews === 1
                  ? "Explain the observed data flow more precisely."
                  : "Checked the revised citation.",
            })),
          });
        }
        investigations++;
        const use = structuredClone(f.use);
        if (investigations === 1) use.proof.sink!.callSite.line = 3;
        if (investigations === 2)
          expect(input.feedback.reason).toContain("outside the citations");
        if (investigations === 3) {
          expect(input.feedback.reason).toContain(
            "Independent review rejected",
          );
          use.reason =
            "The handler passes request.body directly to parse on line 2.";
        }
        return proposalJson(use);
      },
    },
  );
  expect(firstIssue(report).findings[0]!.conclusionClaim?.revision).toBe(2);
  expect([investigations, reviews]).toEqual([3, 2]);
});

test.each(["corrected", "exhausted"] as const)(
  "the same coordinator can correct an invalid final submission (%s)",
  async (mode) => {
    await using f = await fixture();
    let coordinatorStarts = 0;
    let submissions = 0;
    let write: () => Promise<unknown>;
    const result = runCheck(
      {
        directory: f.path,
        subject: "npm:fixture-parser",
        signal,
        vulnDescription: "Parser input",
      },
      {
        async runAgent(req) {
          if (!req.coordinator) {
            await expect(write()).rejects.toThrow(
              "Investigation writes are closed.",
            );
            return approvedReview(agentInput(req.prompt).claims);
          }
          const { call } = await req.investigationTools!();
          write = () =>
            call("update-graph", {
              sourceWork: {
                operation: "append_roster_page",
                id: "search-" + submissions,
                owner: "coordinator",
                paths: [],
                search: "other callers",
                sourceRefs: [],
                gaps: [],
                declaredComplete: true,
              },
            });
          coordinatorStarts++;
          // A persistent transport requests only the correction for its next turn.
          for (;;) {
            submissions++;
            const use = structuredClone(f.use);
            if (mode === "exhausted" || submissions < 4)
              use.proof.sink!.callSite.line = 3;
            const answer = proposalJson(use);
            const next = await req.onCoordinatorAnswer!(answer);
            if (next === undefined) return answer;
            const correction = JSON.parse(next);
            expect(Object.keys(correction)).toEqual(["feedback"]);
            expect(correction.feedback.reason).toContain(
              "outside the citations",
            );
            await write();
            if (submissions >= 10)
              throw Error("An eleventh submission was requested");
          }
        },
      },
    );
    if (mode === "corrected") {
      const report = await result;
      expect(firstIssue(report).findings[0]!.verdict).toBe(
        "potentially_exploitable",
      );
      expect(submissions).toBe(4);
    } else {
      await expect(result).resolves.toMatchObject({
        status: "blocked",
        reason: expect.stringContaining("outside the citations"),
      });
      expect(submissions).toBe(10);
    }
    expect(coordinatorStarts).toBe(1);
  },
);

function returnedEvidence(
  tool: string,
  text: string,
): DependencyEvidenceRecord {
  return receipt({
    server: "deployments",
    tool,
    arguments: { selector: "only in request" },
    result: { content: [{ type: "text", text }] },
  });
}

function deploymentFor(
  f: Awaited<ReturnType<typeof fixture>>,
  service: string,
  running = `Deployed ${service} at ${f.revision} with fixture-parser@1.0.0.`,
) {
  const access = `An unauthenticated caller reached ${service} using its public route.`;
  const records = [
    returnedEvidence("running", running),
    returnedEvidence("access", access),
  ];
  const positive: Proposal["uses"][number] = {
    ...f.use,
    verdict: "exploitable",
    remainingQuestions: [],
    observations: [
      {
        server: "deployments",
        tool: "running",
        sha256: records[0]!.sha256,
        supports: ["running"],
        quote: running,
        reason: "The selected revision and copy are running.",
      },
      {
        server: "deployments",
        tool: "access",
        sha256: records[1]!.sha256,
        supports: ["access"],
        quote: access,
        reason: "The caller reached this service.",
      },
    ],
  };
  return { records, positive };
}

test.each([
  "valid",
  "missing",
  "fork",
  "other registry",
  "other version",
] as const)(
  "pnpm snapshot evidence checks the pinned package resolution (%s)",
  async (source) => {
    const id = "registry.example.org/fixture-parser@1.0.0";
    const valid = id + ": {resolution: {integrity: valid}}";
    const fork =
      id + ": {resolution: {tarball: https://registry.example.org/fork.tgz}}";
    const rows = {
      valid,
      missing: "",
      fork,
      "other registry": valid.replace("registry.", "mirror."),
      "other version": valid.replace("1.0.0", "2.0.0"),
    };
    const row = rows[source];
    const snapshot = id + "(peer@2.0.0): {}";
    const packages = "web/pnpm-lock/shards/packages/f.yaml";
    const snapshots = "web/pnpm-lock/shards/snapshots/f.yaml";
    const flat = "pnpm-lock.yaml";
    await using f = await fixture({
      [flat]: `snapshots:\n  ${snapshot}\npackages:\n  ${row || "{}"}\n`,
      [snapshots]: snapshot,
      ...(row && { [packages]: row }),
      "web/pnpm-lock/shards/packages/other.yaml": valid,
    });
    // A fix or regression in the worktree must not change the cited revision.
    await writeFile(join(f.path, packages), source === "valid" ? fork : valid);
    const { records, positive } = deploymentFor(
      f,
      "example",
      `Deployed example at ${f.revision}.`,
    );
    const verify = (path: string, endLine = 1) =>
      verifyProposedUse(
        {
          ...context(f.path, f.scope, records),
          advisoryDetails: [
            {
              id: "CVE-2099-0001",
              url: "https://example.invalid/advisory",
              affected: [{ package: f.pkg, versions: ["1.0.0"] }],
            },
          ],
        },
        {
          ...positive,
          evidence: [
            positive.evidence[0]!,
            { ...positive.evidence[1]!, path, endLine },
          ],
        },
      );
    for (const [path, end] of [
      [snapshots, 1],
      [flat, 2],
    ] as const) {
      if (source === "valid")
        await expect(verify(path, end)).resolves.toMatchObject({
          verdict: "exploitable",
        });
      else await expect(verify(path, end)).rejects.toThrow("selected version");
    }
  },
);

test("a static lockfile exclusion must cite the selected release", async () => {
  await using f = await fixture({
    "package-lock.json": JSON.stringify({
      packages: { "node_modules/fixture-parser": { version: "3.0.0" } },
    }),
  });
  const verify = (version: string) =>
    validateDraftFinding({
      ...context(f.path, f.scope),
      affectedVersion: false,
      use: {
        ...f.use,
        version,
        verdict: "ruled_out",
        proof: { conditions: [] },
        evidence: [{ ...f.use.evidence[1]!, supports: ["exclusion"] }],
      },
    });
  await expect(verify("4.0.0")).rejects.toThrow("fixed dependency");
  expect((await verify("3.0.0")).verdict).toBe("ruled_out");
});

test("deployment and caller access must cover this workload and selected build", async () => {
  await using f = await fixture({
    "package-lock.json": JSON.stringify({
      packages: {
        "node_modules/helper": {
          version: "2.0.0",
          dependencies: { "fixture-parser": "3.0.0" },
        },
        "node_modules/fixture-parser": { version: "1.0.0" },
      },
    }),
    "workspace/package-lock.json": `{"lockfileVersion":3,"packages":{
  "node_modules/fixture-parser":{"link":true,"resolved":"local"},
  "local":{"name":"fixture-parser","version":"1.0.0"},
  "fixture-parser":{"version":"1.0.0"},
  "node_modules/alias":{"name":"fixture-parser","version":"4.0.0"}
}}`,
    "legacy/npm-shrinkwrap.json": `{"lockfileVersion":1,"dependencies":{
  "fixture-parser":{"version":"1.0.0"}
}}`,
    // Peers, workspace paths and linked directories cannot prove a version.
    "pnpm-lock.yaml": `packages:
  fixture-parser@4.0.0:
  helper@1.0.0(fixture-parser@1.0.0):
importers:
  examples/fixture-parser/1.0.0:
    dependencies:
      fixture-parser:
        version: link:../fixture-parser/1.0.0
`,
    "packages.lock.json":
      '{"Fixture-Parser":{"type":"Direct","requested":"[1.0.0, )","resolved":"4.0.5"},"helper":{"type":"Transitive","resolved":"1.0.0"}}',
    "requirements.txt": "fixture-parser[fast]==4.0.9\nhelper[io]==1.0.0\n",
    "Pipfile.lock":
      '{"default":{"fixture_parser":{"version":"==4.0.6"},"helper":{"version":"==1.0.0"}}}',
    "Gemfile.lock":
      "  specs:\n    fixture-parser (4.0.7)\n    helper (1.0.0)\n      fixture-parser (>= 1.0.0, < 5)\n",
    "gradle.lockfile":
      "test:fixture-parser:4.0.8=compileClasspath\ntest:helper:1.0.0=runtimeClasspath\n",
    "importer/pnpm-lock.yaml":
      "  fixture-parser:\n    specifier: ^4.0.0\n    version: 4.0.4(helper@1.0.0)\n  helper:\n    version: 1.0.0\n",
    "v6/pnpm-lock.yaml":
      'packages:\n  /fixture-parser@4.0.1:\n  "/@other/fixture-parser@1.0.0":\n',
    "fragment/pnpm-lock.yaml":
      "  example.org/fixture-parser/4.1.2:\n    resolution: {integrity: synthetic}\n",
    "mirror/pnpm-lock.yaml":
      "dependencies:\n  fixture-parser: example.org/fixture-parser/4.1.0_helper@1.0.0\npackages:\n  example.org/fixture-parser@4.1.1(helper@1.0.0):\n",
    "custom/pnpm-lock.yaml": `packages:
  example.org/fixture-parser/1.0.0: {resolution: {tarball: 'https://example.org/fixture-parser/1.0.0'}}
  example.org/fixture-parser/1.1.0: {resolution: {directory: ../local}}
dependencies:
  fixture-parser: example.org/fixture-parser/1.0.0
`,
    "local/pnpm-lock.yaml": `importers:
  .:
    dependencies:
      alias: {specifier: npm:fixture-parser@1.0.0, version: fixture-parser@1.0.0}
packages:
  fixture-parser@1.0.0: {resolution: {directory: ../local}}
`,
    "peers/pnpm-lock.yaml": `importers:
  .:
    dependencies:
      alias: {specifier: npm:fixture-parser@1.0.0, version: fixture-parser@1.0.0(peer@1.0.0)}
packages:
  fixture-parser@1.0.0(peer@1.0.0): {resolution: {integrity: first}}
  fixture-parser@1.0.0(peer@2.0.0): {resolution: {integrity: second}}
`,
    "alias/pnpm-lock.yaml": `dependencies:
  alias: {specifier: npm:fixture-parser@1.0.0, version: fixture-parser@1.0.0}
packages:
  fixture-parser@1.0.0: {resolution: {integrity: consistent}}
`,
    "yarn.lock":
      'fixture-parser@^4.0.0:\n  version "4.0.2"\nhelper@^1:\n  version "1.0.0"\n',
    "Cargo.lock":
      '[[package]]\nname = "fixture-parser"\nversion = "4.0.3"\n[[package]]\nname = "helper"\nversion = "1.0.0"\n',
  });
  const { positive } = deploymentFor(f, "example");
  const running = positive.observations[0]!.quote;
  const access = positive.observations[1]!.quote;
  const deployed = `Deployed example at ${f.revision}`;
  function verify(
    build: string | string[],
    {
      caller = access,
      scope = f.scope,
      version = "1.0.0",
      evidence = positive.evidence,
    } = {},
  ) {
    const records: DependencyEvidenceRecord[] = [];
    function cite(quote: string, index: number) {
      const ref = positive.observations[index]!;
      const record = returnedEvidence(ref.tool, quote);
      records.push(record);
      return { ...ref, quote, sha256: record.sha256 };
    }
    const observations = [
      ...[build].flat().map((q) => cite(q, 0)),
      cite(caller, 1),
    ];
    return validateDraftFinding({
      ...context(f.path, scope, records),
      use: { ...positive, version, evidence, observations },
    });
  }
  for (const [path, endLine, ecosystem, version, name] of [
    ["pnpm-lock.yaml", 8, "npm", "4.0.0"],
    ["importer/pnpm-lock.yaml", 5, "npm", "4.0.4"],
    ["v6/pnpm-lock.yaml", 3, "npm", "4.0.1"],
    ["fragment/pnpm-lock.yaml", 2, "npm", "4.1.2"],
    ["mirror/pnpm-lock.yaml", 2, "npm", "4.1.0"],
    ["mirror/pnpm-lock.yaml", 4, "npm", "4.1.1"],
    ["yarn.lock", 4, "npm", "4.0.2"],
    ["Cargo.lock", 6, "crates.io", "4.0.3"],
    ["Cargo.lock", 6, "crates.io", "4.0.3", "Fixture_Parser"],
    ["packages.lock.json", 1, "NuGet", "4.0.5"],
    ["Pipfile.lock", 1, "PyPI", "4.0.6"],
    ["requirements.txt", 2, "PyPI", "4.0.9"],
    ["Gemfile.lock", 4, "RubyGems", "4.0.7"],
    ["gradle.lockfile", 2, "Maven", "4.0.8", "test:fixture-parser"],
  ] as const) {
    const scope = { ...f.scope, ecosystem };
    if (name) scope.component = name;
    const evidence = [
      positive.evidence[0]!,
      { ...positive.evidence[1]!, path, endLine },
    ];
    expect(await verify(deployed, { scope, version, evidence })).toMatchObject({
      component: scope.component,
      version,
      verdict: "exploitable",
    });
    await expect(verify(deployed, { scope, evidence })).rejects.toThrow(
      "version",
    );
  }
  for (const [path, line, version] of [
    ["legacy/npm-shrinkwrap.json", 2, "1.0.0"],
    ["workspace/package-lock.json", 5, "4.0.0"],
    ["alias/pnpm-lock.yaml", 2, "1.0.0"],
  ] as const) {
    await verify(deployed, {
      version,
      evidence: [
        positive.evidence[0]!,
        { ...positive.evidence[1]!, path, startLine: line, endLine: line },
      ],
    });
  }
  // Workspace paths and non-registry resolutions cannot establish a release,
  // with or without their section headers.
  for (const [path, startLine, endLine, version] of [
    ["pnpm-lock.yaml", 5, 5, "1.0.0"],
    ["workspace/package-lock.json", 1, 6, "1.0.0"],
    ["workspace/package-lock.json", 3, 3, "1.0.0"],
    ["workspace/package-lock.json", 4, 4, "1.0.0"],
    ["custom/pnpm-lock.yaml", 1, 5, "1.0.0"],
    ["custom/pnpm-lock.yaml", 1, 5, "1.1.0"],
    ["custom/pnpm-lock.yaml", 2, 2, "1.0.0"],
    ["custom/pnpm-lock.yaml", 3, 3, "1.1.0"],
    ["local/pnpm-lock.yaml", 1, 6, "1.0.0"],
    ["local/pnpm-lock.yaml", 4, 4, "1.0.0"],
    ["peers/pnpm-lock.yaml", 1, 7, "1.0.0"],
    ["peers/pnpm-lock.yaml", 4, 4, "1.0.0"],
  ] as const)
    await expect(
      verify(deployed, {
        version,
        evidence: [
          positive.evidence[0]!,
          { ...positive.evidence[1]!, path, startLine, endLine },
        ],
      }),
    ).rejects.toThrow("version");
  await verify(deployed, {
    caller: `${deployed} accepts unauthenticated calls.`,
  });
  await verify(`${deployed} with fixture-parser.`);
  await verify(
    `${deployed} with helper@2.0.0 and fixture-parser version v1.0.0.`,
  );
  await verify(
    `${deployed} with {"packages":[{"name":"helper","version":"1.0.0"},{"version":"2.0.0","package":"fixture-parser"}]}`,
    { version: "2.0.0" },
  );
  const alias = { ...f.scope, component: "Fixture_Parser" };
  for (const ecosystem of ["PyPI", "crates.io"])
    await verify(running, { scope: { ...alias, ecosystem } });
  await expect(verify(running, { scope: alias })).rejects.toThrow("version");
  for (const version of ["2.0.0", "3.0.0"])
    await expect(verify(deployed, { version })).rejects.toThrow("version");
  for (const copy of [
    "fixture-parser@2.0.0 and helper@1.0.0.",
    "helper@1.0.0, fixture-parser@2.0.0",
    '{"packages":[{"version":"2.0.0","name":"fixture-parser"},{"name":"helper","version":"1.0.0"}]}',
    '{"dependencies":{"fixture-parser":"2.0.0","helper":"1.0.0"}}',
    "fixture-parser@1.0.0-rc1",
    "fixture-parser 2.0.0",
    "fixture-parser version v2.0.0",
  ])
    await expect(verify(`${deployed} with ${copy}`)).rejects.toThrow("version");

  const wrongCopy = running.replace("1.0.0", "2.0.0");
  const wrongRevision = running.replace(f.revision, "0".repeat(40));
  const wrongService = running.replace("example", "example-worker");
  for (const build of [
    "Healthy",
    [wrongRevision, wrongService],
    [wrongCopy, wrongRevision],
    [wrongCopy, wrongService],
  ])
    await expect(verify(build)).rejects.toThrow("running workload");
  for (const caller of [running, access.replace("example", "other")])
    await expect(verify(running, { caller })).rejects.toThrow("access");
});

test("the reviewer corrects an omitted direct access citation without repeating the investigation", async () => {
  await using f = await fixture();
  const { records, positive } = deploymentFor(f, "example");
  const original = records[0]!;
  const structured = {
    server: original.server,
    tool: original.tool,
    arguments: original.arguments,
    result: {
      structured_content: {
        release: { message: positive.observations[0]!.quote },
      },
    },
  };
  records[0] = { ...structured, sha256: dependencyRecordHash(structured) };
  positive.observations[0]!.sha256 = records[0].sha256;
  let reviews = 0;
  const result = await f.check(
    {
      vulnDescription: "A parser issue.",
      evidenceSources: [
        {
          server: "deployments",
          instructions: "Look up release details and external caller access.",
        },
      ],
    },
    {
      runAgent: async ({ prompt, onEvidence }) => {
        const input = agentInput(prompt);
        if (input.claims) {
          expect(onEvidence).toBeUndefined();
          expect(input.evidence).toEqual(records);
          expect(input.claims[0].payload.use.findingEvidence).toEqual([
            { field: "running build", keys: [records[0]!.sha256] },
            { field: "caller access", keys: [records[1]!.sha256] },
          ]);
          if (++reviews === 1) {
            const reply = JSON.parse(approvedReview(input.claims));
            reply.decisions[0].evidenceKeys = [records[0]!.sha256];
            return JSON.stringify(reply);
          }
          expect(input.reviewCorrection.problem).toContain("caller access");
          expect(input.claims.map((c: ReviewClaim) => c.id)).toEqual([
            "use-1",
            "coverage",
          ]);
          return approvedReview(input.claims);
        }
        expect(reviews).toBe(0);
        expect(input.evidenceSources[0].server).toBe("deployments");
        if (!onEvidence) throw new Error("Missing evidence collector");
        for (const record of records) onEvidence(record);
        return proposalJson(positive);
      },
    },
  );
  const check = firstIssue(result);
  expect(reviews).toBe(2);
  expect(check.findings[0]!.verdict).toBe("exploitable");
  expect<unknown>(check.findings[0]!.observations).toEqual(
    positive.observations.map((ref, i) => ({
      server: ref.server,
      tool: ref.tool,
      sha256: records[i]!.sha256,
      record: ref.quote,
      supports: ref.supports,
    })),
  );
  expect(
    check.findings[0]!.decidingEvidence.filter((r) => r.kind === "receipt").map(
      (r) => r.receiptId,
    ),
  ).toEqual(records.map((r) => r.sha256));
  expect<unknown>(check.evidence.receipts[records[0]!.sha256]).toEqual(
    records[0]!,
  );
  const html = renderDependencyReport(published(result));
  expect(html).toContain("<dt>Tool</dt><dd>running</dd>");
  expect(html).toContain("<dt>Tool</dt><dd>access</dd>");
  const ref = check.findings[0]!.decidingEvidence.find(
    (r) => r.kind === "receipt" && r.receiptId === records[0]!.sha256,
  );
  if (ref?.kind !== "receipt") throw new Error("Expected a receipt");
  ref.originalPayloadSha256 = "0".repeat(64);
  expect(renderDependencyReport(published(result))).not.toContain(
    "<dt>Tool</dt><dd>running</dd>",
  );
  expect(html).not.toContain("only in request");
});

test("a reviewed exclusion cannot contradict the cited advisory conditions", async () => {
  await using f = await fixture({
    "app.js":
      'import parse from "fixture-parser";\nparse(request.body, { mode: "safe" });\n',
  });
  const scope = f.scope;
  const excluded = {
    ...f.use,
    verdict: "ruled_out" as const,
    evidence: f.use.evidence.map((e) => ({
      ...e,
      supports: [...e.supports, "exclusion" as const],
    })),
  };
  await expect(
    validateDraftFinding({
      ...context(f.path, scope),
      use: excluded,
      affectedVersion: true,
    }),
  ).rejects.toThrow("disproved advisory condition");
  const proof = {
    ...f.use.proof,
    conditions: f.use.proof.conditions.map((c) => ({
      ...c,
      label: "The parser runs in raw mode",
      explanation: "The caller fixes the mode to safe.",
      status: "ruled_out" as const,
    })),
  };
  const verify = (use: typeof f.use) =>
    validateDraftFinding({ ...context(f.path, scope), use: { ...use, proof } });
  await expect(verify(f.use)).rejects.toThrow("disproved necessary condition");
  const unbound = {
    ...excluded,
    version: null,
    evidence: excluded.evidence.filter((ref) => ref.path === "app.js"),
  };
  await expect(verify({ ...unbound, verdict: "unknown" })).rejects.toThrow(
    "disproved necessary condition",
  );
  expect((await verify(unbound)).verdict).toBe("ruled_out");
});

test("an operational failure records earlier checks and leaves the remaining advisories pending", async () => {
  await using f = await fixture();
  const ids = ["issue-a", "issue-b", "issue-c"];
  const failed = f.check(
    {},
    {
      lookupPackage: async () => ids.map((id) => ({ id, advisories: [] })),
      runAgent: async ({ prompt }) => {
        const input = agentInput(prompt);
        if (input.issue.id === ids[1]) throw Error("Model unavailable.");
        return input.claims
          ? approvedReview(input.claims)
          : proposalJson(f.use);
      },
    },
  );
  let extraCalls = 0;
  const result = await runPreparedAnalyzers(
    [{ name: "repository", run: () => failed }],
    "npm:fixture-parser",
    () => {},
    signal,
    {
      skipped: ["stacks"],
      async synthesize() {
        extraCalls++;
        throw Error("Model unavailable.");
      },
    },
  );
  expect(extraCalls).toBe(0);
  expect(result.subject).toEqual({
    kind: "package",
    ecosystem: "npm",
    name: "fixture-parser",
  });
  expect(result.vulnerabilities).toMatchObject([
    {
      id: ids[0],
      status: "pending",
      result: null,
      findings: [{ analyzer: "repository" }],
    },
    { id: ids[1], status: "blocked", result: null, findings: [] },
    { id: ids[2], status: "pending", result: null, findings: [] },
  ]);
  expect(result.vulnerabilities[2]!.analyses[0]).toEqual({
    analyzer: "repository",
    status: "pending",
    reason: "An earlier advisory stopped the investigation.",
  });
  expect(prepareDependencyReport(result).sections).toMatchObject([
    { incomplete: { status: "blocked", reason: result.reason } },
    { incomplete: { status: "blocked" } },
    {
      incomplete: {
        status: "pending",
        reason: "An earlier advisory stopped the investigation.",
      },
    },
  ]);
});

test("a package continues with independent advisories after a scoped block or exhausted review", async () => {
  await using f = await fixture();
  const ids = ["issue-a", "issue-b", "issue-c", "issue-d"];
  const scoped = {
    status: "blocked" as const,
    code: "INVESTIGATION_BLOCKED" as const,
    reason: "Required records for the selected release are unavailable.",
    affectedScope: "worker",
    evidenceReferences: ["record-1"],
  };
  const result = f.check(
    {},
    {
      lookupPackage: async () => ids.map((id) => ({ id, advisories: [] })),
      runAgent: async ({ prompt }) => {
        const input = agentInput(prompt);
        if (input.issue?.id === ids[1])
          throw new DependencyInvestigationBlockedError(scoped, undefined);
        if (!input.claims) return proposalJson(f.use);
        return JSON.stringify({
          decisions: input.claims.map((claim: ReviewClaim) => ({
            ...approval(claim),
            approved: input.issue.id !== ids[2],
            reason:
              input.issue.id === ids[2]
                ? "No proof for this release."
                : "Verified.",
          })),
        });
      },
    },
  );
  expect((await result).vulnerabilities).toMatchObject([
    { id: ids[0], status: "complete" },
    {
      id: ids[1],
      status: "blocked",
      analyses: [{ reason: scoped.reason, audit: { block: scoped } }],
    },
    {
      id: ids[2],
      status: "blocked",
      analyses: [
        { reason: expect.stringContaining("No proof for this release.") },
      ],
    },
    { id: ids[3], status: "complete" },
  ]);
});

test("a gap in local input flow keeps the selected version, a missing receiver does not inherit it", async () => {
  await using f = await fixture({
    "send.js": "await fetch(workerUrl, { body: request.body });\n",
  });
  const scope = f.scope;
  const verify = (use: Proposal["uses"][number]) =>
    validateDraftFinding({ ...context(f.path, scope), use: use });
  const local: Proposal["uses"][number] = {
    ...f.use,
    verdict: "unknown",
    reason: "The parser is known, but the input source is unclear.",
    trace: [
      {
        kind: "handoff",
        label: "Pass the body to parse",
        site: { path: "app.js", line: 2 },
      },
      { kind: "gap", label: "The source of request.body is unknown." },
    ],
    remainingQuestions: ["Who controls request.body?"],
  };
  const checked = await verify(local);
  expect(reportedDeployment(checked).place.dependencySelection).toBe("1.0.0");

  const receiver: Proposal["uses"][number] = {
    ...local,
    version: null,
    reason: "The worker's implementation is outside this checkout.",
    evidence: [
      { path: "send.js", startLine: 1, endLine: 1, supports: ["context"] },
    ],
    proof: { conditions: [] },
    trace: [
      {
        kind: "handoff",
        label: "Forward to worker",
        site: { path: "send.js", line: 1 },
      },
      { kind: "gap", label: "Receiver is outside the checkout." },
    ],
    remainingQuestions: ["Which copy does the receiver load?"],
  };
  expect((await verify(receiver)).version).toBeNull();
});

test("an embedded component has its own selected version, deployment and deciding citations", async () => {
  await using f = await fixture({
    "wheel.json": JSON.stringify({
      name: "fixture-parser",
      version: "1.0.0",
      native: { name: "fixture-codec", version: "2.0.3" },
      digest: "sha256:abc",
    }),
  });
  const scope = f.scope;
  const use: Proposal["uses"][number] = {
    ...f.use,
    embeddedComponent: "fixture-codec",
    version: "2.0.3",
    place: {
      artifact: "sha256:abc",
      deploymentBasis: "configured",
      environment: "worker",
      patch: "Codec patch supplied by the wheel.",
      dependencySelection: "Pinned wheel inventory",
    },
    evidence: [
      ...f.use.evidence,
      {
        path: "wheel.json",
        startLine: 1,
        endLine: 1,
        supports: ["affected_copy"],
      },
    ],
  };
  // The advisory excludes the wrapper. The investigator cited a separate embedded copy.
  await expect(
    validateDraftFinding({
      ...context(f.path, scope),
      use: f.use,
      affectedVersion: false,
    }),
  ).rejects.toThrow("frozen advisory excludes");
  const verified = await validateDraftFinding({
    ...context(f.path, scope),
    use,
    affectedVersion: false,
  });
  const choice = verified.evidence.at(-1)!;
  const claim = {
    id: "use-1",
    revision: 1,
    hash: "a".repeat(64),
    value: { kind: "use" as const, use: verified },
  };
  const row = reportedUse(verified, claim, [dependencyRecordHash(choice)]);
  expect(row).toMatchObject({
    component: "fixture-codec",
    version: "2.0.3",
    deployment: "configured",
    place: { ...use.place, revision: f.revision },
  });
  expect(row.evidence).toHaveLength(verified.evidence.length);
  expect(row.decidingEvidence).toEqual([
    {
      kind: "source",
      path: "wheel.json",
      commit: f.revision,
      startLine: 1,
      endLine: 1,
    },
  ]);
});

test("deployment quotes must come from returned content for the requested tool or resource", async () => {
  await using f = await fixture();
  const { positive, records } = deploymentFor(f, "example");
  const { server, quote: text } = positive.observations[0]!;
  const verify = (
    result: Record<string, unknown>,
    tool = "running",
    args: object = {},
  ) => {
    const deployment = receipt({ server, tool, arguments: args, result });
    return validateDraftFinding({
      ...context(f.path, f.scope, [deployment, records[1]!]),
      use: {
        ...positive,
        observations: [
          { ...positive.observations[0]!, tool, sha256: deployment.sha256 },
          positive.observations[1]!,
        ],
      },
    });
  };
  for (const result of [
    {
      _meta: { prompt: text },
      content: [{ type: "text", text: "No deployments." }],
    },
    { isError: true, content: [{ type: "text", text }] },
    { is_error: true, structuredContent: { text } },
  ])
    await expect(verify(result)).rejects.toThrow(
      /quote from the recorded reply/,
    );
  const uri = "release://example";
  const resource = { uri, text };
  await verify({ content: [{ type: "resource", resource }] });

  const args = { server, uri };
  const imported = { provenance: "caller_imported", arguments: args };
  const read = (result: Record<string, unknown>, request: object = args) =>
    verify(result, "read_mcp_resource", request);
  const wrapped = (response: object) => ({
    content: [
      { type: "text", text: "Loading" },
      { type: "text", text: JSON.stringify(response) },
    ],
  });
  // Even without a requested URI, only the returned text can support a quote.
  await read(wrapped({ contents: [resource] }), {});
  await expect(read(wrapped({ uri: text, contents: [] }), {})).rejects.toThrow(
    /quote from the recorded reply/,
  );
  await read({ contents: [resource] });
  await read(wrapped({ server, uri, contents: [resource] }), imported);
  const other = { ...resource, uri: "release://other" };
  await expect(
    read({ contents: [{ uri, text: "No data." }, other] }),
  ).rejects.toThrow(/requested resource/);
  await expect(
    read(wrapped({ server, uri: other.uri, contents: [resource] }), imported),
  ).rejects.toThrow(/requested resource/);
  await expect(
    read(wrapped({ server: "other", uri, contents: [resource] })),
  ).rejects.toThrow(/requested resource/);
});

test("an investigator tool cannot substitute for a running deployment and provenance selects an actual returned record", async () => {
  await using f = await fixture();
  const scope = f.scope;
  const { positive, records } = deploymentFor(f, "example");
  const own = { ...records[0]!, server: investigationServer };
  const invented = {
    ...positive,
    observations: [
      { ...positive.observations[0]!, server: investigationServer },
      positive.observations[1]!,
    ],
  };
  await expect(
    validateDraftFinding({
      ...context(f.path, scope, [own, records[1]!]),
      use: invented,
      affectedVersion: true,
    }),
  ).rejects.toThrow("Local investigation tool");
  const message = positive.observations[0]!.quote;
  const raw = {
    server: "deployments",
    tool: "running",
    arguments: {},
    result: {
      structuredContent: {
        workloads: [
          { name: "example", message },
          { name: "other", message: "a neighboring build" },
        ],
      },
    },
  };
  const rec = { ...raw, sha256: dependencyRecordHash(raw) };
  const ref = {
    kind: "receipt" as const,
    receiptId: rec.sha256,
    originalPayloadSha256: dependencyRecordHash(raw.result),
    selection: { textBlock: null, record: ["workloads", 0] },
  };
  positive.observations[0]!.sha256 = rec.sha256;
  const associated = {
    ...positive,
    services: [
      {
        id: "example",
        name: "example",
        source: "deployments",
        evidence: [ref],
      },
    ],
  };
  const verify = (u: Proposal["uses"][number]) =>
    validateDraftFinding({
      ...context(f.path, scope, [rec, records[1]!]),
      use: u,
      affectedVersion: true,
    });
  // Findings may cite an explicitly bound item receipt even when it did not
  // establish runtime or access and is absent from the observations array.
  const configured = {
    ...f.use,
    services: associated.services,
    receiptSelections: [{ receiptId: rec.sha256, ...ref.selection }],
  };
  expect((await verify(configured)).services).toEqual(associated.services);
  await expect(
    verify({
      ...configured,
      receiptSelections: [
        { receiptId: rec.sha256, textBlock: null, record: ["workloads", 1] },
      ],
    }),
  ).rejects.toThrow("services[0].evidence[0]");
  await expect(
    verify({
      ...configured,
      services: [
        {
          ...associated.services[0]!,
          evidence: [{ ...ref, originalPayloadSha256: "0".repeat(64) }],
        },
      ],
    }),
  ).rejects.toThrow("services[0].evidence[0]");
  const verified = await verify(associated);
  expect(verified.services).toEqual(associated.services);
  const store = new DependencyAttemptStore(":memory:");
  try {
    const claim = store.recordClaim("use-1", {
      kind: "use",
      use: verified,
    });
    const keys = verified.observations.flatMap(
      (row) => row.evidenceKeys ?? [row.sha256],
    );
    const decision = {
      ...reference(claim),
      reason: "Checked the selected facts.",
      approved: true,
    };
    const approve = (evidenceKeys: string[]) =>
      approveDependencyClaims(store, [claim], [{ ...decision, evidenceKeys }]);
    expect(() => approve([rec.sha256, records[1]!.sha256])).toThrow(
      "select the deciding evidence",
    );
    expect(() => approve([keys[0]!])).toThrow("caller access");
    expect(() => approve([records[1]!.sha256])).toThrow(
      "services[0].evidence[0]",
    );
    approve(keys);
    expect(
      reportedUse(verified, claim, keys).decidingEvidence.filter(
        (r) => r.kind === "receipt",
      ),
    ).toContainEqual(ref);
  } finally {
    store.close();
  }
  await expect(
    verify({
      ...positive,
      receiptSelections: [
        { receiptId: rec.sha256, textBlock: null, record: ["workloads", 1] },
      ],
    }),
  ).rejects.toThrow("outside this use's selected receipt rows");
});

function receipt(value: Omit<DependencyEvidenceRecord, "sha256">) {
  return { ...value, sha256: dependencyRecordHash(value) };
}

test("the initial preview budget counts UTF-8 bytes across all receipts", () => {
  const evidence = [1, 2, 3].map((i) =>
    receipt({
      server: "observations",
      tool: "lookup",
      arguments: { i },
      result: { name: "界".repeat(3000) },
    }),
  );
  expect(evidencePreviews(evidence, byteBudget(24000))).toEqual(
    evidence.slice(0, 2),
  );
});

test("a premise carries its cited command into the finding without unrelated commands", async () => {
  await using f = await fixture({ "reference.json": '{"version":"1.0.0"}\n' });
  const capture = createDependencyEvidenceCapture({});
  const observe = (command: string, output: string | null) =>
    capture({
      method: "item/completed",
      params: {
        item: {
          type: "commandExecution",
          status: "completed",
          cwd: f.path,
          command,
          aggregatedOutput: output,
          exitCode: 0,
        },
      },
    })!;
  const command = `git diff --exit-code ${f.revision}:package-lock.json ${f.revision}:reference.json`;
  const comparison = observe(command, null);
  const unused = observe("git rev-parse HEAD", f.revision);
  const checked = await f.check(
    { vulnDescription: "Parser behavior" },
    {
      async runAgent(req) {
        const { call } = await req.investigationTools!();
        if (!req.coordinator) {
          const input = agentInput(req.prompt);
          if (input.claims[0].id === "premise:selection")
            expect(input.evidence).toContainEqual(comparison);
          return approvedReview(input.claims);
        }
        req.onEvidence!(comparison);
        req.onEvidence!(unused);
        const listing = await call("read-evidence", {});
        expect(listing).toMatchObject({ receipts: [] });
        const selected = await call("read-evidence", {
          tool: commandEvidenceTool,
        });
        expect(selected).toMatchObject({
          receipts: expect.arrayContaining([
            expect.objectContaining({
              id: comparison.sha256,
              commandPreview: command,
            }),
          ]),
        });
        await call("record-claims", {
          claims: [
            {
              id: "selection",
              scope: f.use.scope,
              expectedRevision: 0,
              statement: "The lockfile matches the reference copy.",
              sources: [{ path: "reference.json", startLine: 1, endLine: 1 }],
              receiptIds: [comparison.sha256],
              dependencies: [],
            },
          ],
        });
        const [premise] = (await call("query-claims", {
          ids: ["premise:selection"],
          wait: true,
        })) as PremiseRef[];
        return JSON.stringify({
          uses: [{ ...f.use, premises: [reference(premise!)] }],
          limitations: [],
        });
      },
    },
  );
  const report = firstIssue(checked);
  expect<unknown>(report.evidence.receipts[comparison.sha256]).toEqual(
    comparison,
  );
  expect(report.evidence.receipts[unused.sha256]).toBeUndefined();
  expect(report.findings[0]!.decidingEvidence).toContainEqual({
    kind: "receipt",
    receiptId: comparison.sha256,
    originalPayloadSha256: dependencyRecordHash(comparison.result),
  });
});

test("native investigators share asynchronous reviews, immutable premises and paged original receipts", async () => {
  await using f = await fixture();
  const largeReply = {
    server: "builds",
    tool: "observe",
    arguments: { project: "example" },
    result: {
      structuredContent: {
        partial: true,
        detail: "build evidence ".repeat(1000),
        component: "fixture-parser",
      },
    },
  };
  const receipt = { ...largeReply, sha256: dependencyRecordHash(largeReply) };
  type State = PremiseRef & { state: string };
  const counts = new Map<string, number>();
  const waiting = Promise.withResolvers<void>(),
    release = Promise.withResolvers<void>();
  const result = await f.check(
    {
      vulnDescription: "Wrong parser input.",
      evidenceSources: [
        { server: "builds", instructions: "Inspect the recorded build." },
      ],
    },
    {
      async runAgent(req) {
        const input = agentInput(req.prompt);
        const tools = await req.investigationTools!();
        const call = tools.call;
        if (!req.coordinator) {
          for (const c of input.claims as ReviewClaim[])
            counts.set(c.id, (counts.get(c.id) ?? 0) + 1);
          if (
            input.claims.some((c: ReviewClaim) => c.id === "premise:version")
          ) {
            expect(input.evidence[0].result).toBeUndefined();
            expect(input.evidence[0].preview.next).toBe(4000);
            const metadata = await call("read-evidence", {
              server: "builds",
              tool: "observe",
            });
            expect(metadata).toMatchObject({
              receipts: [
                { id: receipt.sha256, server: "builds", tool: "observe" },
              ],
            });
            const page = await call("read-evidence", {
              id: receipt.sha256,
              path: ["structuredContent", "component"],
            });
            expect(page).toMatchObject({
              originalPayloadSha256: dependencyRecordHash(largeReply.result),
              text: '"fixture-parser"',
              next: null,
            });
            // A reviewer asking to wait on its own claim must see it as pending.
            expect(
              await call("query-claims", {
                ids: ["premise:version"],
                wait: true,
              }),
            ).toMatchObject([{ state: "pending" }]);
            waiting.resolve();
            await release.promise;
          }
          return JSON.stringify({
            decisions: input.claims.map((c: ReviewClaim) => ({
              ...approval(c, "Verified each selected reference."),
              // Only the returned build record decided this premise. Its source is supporting context.
              evidenceKeys:
                c.id === "premise:version"
                  ? [receipt.sha256]
                  : c.availableEvidenceKeys,
            })),
          });
        }
        req.onEvidence!(receipt);
        await call("trace-code", {
          package: "fixture-parser",
          files: ["package-lock.json"],
          source_only: true,
          max_hops: 0,
          time_budget_ms: 5000,
        });
        await expect(
          call("trace-code", {
            package: "fixture-parser",
            files: ["../outside"],
            max_hops: 0,
            time_budget_ms: 5000,
          }),
        ).rejects.toThrow();
        req.onEvidenceDiagnostic!("One linked resource was unavailable.");
        req.onEvidenceFailure!({
          server: "builds",
          tool: "labels",
          arguments: {},
        });
        expect(tools.definitions.map((d) => d.name)).toContain(
          "record-assessments",
        );
        await call("record-claims", {
          claims: [
            {
              id: "version",
              expectedRevision: 0,
              scope: "service",
              statement: "The build selected the parser.",
              sources: [{ path: "app.js", startLine: 1, endLine: 1 }],
              receiptIds: [receipt.sha256],
              dependencies: [],
            },
          ],
        });
        await waiting.promise;
        const other = (await req.investigationTools!()).call;
        const pending = (await other("query-claims", {
          ids: ["premise:version"],
        })) as State[];
        expect(pending[0]!.state).toBe("pending");
        release.resolve();
        const [approved] = (await other("query-claims", {
          ids: ["premise:version"],
          wait: true,
        })) as State[];
        expect(approved!.state).toBe("approved");
        const premise = reference(approved!);
        await expect(
          other("record-assessments", {
            assessments: [
              {
                id: "app",
                expectedRevision: 0,
                use: {
                  ...f.use,
                  premises: [{ ...premise, hash: "f".repeat(64) }],
                },
              },
            ],
          }),
        ).rejects.toThrow("currently approved premise");
        await other("record-claims", {
          claims: [
            {
              id: "consumer",
              expectedRevision: 0,
              scope: "secondary.js",
              statement: "The second caller imports the same dependency.",
              sources: [{ path: "secondary.js", startLine: 1, endLine: 1 }],
              receiptIds: [],
              dependencies: [premise],
            },
          ],
        });
        const [consumer] = (await other("query-claims", {
          ids: ["premise:consumer"],
          wait: true,
        })) as State[];
        await other("record-assessments", {
          assessments: [
            {
              id: "app",
              expectedRevision: 0,
              use: { ...f.use, premises: [reference(consumer!)] },
            },
          ],
        });
        const [assessment] = (await call("query-claims", {
          ids: ["assessment:app"],
          wait: true,
        })) as State[];
        expect(assessment!.state).toBe("approved");
        return proposalJson();
      },
    },
  );
  const check = firstIssue(result),
    use = check.findings[0]!;
  expect(check.searches.find((row) => row.source === "builds")).toMatchObject({
    result: "returned",
    completeness: "unknown",
    evidenceReferences: [receipt.sha256],
  });
  expect(check.searches.find((row) => row.tool === "labels")).toMatchObject({
    result: "unknown",
    completeness: "error",
  });
  const traces = check.searches.filter(
    (search) => search.tool === "trace-code",
  );
  expect(traces).toHaveLength(2);
  expect(traces[0]!.scope).toContain('files=["package-lock.json"]');
  expect(traces[0]!.details.join(" ")).toContain("source-only trace");
  expect(
    check.evidence.receipts[traces[0]!.evidenceReferences[0]!],
  ).toMatchObject({ tool: "trace-code" });
  expect(traces[1]).toMatchObject({ result: "unknown", completeness: "error" });
  expect(check.limitations).toContain("One linked resource was unavailable.");
  expect(use.conclusionClaim?.id).toBe("assessment:app");
  expect(
    check.claims.find((c) => c.id === "assessment:app")!.dependencies[0]!.id,
  ).toBe("premise:consumer");
  const selected = ["premise:consumer", "premise:version"].map((id) => {
    const claim = check.claims.find((c) => c.id === id)!;
    return { id, revision: claim.revision, hash: claim.hash };
  });
  expect(use.supportingClaims).toEqual(selected);
  expect(use.evidence).toContainEqual({
    path: "secondary.js",
    commit: f.revision,
    startLine: 1,
    endLine: 1,
    supports: [],
  });
  expect(use.evidence).not.toContainEqual({
    path: "app.js",
    commit: f.revision,
    startLine: 1,
    endLine: 1,
    supports: [],
  });
  expect(
    check.claims.find((c) => c.id === "premise:version")!.decision.evidenceKeys,
  ).toEqual([receipt.sha256]);
  expect(use.decidingEvidence).toContainEqual({
    kind: "receipt",
    receiptId: receipt.sha256,
    originalPayloadSha256: dependencyRecordHash(receipt.result),
  });
  expect(check.evidence.receipts[receipt.sha256]).toEqual(receipt);
  expect(Object.fromEntries(counts)).toEqual({
    "premise:version": 1,
    "premise:consumer": 1,
    "assessment:app": 1,
    coverage: 1,
  });
});

test("catalog mappings bind the selected row and keep failed lookups open", async () => {
  await using f = await fixture();
  const matched = "app.js",
    empty = "secondary.js",
    unavailable = "package-lock.json";
  const catalog = { server: "registry", tool: "lookup" };
  const worker = { id: "worker-7", name: "mail worker" };
  const expected = receipt({
    ...catalog,
    arguments: { path: matched },
    result: {
      structuredContent: {
        coverage: { complete: true },
        services: [{ id: "worker-1", name: "batch" }, worker],
      },
    },
  });
  const selection = { textBlock: null, record: ["services", 1] };
  const result = await f.check(
    {
      vulnDescription: "Parser behavior",
      evidenceSources: [
        {
          server: catalog.server,
          instructions: "Look up an exact checkout path.",
        },
      ],
    },
    {
      async runAgent(req) {
        if (!req.coordinator)
          return approvedReview(agentInput(req.prompt).claims);
        const { call } = await req.investigationTools!();
        const query = (node?: string) => call("query-graph", { node });
        const resolve = (path: string, ...ids: string[]) =>
          call("resolve-services", {
            path,
            lookups: ids.map((receiptId) => ({
              receiptId,
              textBlock: null,
              target: ["path"],
              records: ["services"],
              id: ["id"],
              name: ["name"],
            })),
          });
        req.onEvidenceFailure!({
          ...catalog,
          arguments: { path: unavailable },
        });
        const failed = (await call("read-evidence", catalog)) as {
          receipts: { id: string }[];
        };
        const miss = receipt({
          ...catalog,
          arguments: { path: empty },
          result: {
            structuredContent: { coverage: { complete: true }, services: [] },
          },
        });
        req.onEvidence!(miss);
        req.onEvidence!(expected);
        const before = await query();
        await expect(
          resolve(unavailable, failed.receipts[0]!.id),
        ).rejects.toThrow("Unknown evidence receipt");
        await expect(
          resolve(matched, expected.sha256, miss.sha256),
        ).rejects.toThrow(/file or its project/);
        expect(await query()).toEqual(before);
        await resolve(matched, expected.sha256);
        await resolve(matched, expected.sha256);
        await resolve(empty, miss.sha256);
        expect(await query(empty)).toMatchObject({
          service_lookup: "checked",
          evidence: expect.arrayContaining([
            expect.objectContaining({ relation: "no_service_found" }),
          ]),
        });
        expect(await query(unavailable)).toMatchObject({
          matches: [],
          service_resolution: { checked: 2 },
        });
        type Edge = {
          relation: string;
          from: { name: string; scope: string };
          source: string;
          receiptSelections: ({ receiptId: string } & typeof selection)[];
        };
        const { evidence } = (await query(matched)) as { evidence: Edge[] };
        const edge = evidence.find(
          (e) => e.relation === "uses" && e.from.name === worker.name,
        )!;
        const { receiptId, ...range } = edge.receiptSelections[0]!;
        const { text, originalPayloadSha256 } = (await call("read-evidence", {
          id: receiptId,
          path: ["structuredContent", ...range.record],
        })) as { text: string; originalPayloadSha256: string };
        expect(JSON.parse(text)).toEqual(worker);
        return proposalJson({
          ...f.use,
          services: [
            {
              id: edge.from.scope,
              name: edge.from.name,
              source: edge.source,
              evidence: [
                {
                  kind: "receipt",
                  receiptId,
                  originalPayloadSha256,
                  selection: range,
                },
              ],
            },
          ],
          observations: [
            {
              ...catalog,
              sha256: receiptId,
              quote: worker.name,
              supports: ["context"],
              reason: "Catalog identity.",
            },
          ],
        });
      },
    },
  );
  const check = firstIssue(result);
  expect(check.findings[0]!.services).toMatchObject([
    {
      id: "registry:worker-7",
      source: "registry/lookup#worker-7",
      name: "mail worker",
      evidence: [{ kind: "receipt", receiptId: expected.sha256, selection }],
    },
  ]);
  const failure = check.searches.find(
    (r) => r.source === "registry" && r.completeness === "error",
  )!;
  expect(failure).toMatchObject({ tool: "lookup", result: "unknown" });
  expect(failure.evidenceReferences).toHaveLength(1);
  expect(check.evidence.receipts[failure.evidenceReferences[0]!]).toMatchObject(
    {
      ...catalog,
      arguments: { path: unavailable },
      result: { structuredContent: { status: "failed" } },
    },
  );
});

test.each([
  "omission",
  "stale",
  "wrong hash",
  "unknown claim",
  "malformed",
  "foreign-key",
  "persistent",
] as const)(
  "only current review decisions count, with one retry (%s)",
  async (mode) => {
    await using f = await fixture();
    const batches: PremiseRef[][] = [];
    const result = await f.check(
      { vulnDescription: "Parser behavior" },
      {
        async runAgent(req) {
          if (req.coordinator) return proposalJson(f.use);
          const { claims, reviewCorrection } = agentInput(req.prompt);
          const rows = (claims as ReviewClaim[]).map((c) => approval(c));
          batches.push(rows.map(reference));
          if (batches.length === 2 && mode !== "persistent") {
            expect(reviewCorrection.expected).toEqual(rows.map(reference));
            return JSON.stringify({ decisions: rows });
          }
          if (mode === "malformed") return "{";
          const [use, coverage] = rows;
          if (mode === "omission") return JSON.stringify({ decisions: [use] });
          if (mode === "foreign-key")
            return JSON.stringify({
              decisions: [use, { ...coverage, evidenceKeys: ["not-cited"] }],
            });
          if (mode === "stale")
            return JSON.stringify({
              decisions: [{ ...use, revision: use!.revision + 1 }, coverage],
            });
          if (mode === "wrong hash")
            return JSON.stringify({
              decisions: [{ ...use, hash: "0".repeat(64) }, coverage],
            });
          if (mode === "unknown claim")
            return JSON.stringify({
              decisions: [use, coverage, { ...use, id: "unrequested" }],
            });
          return JSON.stringify({ decisions: [use, coverage, use] });
        },
      },
    );
    expect(batches[0]?.map((c) => c.id)).toEqual(["use-1", "coverage"]);
    expect(batches.slice(1)).toEqual([batches[0]!]);
    if (mode === "persistent") {
      expect(result.status).toBe("blocked");
      expect(result.reason).toContain(
        "Unexpected or repeated claim revision: use-1",
      );
    } else {
      expect(firstIssue(result).claims.map(reference)).toEqual(batches[0]!);
    }
  },
);

test("a reviewed premise retains independently selected rows of the historical multi-record response", async () => {
  await using f = await fixture();
  const frames = [
    { file: "writer.ts", function: "saveImage" },
    { file: "caller-a.ts", function: "start" },
    { file: "completely-unrelated", function: "third_row_must_not_escape" },
  ];
  const uri = "fixture://profiles/exact";
  const result = {
    contents: [
      {
        uri,
        text: JSON.stringify({
          frames,
          privateTail: "UNRELATED-GRAPH-PROFILE-BYTES".repeat(1700),
        }),
      },
    ],
  };
  const original = {
    server: "deployed",
    tool: "mcpServer/resource/read",
    arguments: { uri },
    result,
    linkedFrom: "inventory-1",
  };
  const captured = { ...original, sha256: dependencyRecordHash(original) };
  // These identities are from the original report producer for these exact bytes and origin.
  const keys = [
    "receipt:5698a19b50d94f50ac87a36cdb0cffc6079e6fea62e32a7de621199101189ef9",
    "receipt:6b4a7ad083941eb4ed59d62c3033bdd6d820ded030ebcf392083bb70067a1227",
  ];
  const selections = [0, 1, 2].map((i) => ({
    receiptId: captured.sha256,
    textBlock: 0,
    record: ["frames", i],
  }));
  const checked = await f.check(
    {
      vulnDescription: "Review the parser.",
      evidenceSources: [
        {
          server: "deployed",
          instructions: "Inspect the matching caller and operation.",
        },
      ],
    },
    {
      async runAgent(req) {
        const input = agentInput(req.prompt);
        const tools = await req.investigationTools!();
        if (req.coordinator) {
          req.onEvidence!(captured);
          const claim = {
            id: "frame",
            expectedRevision: 0,
            scope: "caller",
            statement: "The stack includes the caller and writer.",
            sources: [],
            receiptIds: [],
            dependencies: [],
          };
          await expect(
            tools.call("record-claims", {
              claims: [
                {
                  ...claim,
                  receiptSelections: [
                    { ...selections[0], record: ["frames", 19] },
                  ],
                },
              ],
            }),
          ).rejects.toThrow("Selector does not exist");
          await tools.call("record-claims", {
            claims: [
              {
                ...claim,
                receiptSelections: [...selections.slice(0, 2), selections[0]],
              },
            ],
          });
          const [approved] = (await tools.call("query-claims", {
            ids: ["premise:frame"],
            wait: true,
          })) as PremiseRef[];
          const use = { ...f.use, premises: [reference(approved!)] };
          return proposalJson(use);
        }
        expect(req.prompt).not.toContain("third_row_must_not_escape");
        for (const claim of input.claims)
          if (claim.id === "premise:frame") {
            expect(claim.availableEvidenceKeys).toEqual(keys);
            expect(
              claim.receiptSelections.map(
                (row: { result: unknown }) => row.result,
              ),
            ).toEqual(frames.slice(0, 2));
            expect(input.evidence).toEqual([]);
            expect(
              await tools.call("read-evidence", {
                id: captured.sha256,
                selection: { textBlock: 0, record: ["frames", 1] },
              }),
            ).toMatchObject({ text: JSON.stringify(frames[1]) });
          }
        return approvedReview(input.claims);
      },
    },
  );
  const report = firstIssue(checked);
  expect(
    report.claims.find((c) => c.id === "premise:frame")!.evidence.receiptIds,
  ).toEqual(keys);
  for (const [index, key] of keys.entries()) {
    const selection = { textBlock: 0, record: ["frames", index] };
    const ref = {
      kind: "receipt" as const,
      receiptId: captured.sha256,
      originalPayloadSha256:
        "aef67dc0480fc12d9500fe1377a828a759fde9662a75d2908a65a8d36a6aab08",
      selection,
    };
    expect(report.findings[0]!.decidingEvidence).toContainEqual(ref);
    expect(report.evidence.receipts[key]).toMatchObject({
      key: key.slice(8),
      receiptId: ref.receiptId,
      originalPayloadSha256: ref.originalPayloadSha256,
      selection,
      result: frames[index],
    });
  }
  expect(
    report.findings[0]!.decidingEvidence.filter((r) => r.kind === "receipt"),
  ).toHaveLength(2);
  const html = renderDependencyReport(published(checked));
  expect(html).toContain("<dt>Tool</dt><dd>mcpServer/resource/read</dd>");
  expect(html).not.toContain("third_row_must_not_escape");
  expect(html).not.toContain("UNRELATED-GRAPH-PROFILE-BYTES");
});

test("a correction during review preserves its batch siblings and uses only the new revision", async () => {
  await using f = await fixture();
  const started = Promise.withResolvers<void>();
  const release = Promise.withResolvers<void>();
  const batches: number[] = [];
  const previous = new Map<string, string[]>();
  const checked = await f.check(
    { vulnDescription: "Parser issue" },
    {
      async runAgent(req) {
        const input = agentInput(req.prompt);
        if (!req.coordinator) {
          const rows = input.claims as ReviewClaim[];
          batches.push(rows.length);
          for (const c of rows) {
            previous.set(
              c.id + "/" + c.revision,
              input.approvedClaims.map((ref: PremiseRef) => ref.id).sort(),
            );
          }
          if (rows.some((c) => c.id === "premise:before" && c.revision === 1)) {
            started.resolve();
            await release.promise;
            return JSON.stringify({
              decisions: rows.map((c) =>
                c.id === "premise:denied"
                  ? { ...approval(c, "Missing evidence."), approved: false }
                  : approval(c),
              ),
            });
          }
          return approvedReview(rows, "Verified");
        }
        const { call } = await req.investigationTools!();
        const submit = (id: string, expectedRevision = 0) => ({
          id,
          expectedRevision,
          scope: "parser",
          statement: id + expectedRevision,
          sources: [{ path: "app.js", startLine: 1, endLine: 1 }],
          dependencies: [],
          receiptIds: [],
        });
        await call("record-claims", {
          claims: [submit("before"), submit("denied"), submit("unchanged")],
        });
        await started.promise;
        try {
          await call("record-claims", {
            claims: [submit("before", 1), submit("sibling")],
          });
        } finally {
          release.resolve();
        }
        const claims = (await call("query-claims", {
          wait: true,
        })) as (PremiseRef & { state: string })[];
        expect(claims.map((c) => [c.id, c.revision, c.state])).toEqual([
          ["premise:before", 2, "approved"],
          ["premise:denied", 1, "rejected"],
          ["premise:sibling", 1, "approved"],
          ["premise:unchanged", 1, "approved"],
        ]);
        expect(claims[1]).toMatchObject({
          reason:
            "Independent review rejected premise:denied: Missing evidence.",
        });
        expect(batches).toEqual([3, 1, 1]);

        await call("record-claims", {
          claims: [
            { ...submit("derived"), dependencies: [reference(claims[0]!)] },
          ],
        });
        const derived = (await call("query-claims", {
          ids: ["premise:derived"],
          wait: true,
        })) as PremiseRef[];
        await call("record-assessments", {
          assessments: [
            {
              id: "selected",
              expectedRevision: 0,
              use: { ...f.use, premises: [reference(derived[0]!)] },
            },
          ],
        });
        return proposalJson();
      },
    },
  );
  expect(checked.status, checked.reason).toBe("complete");
  expect(previous.get("premise:before/2")).toEqual([]);
  expect(previous.get("premise:derived/1")).toEqual(["premise:before"]);
  expect(previous.get("assessment:selected/1")).toEqual([
    "premise:before",
    "premise:derived",
  ]);
  expect(previous.get("coverage/1")).toEqual([
    "assessment:selected",
    "premise:before",
    "premise:derived",
  ]);
});

test("independently verifies candidate dispositions and publishes their selected evidence and handoffs", async () => {
  await using f = await fixture({
    "parser.test.js":
      "import { test } from 'node:test'; import parse from 'fixture-parser';\ntest('fixture', () => parse('sample'));\n",
    "package.json":
      '{"scripts":{"start":"node app.js","test":"node --test parser.test.js"}}\n',
  });
  const caller = { path: "app.js", line: 2 };
  const demo = { path: "parser.test.js", line: 2 };
  const other = { path: "secondary.js", line: 2 };
  const source = (c: typeof caller) => ({
    path: c.path,
    startLine: c.line,
    endLine: c.line,
    supports: ["context"],
  });
  const original = {
    server: "catalog",
    tool: "lookup",
    arguments: { project: "example" },
    result: {
      structuredContent: { rows: [{ id: "worker" }, { id: "unrelated" }] },
    },
  };
  const receipt = { ...original, sha256: dependencyRecordHash(original) };
  const selection = { textBlock: null, record: ["rows", 0] };
  const bound = {
    kind: "receipt",
    receiptId: receipt.sha256,
    originalPayloadSha256: dependencyRecordHash(original.result),
    selection,
  };
  const handoff = {
    verified: "Requests reach the parser dispatch.",
    missing: "Which backend does the running worker select?",
  };
  const place = {
    kind: "job",
    revision: f.revision,
    environment: null,
    artifact: null,
    observationWindow: null,
    deploymentBasis: "configured",
    deploymentDetail: "The worker is configured.",
    dependencySelection: null,
    patch: null,
    unresolvedQuestions: [handoff.missing],
  };
  const input = {
    kind: "unresolved",
    scope: "1.1",
    reason: handoff.missing,
    handoff,
    place,
    location: "worker",
    locations: [caller],
    evidence: [source(caller)],
    observations: [],
    receiptSelections: [{ receiptId: receipt.sha256, ...selection }],
    services: [
      { id: "worker", name: "Worker", source: "catalog", evidence: [bound] },
    ],
  };
  const checked = await f.check(
    {
      vulnDescription: "Review the parser.",
      evidenceSources: [
        { server: "catalog", instructions: "Identify the deployed consumer." },
      ],
    },
    {
      async runAgent(req) {
        const packet = agentInput(req.prompt);
        const { call } = await req.investigationTools!();
        if (!req.coordinator)
          return JSON.stringify({
            decisions: packet.claims.map((c: ReviewClaim) => {
              if (c.id === "assessment:handoff") {
                expect(c.availableEvidenceKeys.length).toBe(3);
                if (c.revision === 1) {
                  return {
                    ...approval(c, "The catalog row was checked."),
                    evidenceKeys: c.availableEvidenceKeys.filter((key) =>
                      key.startsWith("receipt:"),
                    ),
                  };
                }
              }
              return approval(
                c,
                "Verified this candidate, checkout and original catalog row.",
              );
            }),
          });
        req.onEvidence!(receipt);
        const submit = (id: string, disposition: unknown) =>
          call("record-assessments", {
            assessments: [{ id, expectedRevision: 0, disposition }],
          });
        await expect(
          submit("default-deployment", {
            ...input,
            place: {
              ...place,
              deploymentBasis: "assumed_not_deployed",
              deploymentDetail: packet.callerScope,
            },
          }),
        ).rejects.toThrow("caller-supplied boundary");
        await expect(
          submit("unknown-candidate", {
            ...input,
            locations: [{ path: "app.js", line: 99 }],
          }),
        ).rejects.toThrow("Cite the checked-out source");
        await expect(
          submit("fake-source", { ...input, evidence: [source(other)] }),
        ).rejects.toThrow("Cite the checked-out source");
        await expect(
          submit("fake-row", {
            ...input,
            services: [
              {
                ...input.services[0],
                evidence: [
                  {
                    ...bound,
                    selection: { textBlock: null, record: ["rows", 1] },
                  },
                ],
              },
            ],
          }),
        ).rejects.toThrow("Unbound finding evidence");
        await expect(
          submit("fake-claim", {
            ...input,
            conclusionClaim: { id: "invented", revision: 1, hash: "fake" },
          }),
        ).rejects.toThrow();
        await expect(
          submit("no-candidate", {
            ...input,
            kind: "dismissed",
            locations: [],
          }),
        ).rejects.toThrow("observed dependency candidate");
        await call("record-claims", {
          claims: [
            {
              id: "lock",
              expectedRevision: 0,
              scope: "worker",
              statement: "The fixture contains a lock.",
              sources: [
                { path: "package-lock.json", startLine: 1, endLine: 1 },
              ],
              receiptIds: [],
              dependencies: [],
            },
          ],
        });
        const [premise] = (await call("query-claims", {
          ids: ["premise:lock"],
          wait: true,
        })) as { id: string; revision: number; hash: string; state: string }[];
        expect(premise!.state).toBe("approved");
        const { id, revision, hash } = premise!;
        const candidate = { ...input, premises: [{ id, revision, hash }] };
        await submit("handoff", candidate);
        const [rejected] = (await call("query-claims", {
          ids: ["assessment:handoff"],
          wait: true,
        })) as { state: string; reason: string }[];
        expect(rejected).toMatchObject({ state: "rejected" });
        expect(rejected!.reason).toContain("candidate app.js:2");
        await call("record-assessments", {
          assessments: [
            {
              id: "handoff",
              expectedRevision: 1,
              disposition: {
                ...candidate,
                reason:
                  "The source establishes dispatch but does not identify the production backend.",
              },
            },
          ],
        });
        await submit("test", {
          kind: "dismissed",
          scope: "1.1",
          classification: "test_only_outside_scope",
          reason: "The test fixture invokes the parser only in tests.",
          locations: [demo],
          evidence: [
            { ...source(demo), startLine: 1 },
            source({ path: "package.json", line: 1 }),
          ],
          observations: [],
        });
        return proposalJson();
      },
    },
  );
  const result = firstIssue(checked);
  const rows = result.dispositions!;
  const gap = rows.find(
    (row) => row.conclusionClaim?.id === "assessment:handoff",
  )!;
  const dismissal = rows.find(
    (row) => row.conclusionClaim?.id === "assessment:test",
  )!;
  expect(gap).toMatchObject({
    kind: "unresolved",
    conclusionClaim: { revision: 2 },
    location: "worker",
    handoff,
    place,
    services: input.services,
    locations: [caller],
    supportingClaims: [{ id: "premise:lock" }],
  });
  expect(dismissal).toMatchObject({
    kind: "dismissed",
    classification: "test_only_outside_scope",
    locations: [demo],
  });
  expect(gap.decidingEvidence).toEqual(
    expect.arrayContaining([
      bound,
      {
        kind: "source",
        path: "app.js",
        commit: f.revision,
        startLine: 2,
        endLine: 2,
      },
      {
        kind: "source",
        path: "package-lock.json",
        commit: f.revision,
        startLine: 1,
        endLine: 1,
      },
    ]),
  );
  for (const row of [gap, dismissal])
    expect(result.claims).toContainEqual(
      expect.objectContaining({ ...row.conclusionClaim, state: "approved" }),
    );
  expect(rows).toHaveLength(2);
  expect(result.findings).toEqual([]);
});

test.each([true, false])("summarizes MCP lookups (success %p)", async (ok) => {
  await using f = await fixture();
  const args = {
    selector: { environment: "prod", name: "release\nitem" },
    path: "a".repeat(5000),
    token: "opaque argument",
  };
  const inputs = [
    {
      tool: "lookup",
      reply: {
        structuredContent: {
          status: "not_found",
          coverage: { complete: true },
        },
      },
      result: "returned",
      completeness: "unknown",
    },
    {
      tool: "lookup_failed",
      reply: { isError: true },
      result: "unknown",
      completeness: "error",
    },
  ];
  if (!ok) inputs.shift();
  // The built-in source reader can share a display name with a configured MCP server.
  const sharedLabel = "Dependency source evidence";
  const failedServer = ok ? sharedLabel : "offline";
  const unusedServer = ok ? "catalog" : sharedLabel;
  const result = await f.check(
    {
      vulnDescription: "Parser input.",
      evidenceSources: [
        { server: "inventory", instructions: "Look up deployed copies." },
        { server: failedServer, instructions: "Look up release records." },
        { server: unusedServer, instructions: "Look up versions." },
      ],
    },
    {
      async runAgent(req) {
        if (req.coordinator) {
          for (let i = 0; i < 2; i++)
            req.onEvidenceStartup!(
              failedServer,
              "failed",
              false,
              "Connection refused",
            );
          const { call } = await req.investigationTools!();
          await call("fetch-source", {
            kind: "git",
            path: "app.js",
            commit: f.revision,
          });
          const capture = createDependencyEvidenceCapture(
            { inventory: {} },
            req.onEvidenceFailure,
          );
          for (const { tool, reply } of inputs) {
            const evidence = capture({
              method: "item/completed",
              params: {
                item: {
                  type: "mcpToolCall",
                  status: "completed",
                  server: "inventory",
                  tool,
                  arguments: args,
                  result: reply,
                },
              },
            });
            if (evidence) req.onEvidence!(evidence);
          }
          return proposalJson(f.use);
        }
        const packet = agentInput(req.prompt);
        return approvedReview(packet.claims);
      },
    },
  );
  const check = firstIssue(result);
  const summary = renderDependencyReportSummary(published(result));
  expect(
    summary.split("\n").filter((line) => line.startsWith("  Evidence source")),
  ).toEqual([
    `  Evidence source · ${failedServer} · unavailable at startup · The configured server could not start.`,
    `  Evidence source · ${unusedServer} · skipped · No lookup from this source was recorded.`,
  ]);
  expect(
    summary.includes(
      "Gap: The investigation obtained no evidence from the configured MCP sources.",
    ),
  ).toBe(!ok);
  const offline = check.searches.find((row) => row.source === failedServer)!;
  expect([offline.result, offline.completeness]).toEqual([
    "not_run",
    "unavailable",
  ]);
  expect(check.evidence.receipts[offline.evidenceReferences[0]!]).toMatchObject(
    {
      server: failedServer,
      tool: "mcp_server_startup",
      result: {
        structuredContent: { status: "failed", error: "Connection refused" },
      },
    },
  );
  for (const input of inputs) {
    const row = check.searches.find((entry) => entry.tool === input.tool)!;
    expect(row.scope).toEqual([
      "Request SHA-256 " + dependencyRecordHash(args),
    ]);
    expect<string[]>([row.result, row.completeness]).toEqual([
      input.result,
      input.completeness,
    ]);
    const original = {
      server: "inventory",
      tool: input.tool,
      arguments: args,
      result: input.reply,
      ...(input.result === "unknown" &&
        input.completeness === "error" && { hostStatus: "failed" }),
    };
    expect(row.evidenceReferences).toEqual([dependencyRecordHash(original)]);
    expect<unknown>(
      check.evidence.receipts[row.evidenceReferences[0]!],
    ).toEqual({
      ...original,
      sha256: dependencyRecordHash(original),
    });
  }
});
