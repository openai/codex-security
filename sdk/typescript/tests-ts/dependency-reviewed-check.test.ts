import { expect, test } from "bun:test";
import { execFileSync } from "node:child_process";
import { mkdir, readFile, symlink, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { reviewedBatch } from "./support/dependency-report-fixtures";
import { scopedTemporaryDirectory } from "./support/temporary-directories";
import {
  DependencyAttemptStore,
  dependencyRecordHash,
} from "../src/exploitability/attempt-store";
import {
  createPremiseQueue,
  currentApproval,
  premiseKey,
  type PremiseRef,
} from "../src/exploitability/analyzers/repository/review-queue";
import {
  dependencyAgentPrompt,
  evidencePreviews,
} from "../src/exploitability/investigation-session";
import { renderDependencyReport } from "../src/exploitability/report/renderer";
import { renderDependencyReportMarkdown } from "../src/exploitability/report/text";
import {
  runPreparedAnalyzers,
  type AnalyzerBatch,
  withDependencyCheckOutput,
} from "../src/exploitability/check-output";
import {
  approveDependencyClaims,
  reviewScopes,
  reportedDeployment,
  reportedUse,
  validateDraftFinding,
  type Claim,
  type Proposal,
} from "../src/exploitability/analyzers/repository/claims";
import {
  DependencyInvestigationBlockedError,
  runReviewedDependencyCheck,
  type ReviewedCheckOptions,
} from "../src/exploitability/analyzers/repository/check";
import {
  commandEvidenceTool,
  createDependencyEvidenceCapture,
  investigationServer,
  type DependencyEvidenceRecord,
} from "../src/exploitability/evidence-sources";
import {
  discoverDependencyRepository,
  type RepositoryDiscovery,
} from "../src/exploitability/analyzers/repository/discovery";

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

// Echo the received identity independently so a host reference bug cannot cancel itself out.
function reference({ id, revision, hash }: PremiseRef) {
  return { id, revision, hash };
}

type ReviewClaim = PremiseRef & {
  availableEvidenceKeys: string[];
  payload: Claim["value"];
};

function approval(claim: ReviewClaim, reason = "Verified.") {
  return {
    ...reference(claim),
    approved: true,
    reason,
    evidenceKeys: claim.availableEvidenceKeys,
  };
}

function approvedReview(claims: ReviewClaim[], reason?: string) {
  return JSON.stringify({ decisions: claims.map((c) => approval(c, reason)) });
}

function proposalJson(...uses: Proposal["uses"]) {
  return JSON.stringify({ uses, limitations: [] });
}

const signal = new AbortController().signal;
async function fixture(extraFiles: Record<string, string> = {}) {
  const directory = await scopedTemporaryDirectory("dependency-reviewed-test-");
  const { path } = directory;
  const git = (...args: string[]) =>
    execFileSync("git", ["-C", path, ...args], { encoding: "utf8" }).trim();
  await writeFile(
    join(path, "app.js"),
    'import parse from "fixture-parser";\nparse(request.body);\n',
  );
  await writeFile(join(path, "package-lock.json"), '{"version":"1.0.0"}\n');
  await writeFile(
    join(path, "secondary.js"),
    'import parse from "fixture-parser";\nparse(other.body);\n',
  );
  for (const [name, contents] of Object.entries(extraFiles)) {
    const file = join(path, name);
    await mkdir(dirname(file), { recursive: true });
    await writeFile(file, contents);
  }
  git("init", "-q");
  git("config", "user.name", "Fixture");
  git("config", "user.email", "fixture@example.invalid");
  git("config", "commit.gpgsign", "false");
  git("add", ".");
  git("commit", "-qm", "fixture");
  const revision = git("rev-parse", "HEAD");
  const pkg = { ecosystem: "npm", name: "fixture-parser" };
  const discovery: RepositoryDiscovery = {
    revision,
    package: pkg,
    manifests: [],
    callers: [{ path: "app.js", line: 2 }],
    buildFiles: [],
    dependencyFiles: ["package-lock.json"],
    traces: [],
    runtime: [],
    coverage: {
      status: "partial",
      gaps: ["The running deployment is unknown."],
    },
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
    discovery,
    use,
    git,
    async check(
      options: Omit<ReviewedCheckOptions, "directory" | "subject" | "signal">,
      dependencies: Parameters<typeof runReviewedDependencyCheck>[1],
    ) {
      return runReviewedDependencyCheck(
        { directory: path, subject: "npm:fixture-parser", signal, ...options },
        { discover: async () => discovery, ...dependencies },
      );
    },
  };
}

test("a large coverage review keeps every approved caller and can page the original source", async () => {
  const app =
    'import parse from "fixture-parser";\nparse(request.body); // ' +
    "x".repeat(360_000) +
    " end\n";
  await using f = await fixture({ "app.js": app });
  const locations = ["reader", "dispatch", "indexer"];
  let reviewed = false;
  await runReviewedDependencyCheck(
    {
      directory: f.path,
      subject: "npm:fixture-parser",
      vulnDescription: "Parser issue",
      signal,
    },
    {
      discover: async () => f.discovery,
      async runAgent(req) {
        expect(req.prompt.length).toBeLessThanOrEqual(1_048_576);
        const { call } = await req.investigationTools!();
        if (req.coordinator) {
          for (const location of locations) {
            await call("submit_dependency_assessments", {
              assessments: [
                {
                  id: location,
                  expectedRevision: 0,
                  use: { ...f.use, location },
                },
              ],
            });
            await call("query_dependency_claims", {
              ids: ["assessment:" + location],
              wait: true,
            });
          }
          return JSON.stringify({ uses: [], limitations: [] });
        }
        const { claims, approvedClaims } = JSON.parse(
          req.prompt.split("\n\n").at(-1)!,
        );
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
          const id = /read_dependency_evidence with id ([0-9a-f]{64})/u.exec(
            req.prompt,
          )![1];
          const offset = 360_000;
          const page = await call("read_dependency_evidence", {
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
          expect(
            await call("read_dependency_evidence", { tool: "agent_input" }),
          ).toEqual({ receipts: [], next: null });
        }
        return approvedReview(claims);
      },
    },
  );
  expect(reviewed).toBe(true);
});

test("paged coverage reviews distinguish dismissed and unresolved dispositions", () => {
  const excerpt = "x".repeat(530_000);
  const approvedClaims = ["dismissed", "unresolved"].map((kind) => ({
    payload: {
      kind: "disposition",
      disposition: {
        kind,
        reason: "Reviewed the caller.",
        evidence: [{ path: "app.js", startLine: 1, endLine: 1, excerpt }],
      },
    },
  }));
  const { prompt, packet } = dependencyAgentPrompt([], { approvedClaims });
  expect(packet).toBeDefined();
  expect(agentInput(prompt).approvedClaims).toMatchObject([
    { kind: "disposition", dispositionKind: "dismissed" },
    { kind: "disposition", dispositionKind: "unresolved" },
  ]);
});

test("reviewed trace, service and input citations keep their revision through publication and rendering", async () => {
  await using f = await fixture();
  const scope = reviewScopes([f.discovery])[0]!;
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
    validateDraftFinding(f.path, scope, f.use, signal, true),
  ).rejects.toThrow(/trace/u);
  site.path = "app.js";
  const evidence = [
    { kind: "source" as const, path: "app.js", startLine: 2, endLine: 2 },
  ];
  const use = {
    ...f.use,
    services: [
      { id: "preview", name: "Preview service", source: "checkout", evidence },
    ],
    inputSource: {
      endpoint: "POST /preview",
      exposure: "internet" as const,
      evidence,
    },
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
    site: { commit: f.revision },
    argument: "request.body",
  });
  expect(saved.proof?.sink?.callSite.commit).toBe(f.revision);
  const expected = { ...evidence[0]!, commit: f.revision };
  expect(saved.services?.[0]?.evidence[0]).toEqual(expected);
  expect(saved.inputSource?.evidence[0]).toEqual(expected);
  for (const render of [
    renderDependencyReport,
    renderDependencyReportMarkdown,
  ]) {
    const output = render(published(result));
    expect(output).toContain("Preview service");
    expect(output).toContain("POST /preview");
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
  await using f = await fixture({ "modes.js": captured + "\n" });
  f.git("remote", "add", "origin", "git@example.invalid:team/parser.git");
  const tool = "update_codex_security_graph";
  const graph = "query_codex_security_graph";
  const assertion = {
    question: "Which mode is configured?",
    scope: "parser",
    claim: "The checkout selects an archive mode.",
  };
  const range = { path: "modes.js", startLine: 1, endLine: 1 };
  const input = { ...assertion, evidence: [range] };
  let noteId = "";
  let reviewerRead = false;
  const result = await f.check(
    { vulnDescription: "Parser issue" },
    {
      discover: async ({ revision }) => {
        expect(revision).toBe(f.revision);
        f.git("commit", "--allow-empty", "-qm", "Advance checkout");
        return f.discovery;
      },
      async runAgent(req) {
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
              investigator_assertion: assertion,
              excerpts: [{ ...range, commit: f.revision, text: captured }],
            },
          });
          reviewerRead = true;
          return approvedReview(packet.claims);
        }
        const other = await req.investigationTools!();
        const query = (note: unknown) => other.call(graph, { note });
        await writeFile(
          join(f.path, "modes.js"),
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
        const listing = { notes: [{ id: noteId, ...assertion }] };
        expect(await query({})).toMatchObject(listing);
        expect(await query({ search: "selectedMode" })).toMatchObject(listing);
        expect(await query({ id: noteId, search: "missing" })).toEqual({
          note: null,
        });
        expect(await other.call("query_dependency_claims", {})).toEqual([]);
        await expect(
          other.call("submit_dependency_assessments", {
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
                      hash: noteId.slice("source-evidence-".length),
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
  expect(reviewerRead).toBe(true);
  expect(
    firstIssue(result)
      .claims.map((c) => c.id)
      .sort(),
  ).toEqual(["coverage", "use-1"]);
});

for (const late of ["assessment", "candidate", "roster"] as const) {
  test(`rechecks coverage when a new ${late} arrives during final review`, async () => {
    await using f = await fixture({
      "package.json":
        '{"name":"example","dependencies":{"fixture-parser":"1.0.0"}}\n',
    });
    let arrive: () => Promise<void>;
    let coverageReviews = 0;
    const checked = await f.check(
      {
        vulnDescription: "Check calls to the parser.",
        evidenceSources: [
          { server: "catalog", instructions: "Check deployed callers." },
        ],
      },
      {
        discover: async () => ({
          ...f.discovery,
          callers: f.discovery.callers.map((c) => ({
            ...c,
            manifest: "package.json",
          })),
          manifests:
            late === "candidate"
              ? [
                  {
                    path: "package.json",
                    name: "example",
                    project: ".",
                    requested: "1.0.0",
                    line: 1,
                  },
                ]
              : [],
        }),
        async runAgent(req) {
          const packet = agentInput(req.prompt);
          if (req.coordinator) {
            const { call } = await req.investigationTools!();
            arrive = async () => {
              if (late === "assessment") {
                await call("submit_dependency_assessments", {
                  assessments: [
                    { id: "late-use", expectedRevision: 0, use: f.use },
                  ],
                });
              } else if (late === "roster") {
                await call("update_codex_security_graph", {
                  sourceWork: {
                    operation: "append_roster_page",
                    id: "remaining-imports",
                    owner: "search",
                    paths: ["secondary.js"],
                    declaredComplete: true,
                    search: "References to the parser",
                    sourceRefs: ["import-search"],
                    gaps: [],
                  },
                });
              } else {
                const record = {
                  server: investigationServer,
                  tool: "query_codex_security_graph",
                  arguments: {},
                  result: {
                    structuredContent: {
                      paths: [
                        {
                          relation: "candidate_call",
                          source: "secondary.js",
                          line: 2,
                        },
                      ],
                    },
                  },
                };
                req.onEvidence!({
                  ...record,
                  sha256: dependencyRecordHash(record),
                });
              }
            };
            const answer = JSON.stringify({
              uses: late === "candidate" ? [f.use] : [],
              limitations: [],
            });
            const correction = await req.onCoordinatorAnswer!(answer);
            expect(JSON.parse(correction!).feedback.reason).toContain(
              "changed during final review",
            );
            expect(await req.onCoordinatorAnswer!(answer)).toBeUndefined();
            return answer;
          }
          if (
            packet.claims.some((c: Claim) => c.id === "coverage") &&
            ++coverageReviews === 1
          )
            await arrive();
          return approvedReview(packet.claims);
        },
      },
    );
    const report = firstIssue(checked);
    expect(coverageReviews).toBe(2);
    if (late === "assessment")
      expect(report.findings.map((u) => u.conclusionClaim?.id)).toEqual([
        "assessment:late-use",
      ]);
    else if (late === "roster")
      expect(
        report.limitations.some(
          (reason) =>
            reason.includes("remaining-imports") &&
            reason.includes("unassigned"),
        ),
      ).toBe(true);
    else
      expect(
        report.dispositions?.some(
          (c) =>
            c.kind === "unresolved" &&
            c.evidence.some((ref) => ref.path === "secondary.js"),
        ),
      ).toBe(true);
  });
}

test.each(["incomplete", "complete"] as const)(
  "source-work partitions share checkpoints and report %s coverage",
  async (completion) => {
    await using f = await fixture();
    const paths = ["app.js", "package-lock.json", "secondary.js"];
    const tool = "update_codex_security_graph";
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
                await call("query_codex_security_graph", { sourceWork: {} }),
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
            other.call("query_codex_security_graph", { sourceWork });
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
    expect(details("proposed_sink")).toEqual({
      function: "parse",
      origin: "discovered",
      path: "app.js",
      line: 2,
    });
    expect(details("reviewed")).toMatchObject({
      location: "app.js:2",
      locationKind: "sink",
      verdict: "potentially_exploitable",
      component: "fixture-parser",
      version: "1.0.0",
    });
    expect(details("assessment_finished")).toEqual({ uses: 1 });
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
          expect(agentInput(prompt).issue.description).toBe(
            "Incorrect length validation.",
          );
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
    f.check({ sinks: [] }, { lookupPackage: unexpected, runAgent: unexpected }),
  ).rejects.toThrow("at least one sink endpoint");
  await expect(
    f.check(
      { vulnDescription: "Incorrect length validation.", sources: [] },
      { runAgent: async () => proposalJson(f.use) },
    ),
  ).resolves.toMatchObject({
    status: "blocked",
    reason: expect.stringContaining("explicitly empty source boundary"),
  });
});

test("Git repositories and an npm package sharing a name keep distinct discovery scopes", async () => {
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
        advisories: [{ ...advisory, sha256: dependencyRecordHash(advisory) }],
      }),
      runAgent: async ({ prompt }) => {
        const { scopes, discoveries, claims } = agentInput(prompt);
        if (claims) return approvedReview(claims);
        expect(scopes).toMatchObject([
          { component: f.pkg.name, ecosystem: "npm" },
          { component: f.pkg.name, ecosystem: "GIT", gitRepository: first },
          { component: f.pkg.name, ecosystem: "GIT", gitRepository: second },
        ]);
        expect(scopes[1].selectedVersion).toBeUndefined();
        expect(discoveries[1].sourceLeads).toContain("app.js");
        return proposalJson({
          ...f.use,
          scope: scopes[1].id,
          version: null,
          verdict: "unknown",
        });
      },
    },
  );
  expect(firstIssue(result)).toMatchObject({
    findings: [
      { component: "fixture-parser", version: null, verdict: "unknown" },
    ],
    searches: [
      { scope: [`package=${f.pkg.name}`, `revision=${f.revision}`] },
      { scope: [`gitRepository=${first}`, `revision=${f.revision}`] },
      { scope: [`gitRepository=${second}`, `revision=${f.revision}`] },
    ],
  });
});

test("an exploratory scope explanation retains reviewed uses, open handoffs and observed callers", async () => {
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
  const checked = await runReviewedDependencyCheck(
    { directory: f.path, subject: cve, signal },
    {
      lookupCve: async () => ({
        cve,
        advisories: [{ ...advisory, sha256: dependencyRecordHash(advisory) }],
      }),
      discover: async ({ package: pkg }) =>
        pkg.name === adapter.name
          ? {
              ...f.discovery,
              package: adapter,
              callers: [observedCaller],
              dependencyFiles: [],
            }
          : {
              ...f.discovery,
              manifests: [
                {
                  project: ".",
                  name: "example",
                  requested: "1.0.0",
                  path: "package.json",
                  line: 1,
                },
              ],
              callers: [
                { ...f.discovery.callers[0]!, manifest: "package.json" },
              ],
            },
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
        // A search explanation cannot account for the discovered parser manifest.
        await feedback([explanation], "omitted a discovered dependency scope");
        const { call } = await req.investigationTools!();
        await call("submit_dependency_assessments", {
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
        await feedback(
          [{ ...explanation, scope: "3.1" }],
          "Unknown dependency scope",
        );
        await feedback(
          [explanation, explanation],
          "Duplicate scope explanation",
        );
        await feedback(
          [{ ...explanation, scope: f.use.scope }],
          "assessed dependency scope",
        );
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
  expect(
    result.dispositions?.filter((row) => row.kind === "dismissed"),
  ).toEqual([]);
  expect(result.dispositions).toEqual(
    expect.arrayContaining([
      expect.objectContaining({
        kind: "unresolved",
        reason: handoff,
        conclusionClaim: expect.objectContaining({ id: "disposition:adapter" }),
      }),
      expect.objectContaining({
        kind: "unresolved",
        reason: expect.stringContaining("secondary.js:2"),
        evidence: [
          expect.objectContaining({
            path: observedCaller.path,
            startLine: 2,
            endLine: 2,
            commit: f.revision,
          }),
        ],
      }),
    ]),
  );
  expect(
    result.dispositions?.some((row) => row.reason === explanation.reason),
  ).toBe(false);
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
  });
  function submit(
    id: string,
    dependencies: PremiseRef[],
    receiptIds: string[],
    expectedRevision = 0,
  ) {
    return store.recordClaim<Claim["value"]>(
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
  function approve(c: Claim, evidenceKeys: string[]) {
    approveDependencyClaims(
      store,
      [c],
      [
        {
          ...reference(c),
          approved: true,
          reason: "Verified.",
          evidenceKeys,
        },
      ],
    );
  }
  try {
    const base = submit("binding", [], [evidence]);
    expect(() => approve(base, ["foreign-receipt"])).toThrow(
      "select the deciding evidence",
    );
    approve(base, [evidence]);

    const parent = submit("caller", [reference(base)], []);
    approve(parent, [premiseKey(base)]);
    const leaf = submit("service", [reference(parent)], []);
    approve(leaf, [premiseKey(parent)]);
    const sibling = submit("other-service", [], [evidence]);
    approve(sibling, [evidence]);
    expect(currentApproval(store, leaf)?.approved).toBe(true);
    const corrected = submit("binding", [], [evidence], base.revision);
    approve(corrected, [evidence]);
    expect(() => approve(base, [evidence])).toThrow("current claim revisions");
    expect(currentApproval(store, corrected)?.approved).toBe(true);
    expect(currentApproval(store, leaf)).toBeUndefined();
    expect(await queue.query({ ids: [parent.id, leaf.id] })).toMatchObject([
      { state: "stale" },
      { state: "stale" },
    ]);
    expect(currentApproval(store, sibling)?.approved).toBe(true);
    const rejected = submit("missing", [], [evidence]);
    expect(() =>
      approveDependencyClaims(
        store,
        [sibling, rejected],
        [sibling, rejected].map((c) => ({
          ...reference(c),
          approved: c.id === sibling.id,
          reason: "Check the scoped evidence.",
          evidenceKeys: [evidence],
        })),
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
        emit("review");
        throw Error("unavailable");
      },
    ),
  ).rejects.toThrow("unavailable");
  expect(
    (await readFile(progressEvents, "utf8"))
      .trim()
      .split("\n")
      .map((line) => JSON.parse(line).type),
  ).toEqual(["started", "review", "stage", "failed", "finished"]);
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
    const result = f.check(
      { vulnDescription: "Parser input" },
      {
        async runAgent(req) {
          if (!req.coordinator) {
            const input = agentInput(req.prompt);
            return approvedReview(input.claims);
          }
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
            expect(correction.feedback).not.toHaveProperty("previousProposal");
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

test("aliases of the same output cannot leave progress at the report destination", async () => {
  await using f = await scopedTemporaryDirectory("dependency-output-test-");
  const target = join(f.path, "actual"),
    alias = join(f.path, "alias");
  await mkdir(target);
  await symlink(
    target,
    alias,
    process.platform === "win32" ? "junction" : "dir",
  );
  const reportFile = join(target, "report.json");
  await expect(
    withDependencyCheckOutput(
      {
        subject: "sample",
        reportFile,
        progressEvents: join(alias, "report.json"),
        signal,
        warn: () => {},
      },
      async () => {
        throw Error("Output aliases must be rejected before starting.");
      },
    ),
  ).rejects.toThrow("different paths");
  await expect(readFile(reportFile)).rejects.toMatchObject({ code: "ENOENT" });
});

test("bind discovered owners to their own source and retain uncovered callers", async () => {
  await using f = await fixture();
  const initialGap =
    "The build or manifest that owns the caller in app.js is unresolved.";
  f.discovery.coverage.gaps = [initialGap];
  f.discovery.manifests = [
    {
      path: "package-lock.json",
      project: "notes",
      name: "notes",
      requested: "1.0.0",
      line: 1,
    },
  ];
  f.discovery.callers.push({
    path: "secondary.js",
    line: 2,
    manifest: "package-lock.json",
    project: "notes",
  });
  const report = await f.check(
    { vulnDescription: "Parser failure." },
    {
      runAgent: async ({ prompt }) => {
        const input = agentInput(prompt);
        if (!input.claims)
          return JSON.stringify({
            uses: [{ ...f.use, location: "unrelated service" }],
            limitations: ["External ingress remains unknown."],
          });
        expect(input.discoveries[0].coverage.gaps).toContain(initialGap);
        const limitations = input.claims.find((c: Claim) => c.id === "coverage")
          .payload.limitations;
        expect(limitations).not.toContain(initialGap);
        expect(limitations).toContain(
          "Unassessed caller in notes: secondary.js:2.",
        );
        return approvedReview(input.claims);
      },
    },
  );
  const check = firstIssue(report);
  expect(check.searches[0]!.details).toContain(initialGap);
  expect(check.limitations).toContain("External ingress remains unknown.");
  expect(check.findings[0]!.location).toBe("notes");
  expect(check.dispositions[0]).toMatchObject({
    kind: "unresolved",
    location: "notes",
    evidence: [{ path: "secondary.js", startLine: 2 }],
  });
});

function returnedEvidence(
  tool: string,
  text: string,
): DependencyEvidenceRecord {
  const record = {
    server: "deployments",
    tool,
    arguments: { selector: "only in request" },
    result: { content: [{ type: "text", text }] },
  };
  return { ...record, sha256: dependencyRecordHash(record) };
}

function deploymentFor(
  f: Awaited<ReturnType<typeof fixture>>,
  service: string,
) {
  const running = `Deployed ${service} at ${f.revision} with fixture-parser@1.0.0.`;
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
        supports: ["running"],
        quote: running,
        reason: "The selected revision and copy are running.",
      },
      {
        server: "deployments",
        tool: "access",
        supports: ["access"],
        quote: access,
        reason: "The caller reached this service.",
      },
    ],
  };
  return { records, positive };
}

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
          expect(input.claims).toHaveLength(1);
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
    positive.observations.map((ref) => ({
      server: ref.server,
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

test("only unambiguous returned facts can bind a selected copy and independent caller access", async () => {
  await using f = await fixture();
  const scope = reviewScopes([f.discovery])[0]!;
  const { positive: asserted, records } = deploymentFor(f, "example");
  const verify = (use: Proposal["uses"][number], evidence = records) =>
    validateDraftFinding(f.path, scope, use, signal, true, evidence);
  const [running, access] = asserted.observations;
  const releaseOnly = await verify({
    ...f.use,
    place: { deploymentBasis: "observed" },
    observations: [running!, { ...access!, supports: ["context"] }],
    remainingQuestions: ["Who can reach this service?"],
  });
  expect(releaseOnly.findingEvidence).toEqual([
    { field: "running build", keys: [records[0]!.sha256] },
  ]);
  await expect(
    verify({
      ...asserted,
      observations: [{ ...running!, quote: "only in request" }, access!],
    }),
  ).rejects.toThrow("one recorded reply");
  for (const quote of [running!.quote, "Deployed example"]) {
    await expect(
      verify({
        ...asserted,
        observations: [running!, { ...running!, supports: ["access"], quote }],
      }),
    ).rejects.toThrow("separate evidence");
  }
  const duplicate = {
    ...records[0]!,
    arguments: { selector: "other" },
    sha256: "f".repeat(64),
  };
  await expect(verify(asserted, [...records, duplicate])).rejects.toThrow(
    "one recorded reply",
  );
  const disambiguated = {
    ...asserted,
    observations: [{ ...running!, sha256: records[0]!.sha256 }, access!],
  };
  expect(
    (await verify(disambiguated, [...records, duplicate])).observations[0]!
      .sha256,
  ).toBe(records[0]!.sha256);
  const other = deploymentFor(f, "another-example");
  await expect(verify(other.positive, other.records)).rejects.toThrow(
    "this running service",
  );
  const wrongVersion = running!.quote.replace("1.0.0", "11.0.0");
  await expect(
    verify(
      {
        ...asserted,
        observations: [{ ...running!, quote: wrongVersion }, access!],
      },
      [returnedEvidence("running", wrongVersion), records[1]!],
    ),
  ).rejects.toThrow("this running service");
  await expect(
    validateDraftFinding(f.path, scope, asserted, signal, false, records),
  ).rejects.toThrow("excludes version");
});

test("resource citations use delivered text and reject echoed URIs and truncated reads", async () => {
  await using f = await fixture();
  const { positive, records } = deploymentFor(f, "example");
  const [running, access] = positive.observations;
  const asserted = {
    ...positive,
    observations: [{ ...running!, tool: "read_mcp_resource" }, access!],
  };
  const scope = reviewScopes([f.discovery])[0]!;
  const verify = (
    uri: string,
    body: string,
    native = false,
    itemUri = uri,
    requestedServer = "deployments",
  ) => {
    const server = "deployments";
    const tool = "read_mcp_resource";
    const response = { server, uri, contents: [{ uri: itemUri, text: body }] };
    const record = {
      server,
      tool,
      arguments: { server: requestedServer, uri },
      result: native
        ? { contents: response.contents }
        : { content: [{ type: "text", text: JSON.stringify(response) }] },
    };
    return validateDraftFinding(f.path, scope, asserted, signal, true, [
      { ...record, sha256: dependencyRecordHash(record) },
      records[1]!,
    ]);
  };
  for (const native of [false, true]) {
    expect(
      (await verify("release://example", running!.quote, native)).verdict,
    ).toBe("exploitable");
    await expect(
      verify("release://example", running!.quote, native, "release://other"),
    ).rejects.toThrow("one recorded reply");
    await expect(
      verify(
        "release://example",
        running!.quote,
        native,
        "release://example",
        "other",
      ),
    ).rejects.toThrow("one recorded reply");
  }
  await expect(
    verify(`release://example?selector=${running!.quote}`, "Release unknown."),
  ).rejects.toThrow("one recorded reply");
  await expect(
    verify("release://example", `${running!.quote} …17 tokens truncated…`),
  ).rejects.toThrow("one recorded reply");
});

test("a reviewed exclusion cannot contradict the cited advisory conditions", async () => {
  await using f = await fixture({
    "app.js":
      'import parse from "fixture-parser";\nparse(request.body, { mode: "safe" });\n',
  });
  const scope = reviewScopes([f.discovery])[0]!;
  const excluded = {
    ...f.use,
    verdict: "ruled_out" as const,
    evidence: f.use.evidence.map((e) => ({
      ...e,
      supports: [...e.supports, "exclusion" as const],
    })),
  };
  await expect(
    validateDraftFinding(f.path, scope, excluded, signal, true),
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
    validateDraftFinding(f.path, scope, { ...use, proof }, signal);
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
        if (input.issue.id === ids[1])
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
    { id: ids[1], status: "blocked", analyses: [{ reason: scoped.reason }] },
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

test("a runtime display name shared by two packages cannot establish either deployment", async () => {
  await using f = await fixture();
  f.discovery.manifests = ["notes", "reviews"].map((project, i) => ({
    project,
    name: "shared-service",
    requested: "1.0.0",
    line: 1,
    path: i ? "package-lock.json" : "app.js",
  }));
  const scopes = reviewScopes([f.discovery]);
  const verify = (index: number, name: string) => {
    const { positive, records } = deploymentFor(f, name);
    return validateDraftFinding(
      f.path,
      scopes[index]!,
      positive,
      signal,
      true,
      records,
    );
  };
  for (const index of [0, 1])
    await expect(verify(index, "shared-service")).rejects.toThrow(
      "this running service",
    );
  expect((await verify(0, "notes")).verdict).toBe("exploitable");
  await expect(verify(1, "notes")).rejects.toThrow("this running service");
  f.discovery.manifests[1]!.name = "notes";
  expect(reviewScopes([f.discovery])[1]!.runtimeServices).toEqual(["reviews"]);
});

test("an unnamed root manifest binds a service through its observed revision and cited caller", async () => {
  await using f = await fixture({
    "requirements.txt": "fixture-parser==1.0.0\n",
    "receiver.py":
      "import fixture_parser\nfixture_parser.parse(request.body)\n",
  });
  const discovery = await discoverDependencyRepository({
    repository: f.path,
    package: { ecosystem: "PyPI", name: "fixture-parser" },
    environment: { PATH: "" },
  });
  const scope = reviewScopes([discovery])[0]!;
  expect(scope).toMatchObject({ location: ".", manifest: "requirements.txt" });
  const { positive, records } = deploymentFor(f, "example");
  const verify = (...running: string[]) => {
    const callSite = { path: "receiver.py", line: 2 };
    return validateDraftFinding(
      f.path,
      scope,
      {
        ...positive,
        observations: [
          ...running.map((quote) => ({ ...positive.observations[0]!, quote })),
          positive.observations[1]!,
        ],
        evidence: [
          { ...positive.evidence[0]!, path: "receiver.py" },
          { ...positive.evidence[1]!, path: "requirements.txt" },
        ],
        proof: {
          sink: { function: "parse", callSite },
          conditions: positive.proof.conditions.map((c) => ({
            ...c,
            citations: [callSite],
          })),
        },
      },
      signal,
      true,
      [
        ...running.map((quote) => returnedEvidence("running", quote)),
        records[1]!,
      ],
    );
  };
  const release = positive.observations[0]!.quote;
  expect(await verify(`${release} Entrypoint: ./receiver.py`)).toMatchObject({
    scope: scope.id,
    location: "example",
    verdict: "exploitable",
  });
  await expect(
    verify(
      `${release} Entrypoint: sibling/receiver.py`,
      `${release} Entrypoint: ../receiver.py`,
      `${release.replace("1.0.0", "2.0.0")} Entrypoint: receiver.py`,
      `Deployed another service at ${f.revision} with entrypoint receiver.py.`,
      "Deployed example at a different revision with entrypoint receiver.py.",
    ),
  ).rejects.toThrow("this running service");
});

test("a gap in local input flow keeps the selected version, a missing receiver does not inherit it", async () => {
  await using f = await fixture({
    "send.js": "await fetch(workerUrl, { body: request.body });\n",
  });
  const scope = {
    ...reviewScopes([f.discovery])[0]!,
    selectedVersion: "1.0.0",
  };
  const verify = (use: Proposal["uses"][number]) =>
    validateDraftFinding(f.path, scope, use, signal);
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
  await expect(verify({ ...local, version: null })).rejects.toThrow(
    "selected dependency version",
  );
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
  await expect(verify({ ...receiver, version: "2.0.0" })).rejects.toThrow(
    "selected dependency version",
  );
  await expect(
    verify({ ...receiver, trace: receiver.trace?.slice(-1) }),
  ).rejects.toThrow("selected dependency version");
});

test("a same-named native library needs its own record inside the selected wrapper", async () => {
  const wrapper = { name: "fixture-parser", version: "1.0.0" };
  const native = { name: "fixture-parser", version: "2.0.0" };
  await using f = await fixture({
    "inventory.json": JSON.stringify({ ...wrapper, native }),
    "wrapper.json": JSON.stringify(wrapper),
    "siblings.json": JSON.stringify([wrapper, native]),
  });
  const scope = {
    ...reviewScopes([f.discovery])[0]!,
    selectedVersion: wrapper.version,
  };
  const check = (path: string, version: string) =>
    validateDraftFinding(
      f.path,
      scope,
      {
        ...f.use,
        embeddedComponent: native.name,
        version,
        evidence: [
          ...f.use.evidence,
          { path, startLine: 1, endLine: 1, supports: ["affected_copy"] },
        ],
      },
      signal,
      false,
      [],
      undefined,
      undefined,
      async () => '{"parent":0,"child":0}',
    );
  const embedded = await check("inventory.json", native.version);
  expect(embedded.version).toBe("2.0.0");
  expect(embedded.findingEvidence).toContainEqual({
    field: "embedded copy",
    keys: [dependencyRecordHash(embedded.evidence.at(-1)!)],
  });
  await expect(check("wrapper.json", wrapper.version)).rejects.toThrow(
    "embedded dependency",
  );
  await expect(check("siblings.json", native.version)).rejects.toThrow(
    "embedded dependency",
  );
  await expect(
    validateDraftFinding(f.path, scope, f.use, signal, false),
  ).rejects.toThrow("frozen advisory excludes");
});

test("an embedded component has its own selected version, deployment and deciding citations", async () => {
  const digest = "a".repeat(64);
  await using f = await fixture({
    "wheel.txt": `fixture-parser 1.0.0 bundles release 2.0.3 of fixture-codec. ${digest}\nUncited secret.${"x".repeat(4100)}\n`,
    "components.txt": `release 2.0.3 of fixture-codec ${digest}\nrelease 2.0.3 of fixture-codec ${"b".repeat(64)}\n`,
    "wheel.json": JSON.stringify({
      name: "fixture-parser",
      version: "1.0.0",
      native: { name: "fixture-codec", version: "2.0.3" },
      digest: "sha256:abc",
    }),
  });
  const scope = {
    ...reviewScopes([f.discovery])[0]!,
    selectedVersion: "1.0.0",
  };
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
  let calls = 0;
  const verify = (
    candidate: typeof use,
    sample?: (prompt: string) => Promise<string | undefined>,
  ) =>
    validateDraftFinding(
      f.path,
      scope,
      candidate,
      signal,
      undefined,
      [],
      undefined,
      undefined,
      sample,
    );
  const classify = async (prompt: string) => {
    calls++;
    const { sources } = agentInput(prompt);
    expect(sources.map((s: { path: string }) => s.path)).toEqual(["wheel.txt"]);
    expect(prompt).not.toContain("Uncited secret");
    return '{"parent":0,"child":0}';
  };
  const verified = await verify(use, classify);
  await expect(
    validateDraftFinding(
      f.path,
      { ...scope, selectedVersion: "2.0.3" },
      use,
      signal,
    ),
  ).rejects.toThrow("selected parent artifact");
  for (const bad of [
    { version: scope.selectedVersion },
    { version: "2.0.30" },
    { embeddedComponent: "unrelated-codec" },
  ])
    await expect(verify({ ...use, ...bad }, classify)).rejects.toThrow(
      "embedded dependency",
    );
  expect(calls).toBe(0);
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
  const notes = {
    ...use,
    evidence: use.evidence.map((ref) =>
      ref.path === "wheel.json" ? { ...ref, path: "wheel.txt" } : ref,
    ),
  };
  const interpreted = await verify(notes, classify);
  expect(calls).toBe(1);
  expect(interpreted.findingEvidence).toContainEqual({
    field: "embedded copy",
    keys: [dependencyRecordHash(interpreted.evidence.at(-1)!)],
  });
  await expect(verify(notes)).rejects.toThrow("embedded dependency");
  const oversized = notes.evidence.map((ref) =>
    ref.path === "wheel.txt" ? { ...ref, endLine: 2 } : ref,
  );
  await expect(
    verify({ ...notes, evidence: oversized }, classify),
  ).rejects.toThrow("embedded dependency");
  expect(calls).toBe(1);
  const split = (line: number) =>
    verify(
      {
        ...notes,
        evidence: [
          ...notes.evidence,
          {
            path: "components.txt",
            startLine: line,
            endLine: line,
            supports: ["affected_copy"],
          },
        ],
      },
      async () => '{"parent":0,"child":1}',
    );
  expect((await split(1)).findingEvidence).toHaveLength(2);
  await expect(split(2)).rejects.toThrow("embedded dependency");
  for (const reply of [
    "null",
    '{"parent":0,"child":1}',
    '{"parent":0,"child":0,"untrusted":true}',
  ])
    await expect(verify(notes, async () => reply)).rejects.toThrow(
      "embedded dependency",
    );
});

test("an investigator tool cannot substitute for a running deployment and provenance selects an actual returned record", async () => {
  await using f = await fixture();
  const scope = reviewScopes([f.discovery])[0]!;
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
    validateDraftFinding(f.path, scope, invented, signal, true, [
      own,
      records[1]!,
    ]),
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
    validateDraftFinding(f.path, scope, u, signal, true, [rec, records[1]!]);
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
    const claim = store.recordClaim<Claim["value"]>("use-1", {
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

test("linked resources remain on the host and the complete preview has a fixed budget", () => {
  const content = "original page body";
  const raw = {
    server: "observations",
    tool: "read_mcp_resource",
    arguments: { uri: "fixture://original" },
    result: { contents: [{ text: content }] },
  };
  const linked = {
    ...raw,
    linkedFrom: "a".repeat(64),
    contentSha256: [dependencyRecordHash(content)],
    sha256: dependencyRecordHash(raw),
  };
  const originals = Array.from({ length: 64 }, (_, i) => {
    const original = {
      server: "observations",
      tool: "lookup",
      arguments: { i },
      result: { value: "entry".repeat(1000) },
    };
    return { ...original, sha256: dependencyRecordHash(original) };
  });
  const preview = evidencePreviews([linked, ...originals]);
  expect(preview[0]).toEqual({
    id: linked.sha256,
    originalPayloadSha256: dependencyRecordHash(raw.result),
    server: linked.server,
    tool: linked.tool,
    linkedFrom: linked.linkedFrom,
    contentSha256: linked.contentSha256,
  });
  expect(JSON.stringify(preview)).not.toContain(content);
  expect(JSON.stringify(preview)).not.toContain("fixture://original");
  expect(preview.length).toBeLessThan(originals.length);
  expect(Buffer.byteLength(JSON.stringify(preview))).toBeLessThan(24_001);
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
  const checked = await runReviewedDependencyCheck(
    {
      directory: f.path,
      subject: "npm:fixture-parser",
      vulnDescription: "Parser behavior",
      signal,
    },
    {
      discover: async () => f.discovery,
      async runAgent(req) {
        const { call } = await req.investigationTools!();
        if (!req.coordinator) {
          const input = JSON.parse(req.prompt.split("\n\n").at(-1)!);
          if (input.claims[0].id === "premise:selection")
            expect(input.evidence).toContainEqual(comparison);
          return approvedReview(input.claims);
        }
        req.onEvidence!(comparison);
        req.onEvidence!(unused);
        const listing = await call("read_dependency_evidence", {});
        expect(listing).toMatchObject({ receipts: [] });
        const selected = await call("read_dependency_evidence", {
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
        await call("submit_dependency_claims", {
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
        const [premise] = (await call("query_dependency_claims", {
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
            const metadata = await call("read_dependency_evidence", {
              server: "builds",
              tool: "observe",
            });
            expect(metadata).toMatchObject({
              receipts: [
                { id: receipt.sha256, server: "builds", tool: "observe" },
              ],
            });
            const page = await call("read_dependency_evidence", {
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
              await call("query_dependency_claims", {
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
        await call("trace_codex_security_code", {
          package: "fixture-parser",
          files: ["package-lock.json"],
          source_only: true,
          max_hops: 0,
          time_budget_ms: 5000,
        });
        await expect(
          call("trace_codex_security_code", {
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
          "submit_dependency_assessments",
        );
        await call("submit_dependency_claims", {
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
        const pending = (await other("query_dependency_claims", {
          ids: ["premise:version"],
        })) as State[];
        expect(pending[0]!.state).toBe("pending");
        release.resolve();
        const [approved] = (await other("query_dependency_claims", {
          ids: ["premise:version"],
          wait: true,
        })) as State[];
        expect(approved!.state).toBe("approved");
        const premise = reference(approved!);
        await expect(
          other("submit_dependency_assessments", {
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
        await other("submit_dependency_claims", {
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
        const [consumer] = (await other("query_dependency_claims", {
          ids: ["premise:consumer"],
          wait: true,
        })) as State[];
        await other("submit_dependency_assessments", {
          assessments: [
            {
              id: "app",
              expectedRevision: 0,
              use: { ...f.use, premises: [reference(consumer!)] },
            },
          ],
        });
        const [assessment] = (await call("query_dependency_claims", {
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
    (search) => search.tool === "trace_codex_security_code",
  );
  expect(traces).toHaveLength(2);
  expect(traces[0]!.scope).toContain('files=["package-lock.json"]');
  expect(traces[0]!.details.join(" ")).toContain("source-only trace");
  expect(
    check.evidence.receipts[traces[0]!.evidenceReferences[0]!],
  ).toMatchObject({ tool: "trace_codex_security_code" });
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
  const unavailable = "package-lock.json";
  await using f = await fixture();
  const server = "service-registry",
    tool = "lookup";
  const result = await f.check(
    {
      vulnDescription: "Parser behavior",
      evidenceSources: [
        { server, instructions: "Look up an exact checkout path." },
      ],
    },
    {
      async runAgent(req) {
        const input = agentInput(req.prompt);
        if (!req.coordinator) return approvedReview(input.claims);
        let samples = 0;
        req.sampler!(async () => {
          samples++;
          return JSON.stringify({
            coverage: "complete",
            path: ["allReturned"],
            value: true,
          });
        });
        const { call } = await req.investigationTools!();
        const matched = "app.js",
          unmapped = "secondary.js";
        const lookup = (
          path: string,
          services: { id: string; name: string }[],
        ) => {
          const reply = {
            server,
            tool,
            arguments: { path },
            result: { structuredContent: { services, allReturned: true } },
          };
          const record = { ...reply, sha256: dependencyRecordHash(reply) };
          req.onEvidence!(record);
          return record;
        };
        req.onEvidenceFailure!({
          server,
          tool,
          arguments: { path: unavailable },
        });
        const failed = (await call("read_dependency_evidence", {
          server,
          tool,
        })) as { receipts: { id: string }[] };
        const first = lookup(matched, [
            { id: "worker-7", name: "mail worker" },
          ]),
          empty = lookup(unmapped, []);
        const resolve = (path: string, ...ids: string[]) =>
          call("resolve_codex_security_services", {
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
        const before = await call("query_codex_security_graph", {});
        await expect(
          resolve(unavailable, failed.receipts[0]!.id),
        ).rejects.toThrow("Unknown evidence receipt");
        await expect(
          resolve(matched, first.sha256, empty.sha256),
        ).rejects.toThrow(/file or its project/);
        expect(await call("query_codex_security_graph", {})).toEqual(before);
        await resolve(matched, first.sha256);
        await resolve(matched, first.sha256);
        await resolve(unmapped, empty.sha256);
        expect(samples).toBe(2);
        const query = (node: string) =>
          call("query_codex_security_graph", { node });
        expect(await query(unmapped)).toMatchObject({
          service_lookup: "checked",
          evidence: expect.arrayContaining([
            expect.objectContaining({ relation: "no_service_found" }),
          ]),
        });
        expect(await query(unavailable)).toMatchObject({
          matches: [],
          service_resolution: { checked: 2 },
        });
        const evidence = (await query(matched)) as {
          evidence: {
            relation: string;
            from: { name: string; scope: string };
            source: string;
            receiptSelections: {
              receiptId: string;
              textBlock: number | null;
              record: (string | number)[];
            }[];
          }[];
        };
        const edge = evidence.evidence.find((e) => e.relation === "uses")!;
        const selected = edge.receiptSelections[0]!;
        const meta = (await call("read_dependency_evidence", {
          id: selected.receiptId,
          path: ["structuredContent", ...selected.record],
        })) as { originalPayloadSha256: string; text: string };
        expect(JSON.parse(meta.text)).toEqual({
          id: "worker-7",
          name: "mail worker",
        });
        return JSON.stringify({
          uses: [
            {
              ...f.use,
              services: [
                {
                  id: edge.from.scope,
                  name: edge.from.name,
                  source: edge.source,
                  evidence: [
                    {
                      kind: "receipt",
                      receiptId: selected.receiptId,
                      originalPayloadSha256: meta.originalPayloadSha256,
                      selection: {
                        textBlock: selected.textBlock,
                        record: selected.record,
                      },
                    },
                  ],
                },
              ],
              observations: [
                {
                  server,
                  tool,
                  sha256: selected.receiptId,
                  quote: "mail worker",
                  supports: ["context"],
                  reason: "Catalog row identifies this caller.",
                },
              ],
            },
          ],
          limitations: [
            `The catalog failed for ${unavailable}. Its mapping remains open.`,
          ],
        });
      },
    },
  );
  expect(firstIssue(result).findings[0]?.services).toMatchObject([
    {
      id: server + ":worker-7",
      source: server + "/" + tool + "#worker-7",
      evidence: [
        {
          kind: "receipt",
          selection: { textBlock: null, record: ["services", 0] },
        },
      ],
    },
  ]);
  const check = firstIssue(result);
  const failedLookup = check.searches.find(
    (r) => r.source === server && r.tool === tool && r.completeness === "error",
  )!;
  expect(failedLookup.evidenceReferences).toHaveLength(1);
  expect(
    check.evidence.receipts[failedLookup.evidenceReferences[0]!],
  ).toMatchObject({
    server,
    tool,
    arguments: { path: unavailable },
    result: { structuredContent: { status: "failed" } },
  });
});

test.each(["omission", "stale", "malformed", "persistent"] as const)(
  "only current review decisions count, with one retry (%s)",
  async (mode) => {
    await using f = await fixture();
    const batches: string[][] = [];
    const result = await f.check(
      { vulnDescription: "Parser behavior" },
      {
        async runAgent(req) {
          if (req.coordinator) return proposalJson(f.use);
          const { claims, reviewCorrection } = agentInput(req.prompt);
          const rows = (claims as ReviewClaim[]).map((c) => approval(c));
          batches.push(rows.map((row) => row.id));
          if (batches.length === 2 && mode !== "persistent") {
            expect(reviewCorrection.expected).toEqual(rows.map(reference));
            return JSON.stringify({ decisions: rows });
          }
          if (mode === "malformed") return "{";
          const [use, coverage] = rows;
          if (mode === "omission") return JSON.stringify({ decisions: [use] });
          if (mode === "stale")
            return JSON.stringify({
              decisions: [{ ...use, revision: use!.revision + 1 }, coverage],
            });
          return JSON.stringify({
            decisions: [use, use, { ...use, id: "unrequested" }],
          });
        },
      },
    );
    expect(batches).toEqual([
      ["use-1", "coverage"],
      mode === "omission" ? ["coverage"] : ["use-1", "coverage"],
    ]);
    if (mode === "persistent") {
      expect(result.status).toBe("blocked");
      expect(result.reason).toContain('Duplicate id "use-1"');
      expect(result.reason).toContain('Unexpected id "unrequested"');
    } else {
      expect(firstIssue(result).claims.map((c) => c.id)).toEqual([
        "use-1",
        "coverage",
      ]);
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
            tools.call("submit_dependency_claims", {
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
          await tools.call("submit_dependency_claims", {
            claims: [
              {
                ...claim,
                receiptSelections: [...selections.slice(0, 2), selections[0]],
              },
            ],
          });
          const [approved] = (await tools.call("query_dependency_claims", {
            ids: ["premise:frame"],
            wait: true,
          })) as PremiseRef[];
          const use = { ...f.use, premises: [reference(approved!)] };
          const tag = (index: number) => ({
            name: "writer",
            evidence: [
              {
                kind: "receipt" as const,
                receiptId: captured.sha256,
                originalPayloadSha256: dependencyRecordHash(captured.result),
                selection: { textBlock: 0, record: ["frames", index] },
              },
            ],
          });
          await expect(
            tools.call("submit_dependency_assessments", {
              assessments: [
                {
                  id: "adjacent",
                  expectedRevision: 0,
                  use: { ...use, tags: [tag(2)] },
                },
              ],
            }),
          ).rejects.toThrow("tags[0].evidence[0]");
          return proposalJson({ ...use, tags: [tag(1)] });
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
              await tools.call("read_dependency_evidence", {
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
    if (index === 1)
      expect(report.findings[0]!.tags?.[0]?.evidence).toEqual([ref]);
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

test.each(["identical", "additional"] as const)(
  "final correction preserves distinct approved deployments and checks new uses (%s)",
  async (mode) => {
    await using f = await fixture({
      Dockerfile:
        'FROM scratch\nCOPY . /app\nWORKDIR /app\nCMD ["node", "app.js"]\n',
    });
    function deployment(
      workload: string,
      startLine = 2,
    ): Proposal["uses"][number] {
      return {
        ...f.use,
        place: { workload, deploymentBasis: "configured" },
        evidence: [
          ...f.use.evidence,
          {
            path: "Dockerfile",
            startLine: 2,
            endLine: 4,
            supports: ["context"],
          },
        ],
        runtimeContext: {
          launch: { command: "node app.js", basis: "configured" },
          evidence: [
            {
              kind: "source",
              path: "Dockerfile",
              commit: f.revision,
              startLine,
              endLine: 4,
            },
          ],
        },
      };
    }
    const submitted = ["first-job", "second-job"];
    const workload = (id: string) => (mode === "identical" ? "shared-job" : id);
    const reviewCounts = new Map<string, number>();
    let rounds = 0;
    const result = f.check(
      { vulnDescription: "Parser behavior" },
      {
        async runAgent(req) {
          const input = agentInput(req.prompt);
          if (!req.coordinator) {
            return JSON.stringify({
              decisions: input.claims.map((c: ReviewClaim) => {
                reviewCounts.set(c.id, (reviewCounts.get(c.id) ?? 0) + 1);
                return approval(c, "Checked source and workload.");
              }),
            });
          }
          rounds++;
          if (rounds === 1) {
            const { call } = await req.investigationTools!();
            await call("submit_dependency_assessments", {
              assessments: submitted.map((id) => ({
                id,
                expectedRevision: 0,
                use: deployment(workload(id)),
              })),
            });
            await call("query_dependency_claims", { wait: true });
          } else {
            expect(input.feedback.reason).toContain(
              "runtimeContext.evidence[0]",
            );
            expect(input.feedback.approvedAssessments.items).toMatchObject(
              submitted.map((id) => ({
                id: "assessment:" + id,
                workload: workload(id),
              })),
            );
            return proposalJson(
              deployment(mode === "identical" ? "shared-job" : "third-job"),
            );
          }
          return proposalJson(deployment("third-job", 1));
        },
      },
    );
    const report = await result;
    const uses = firstIssue(report).findings;
    expect(uses.map((u) => u.place.workload)).toEqual(
      mode === "additional"
        ? [...submitted, "third-job"]
        : submitted.map(workload),
    );
    expect(uses.slice(0, 2).map((u) => u.conclusionClaim?.id)).toEqual(
      submitted.map((id) => "assessment:" + id),
    );
    expect(rounds).toBe(2);
    for (const id of submitted)
      expect(reviewCounts.get("assessment:" + id)).toBe(1);
  },
);

test("a correction in a live review batch preserves its independent sibling approval", async () => {
  await using f = await fixture();
  const started = Promise.withResolvers<void>();
  const release = Promise.withResolvers<void>();
  const batches: number[] = [];
  const previous = new Map<string, string[]>();
  await f.check(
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
        await call("submit_dependency_claims", {
          claims: [submit("before"), submit("sibling")],
        });
        await started.promise;
        try {
          await call("submit_dependency_claims", {
            claims: [submit("before", 1)],
          });
        } finally {
          release.resolve();
        }
        const claims = (await call("query_dependency_claims", {
          wait: true,
        })) as (PremiseRef & { state: string })[];
        expect(claims.map((c) => [c.id, c.revision, c.state])).toEqual([
          ["premise:before", 2, "approved"],
          ["premise:sibling", 1, "approved"],
        ]);
        expect(batches).toEqual([2, 1]);

        await call("submit_dependency_claims", {
          claims: [
            { ...submit("derived"), dependencies: [reference(claims[0]!)] },
          ],
        });
        const derived = (await call("query_dependency_claims", {
          ids: ["premise:derived"],
          wait: true,
        })) as PremiseRef[];
        await call("submit_dependency_assessments", {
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

test.each(["approved", "rejected", "racing", "changed premise"] as const)(
  "an explicit disposition replacement preserves reviewed assessment identities (%s)",
  async (outcome) => {
    await using f = await fixture();
    const caller = { path: "app.js", line: 2 };
    const other = structuredClone(f.use);
    const otherCaller = { path: "secondary.js", line: 2 };
    other.location = "secondary";
    other.proof.sink!.callSite = otherCaller;
    other.proof.conditions[0]!.citations = [otherCaller];
    other.evidence[0]!.path = otherCaller.path;
    const disposition = {
      scope: f.use.scope,
      location: f.use.location,
      kind: "dismissed",
      reason:
        "The same caller and selected copy are reported by assessment:primary.",
      locations: outcome === "approved" ? [] : [caller],
      evidence: [
        { path: caller.path, startLine: 1, endLine: 2, supports: ["context"] },
      ],
      observations: [],
    };
    const target = "assessment:duplicate";
    const started = Promise.withResolvers<void>();
    const release = Promise.withResolvers<void>();
    let original!: PremiseRef, latest!: PremiseRef;
    let corrected: PremiseRef | undefined;
    let coverageRefs: PremiseRef[] = [];
    const reviewedReplacements: number[] = [];
    const checked = await f.check(
      { vulnDescription: "Parser issue" },
      {
        discover: async () => ({
          ...f.discovery,
          callers: [caller, otherCaller],
        }),
        async runAgent(req) {
          const packet = agentInput(req.prompt);
          if (!req.coordinator) {
            for (const c of packet.claims) {
              if (c.id === "coverage")
                coverageRefs = packet.approvedClaims.map(reference);
              if (c.id !== target || c.payload.kind !== "disposition") continue;
              if (c.revision === 2) {
                started.resolve();
                await release.promise;
              }
              expect(c.previousUse).toMatchObject({
                ...original,
                payload: { kind: "use", use: { proof: f.use.proof } },
                decision: { approved: true },
              });
              expect(c.payload.disposition.evidence[0]).toMatchObject({
                path: caller.path,
                commit: f.revision,
              });
              reviewedReplacements.push(c.revision);
            }
            return JSON.stringify({
              decisions: packet.claims.map((c: ReviewClaim) => ({
                ...approval(
                  c,
                  "Checked the caller, selected copy and cited source.",
                ),
                approved:
                  c.id !== target ||
                  c.payload.kind !== "disposition" ||
                  (c.revision === 2 &&
                    (outcome === "approved" || outcome === "racing")),
              })),
            });
          }
          if (packet.feedback) throw Error(packet.feedback.reason);
          const { call } = await req.investigationTools!();
          const submit = (assessments: unknown[]) =>
            call("submit_dependency_assessments", { assessments });
          const query = async (wait: boolean) => {
            const [claim] = (await call("query_dependency_claims", {
              ids: [target],
              wait,
            })) as (PremiseRef & { state: string; retainedUse?: PremiseRef })[];
            return claim!;
          };
          async function revisePremise(expectedRevision: number) {
            await call("submit_dependency_claims", {
              claims: [
                {
                  id: "lock",
                  expectedRevision,
                  scope: f.use.scope,
                  statement: expectedRevision
                    ? "The lock records version 1.0.0."
                    : "The checkout contains a lock.",
                  sources: [
                    { path: "package-lock.json", startLine: 1, endLine: 1 },
                  ],
                  dependencies: [],
                  receiptIds: [],
                },
              ],
            });
            const [premise] = (await call("query_dependency_claims", {
              ids: ["premise:lock"],
              wait: true,
            })) as PremiseRef[];
            return { ...f.use, premises: [reference(premise!)] };
          }
          const duplicate =
            outcome === "changed premise" ? await revisePremise(0) : f.use;
          await submit([
            { id: "primary", expectedRevision: 0, use: f.use },
            { id: "duplicate", expectedRevision: 0, use: duplicate },
            { id: "other", expectedRevision: 0, use: other },
          ]);
          const approved = await query(true);
          expect(approved.state).toBe("approved");
          original = reference(approved);
          const proposal = {
            id: "duplicate",
            expectedRevision: 1,
            replacesUse: original,
            disposition,
          };
          for (const replacement of [
            { hash: "0".repeat(64) },
            { id: "assessment:primary" },
          ])
            await expect(
              submit([
                { ...proposal, replacesUse: { ...original, ...replacement } },
              ]),
            ).rejects.toThrow();
          await submit([proposal]);
          try {
            await started.promise;
            const pending = await query(false);
            expect(pending).toMatchObject({
              id: target,
              revision: 2,
              state: "pending",
              retainedUse: original,
            });
            expect(pending.hash).not.toBe(original.hash);
            await expect(submit([proposal])).rejects.toThrow();
            if (outcome === "racing") {
              await submit([
                {
                  ...proposal,
                  expectedRevision: 2,
                  disposition: {
                    ...disposition,
                    reason: disposition.reason + " Recheck the binding.",
                  },
                },
              ]);
            }
          } finally {
            release.resolve();
          }
          const settled = await query(true);
          latest = reference(settled);
          expect(latest.revision).toBe(outcome === "racing" ? 3 : 2);
          if (outcome === "approved") {
            expect(settled.state).toBe("approved");
            expect(settled.retainedUse).toBeUndefined();
            expect(
              await submit([
                { ...proposal, expectedRevision: latest.revision },
              ]),
            ).toMatchObject([{ ...latest, state: "approved" }]);
          } else {
            expect(settled).toMatchObject({
              state: "rejected",
              retainedUse: original,
            });
            if (outcome === "changed premise") {
              const use = await revisePremise(1);
              expect((await query(false)).retainedUse).toBeUndefined();
              await submit([{ id: "duplicate", expectedRevision: 2, use }]);
              const repaired = await query(true);
              expect(repaired).toMatchObject({
                revision: 3,
                state: "approved",
              });
              corrected = reference(repaired);
            }
          }
          return proposalJson();
        },
      },
    );
    const report = firstIssue(checked);
    const accepted = outcome === "approved";
    const authoritative = accepted ? latest : (corrected ?? original);
    expect(reviewedReplacements).toEqual(outcome === "racing" ? [2, 3] : [2]);
    expect(coverageRefs.filter((c) => c.id === target)).toEqual([
      authoritative,
    ]);
    expect(
      report.claims?.filter((c) => c.id === target).map(reference),
    ).toEqual([authoritative]);
    expect(report.findings.map((u) => u.conclusionClaim?.id).sort()).toEqual(
      (accepted
        ? ["assessment:primary", "assessment:other"]
        : ["assessment:primary", "assessment:other", target]
      ).sort(),
    );
    expect(
      report.findings.find((u) => u.location === "secondary")?.proof?.sink
        ?.callSite,
    ).toEqual(otherCaller);
    expect(
      report.findings
        .filter((u) => u.conclusionClaim?.id === target)
        .map((u) => u.conclusionClaim),
    ).toEqual(accepted ? [] : [authoritative]);
    const replacement = report.dispositions?.filter(
      (d) => d.conclusionClaim?.id === target,
    );
    if (accepted) {
      expect(replacement).toMatchObject([
        {
          kind: "dismissed",
          conclusionClaim: latest,
          reason: disposition.reason,
        },
      ]);
    } else expect(replacement).toEqual([]);
  },
);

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
      discover: async () => ({
        ...f.discovery,
        callers: [caller, demo, other],
      }),
      async runAgent(req) {
        const packet = agentInput(req.prompt);
        const { call } = await req.investigationTools!();
        if (!req.coordinator)
          return JSON.stringify({
            decisions: packet.claims.map((c: ReviewClaim) => {
              if (c.id === "disposition:handoff") {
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
          call("submit_dependency_assessments", {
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
        ).rejects.toThrow("Unknown candidate");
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
        await call("submit_dependency_claims", {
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
        const [premise] = (await call("query_dependency_claims", {
          ids: ["premise:lock"],
          wait: true,
        })) as { id: string; revision: number; hash: string; state: string }[];
        expect(premise!.state).toBe("approved");
        const { id, revision, hash } = premise!;
        const candidate = { ...input, premises: [{ id, revision, hash }] };
        await submit("handoff", candidate);
        const [rejected] = (await call("query_dependency_claims", {
          ids: ["disposition:handoff"],
          wait: true,
        })) as { state: string; reason: string }[];
        expect(rejected).toMatchObject({ state: "rejected" });
        expect(rejected!.reason).toContain("candidate app.js:2");
        await call("submit_dependency_assessments", {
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
    (row) => row.conclusionClaim?.id === "disposition:handoff",
  )!;
  const dismissal = rows.find(
    (row) => row.conclusionClaim?.id === "disposition:test",
  )!;
  expect(gap).toMatchObject({
    kind: "unresolved",
    conclusionClaim: { revision: 2 },
    location: "worker",
    handoff,
    place,
    services: input.services,
    locations: [{ ...caller, candidateId: expect.any(String) }],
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
  expect(rows.filter((row) => !row.conclusionClaim)).toMatchObject([
    {
      kind: "unresolved",
      evidence: [{ path: other.path, startLine: other.line }],
    },
  ]);
  expect(result.findings).toEqual([]);
});

test("accounts for native graph candidate lines in their pinned package and preserves other candidate gaps", async () => {
  await using f = await fixture({
    "package.json": '{"dependencies":{"fixture-parser":"1.0.0"}}\n',
    "new.js": "factory();\n",
    "remaining.js": "flow();\n",
    "dirty.js": "old();\n",
    "nested/package.json": '{"name":"other"}\n',
    "nested/other.js": "call();\n",
  });
  await writeFile(join(f.path, "dirty.js"), "different();\n");
  const checked = await f.check(
    {
      vulnDescription: "Check parser call paths.",
      evidenceSources: [
        { server: "catalog", instructions: "Check deployments." },
      ],
    },
    {
      discover: async () => ({
        ...f.discovery,
        manifests: [
          {
            path: "package.json",
            project: ".",
            name: "project",
            requested: "1.0.0",
            line: 1,
          },
        ],
      }),
      async runAgent(req) {
        const packet = agentInput(req.prompt);
        if (!req.coordinator) return approvedReview(packet.claims);
        const trace = (relation: string, source: string) => ({
          relation,
          from: { kind: "file", name: source },
          evidence: [{ source, lines: [1] }],
        });
        const paths = (relation: string, source: string) => ({
          relation,
          source,
          line: 1,
        });
        const capture = (
          server: string,
          tool: string,
          data: Record<string, unknown>,
        ) => {
          const v = {
            server,
            tool,
            arguments: {},
            result: { structuredContent: data },
          };
          req.onEvidence!({ ...v, sha256: dependencyRecordHash(v) });
        };
        capture(investigationServer, "trace_codex_security_code", {
          trace: [
            trace("candidate_call", "new.js"),
            trace("candidate_flow", "remaining.js"),
            trace("candidate_call", "dirty.js"),
            trace("candidate_call", "nested/other.js"),
          ],
        });
        capture(investigationServer, "query_codex_security_graph", {
          paths: [
            paths("candidate_call", "new.js"),
            { ...paths("candidate_flow", "new.js"), line: 444 },
            paths("observed", "secondary.js"),
          ],
          evidence: [
            {
              ...paths("depends_on", "package.json"),
              to: { kind: "package", name: "fixture-parser" },
            },
          ],
        });
        capture("catalog", "query_codex_security_graph", {
          paths: [paths("candidate_call", "secondary.js")],
        });
        const { call } = await req.investigationTools!();
        const submit = (path: string) =>
          call("submit_dependency_assessments", {
            assessments: [
              {
                id: "reviewed",
                expectedRevision: 0,
                disposition: {
                  kind: "dismissed",
                  scope: "1.1",
                  reason: "This factory operation is unrelated.",
                  locations: [{ path, line: 1 }],
                  evidence: [
                    { path, startLine: 1, endLine: 1, supports: ["context"] },
                  ],
                  observations: [],
                },
              },
            ],
          });
        for (const path of ["nested/other.js", "dirty.js", "secondary.js"])
          await expect(submit(path)).rejects.toThrow("Unknown candidate");
        await submit("new.js");
        return proposalJson();
      },
    },
  );
  const coverage = firstIssue(checked).dispositions;
  expect(coverage.find((c) => c.conclusionClaim)).toMatchObject({
    kind: "dismissed",
    locations: [{ path: "new.js", line: 1 }],
  });
  expect(
    coverage
      .filter((c) => c.kind === "unresolved")
      .flatMap((c) => c.evidence.map((s) => s.path))
      .sort(),
  ).toEqual(["app.js", "package.json", "remaining.js"]);
});

test("summarizes external lookups without publishing argument values in the search scope", async () => {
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
  const result = await f.check(
    {
      vulnDescription: "Parser input.",
      evidenceSources: [
        { server: "inventory", instructions: "Look up deployed copies." },
        { server: "offline", instructions: "Look up release records." },
      ],
    },
    {
      async runAgent(req) {
        if (req.coordinator) {
          req.onEvidenceStartup!(
            "offline",
            "failed",
            false,
            "Connection refused",
          );
          const capture = createDependencyEvidenceCapture(
            { inventory: {} },
            req.onEvidenceFailure,
          );
          for (const { tool, reply } of inputs) {
            const evidence = capture({
              type: "item.completed",
              item: {
                type: "mcp_tool_call",
                status: "completed",
                server: "inventory",
                tool,
                arguments: args,
                result: reply,
              },
            });
            if (evidence) req.onEvidence!(evidence);
          }
          return proposalJson();
        }
        const packet = agentInput(req.prompt);
        return approvedReview(packet.claims);
      },
    },
  );
  const check = firstIssue(result);
  const offline = check.searches.find((row) => row.source === "offline")!;
  expect([offline.result, offline.completeness]).toEqual([
    "not_run",
    "unavailable",
  ]);
  expect(check.evidence.receipts[offline.evidenceReferences[0]!]).toMatchObject(
    {
      server: "offline",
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
