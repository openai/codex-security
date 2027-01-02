import "./upstream/test-compare-times.mjs";
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import {
  cp,
  mkdir,
  mkdtemp,
  readFile,
  rm,
  stat,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import { after, before, test } from "node:test";
import {
  commitFixture,
  evidenceHash,
  git,
  jsonFile,
  mixedFixture,
  reviewedCve,
  sha256,
  summaryFixtures,
} from "./fixtures.mjs";
import {
  approvedCitations,
  gradeEvidenceSource,
  gradeMixed,
  sourceReader,
} from "./grade.mjs";

function repositoryFixture(report, packageCheck = false) {
  const id = report.cve;
  return {
    schemaVersion: 4,
    subject: packageCheck
      ? { kind: "package", ecosystem: "npm", name: "linkify-it" }
      : { kind: "advisory", id },
    status: "complete",
    target: report.target,
    vulnerabilities: [
      {
        kind: "advisory",
        id,
        status: "complete",
        result: {
          verdict: report.verdict,
          reason: "Fixture evidence",
          questions: [],
          findingRefs: report.uses.map((_, index) => index),
          review: { status: "approved", reason: "Fixture review" },
        },
        analyses: [
          {
            analyzer: "repository",
            status: "complete",
            claims: report.claims,
            evidence: report.claimEvidence,
            coverage: {
              searches: report.searches ?? [],
              dispositions: [],
              assumptions: report.assumptions ?? [],
              limitations: [],
            },
          },
        ],
        findings: report.uses.map((use) => ({
          ...use,
          analyzer: "repository",
        })),
      },
    ],
  };
}

let root;
before(async () => {
  root = await mkdtemp(join(tmpdir(), "dependency-eval-test-"));
});
after(async () => {
  await rm(root, { recursive: true, force: true });
});

test("a failed investigation keeps its stdout diagnostic in the case directory", async () => {
  const cli = join(root, "failed-validate.mjs");
  const diagnostic = '{\n  "error": "fixture investigation stopped"\n}\n';
  await writeFile(
    cli,
    `if (process.argv[2] !== "validate") process.exit(2);
process.stdout.write(${JSON.stringify(diagnostic)});
process.exitCode = 7;\n`,
  );
  const out = join(root, "failed-run");
  const run = spawnSync(
    process.execPath,
    [
      join(import.meta.dirname, "run.mjs"),
      "live",
      "--case",
      "mixed-services",
      "--cli",
      cli,
      "--out",
      out,
    ],
    { encoding: "utf8" },
  );
  assert.ifError(run.error);
  assert.equal(run.status, 1, run.stderr);
  const summary = await readFile(join(out, "results.json"), "utf8");
  const [result] = JSON.parse(summary).results;
  assert.equal(result.status, "execution_error");
  assert.equal(result.exitCode, 7);
  const log = join(out, "mixed-services", "stdout.log");
  assert.equal(await readFile(log, "utf8"), diagnostic);
  if (process.platform !== "win32")
    assert.equal((await stat(log)).mode & 0o777, 0o600);
  assert.doesNotMatch(
    run.stdout + run.stderr + summary,
    /fixture investigation stopped/,
  );
});

test("the probe distinguishes fixed, affected, and unattributed stack frames", async () => {
  const { fixtures, outcomes } = await summaryFixtures(root);
  assert.deepEqual(
    outcomes.map(({ after }) => after),
    ["process exited", "healthy"],
  );
  const { positive, unbound, fixed } = fixtures;
  assert.equal(positive.target.sha, unbound.target.sha);
  assert.notEqual(positive.target.sha, fixed.target.sha);
  const repos = Object.values(fixtures).map((fixture) => fixture.repo);
  assert.equal(new Set(repos).size, repos.length);
  assert.deepEqual(positive.docs.sinks, unbound.docs.sinks);
  assert.deepEqual(positive.docs.sources, unbound.docs.sources);
  const full = structuredClone(positive.docs.stacks);
  const [sum, ...callers] = full.captures[0].stacks[0].frames;
  assert.equal(sum.name, "sum");
  assert.equal(sum.package.version, "0.2.0");
  assert.equal(fixed.observation.frames[0].package.version, "0.2.1");
  assert(callers.some((frame) => frame.name === "parseBatch"));
  delete sum.sourceRevision;
  assert.deepEqual(full, unbound.docs.stacks);
  delete sum.package;
  assert.deepEqual(full, fixtures["missing-version"].docs.stacks);
  assert.deepEqual(git(positive.repo, "ls-files").split("\n"), [
    "sample-summary/index.cjs",
    "sample-summary/package.json",
    "server.cjs",
  ]);
});

const ref = (id) => ({ id, revision: 1, hash: "a".repeat(64) });
const dependencyKey = ({ id, revision, hash }) =>
  "claim:" + JSON.stringify([id, revision, hash]);
const range = (commit, path, startLine, endLine = startLine) => ({
  commit,
  endLine,
  path,
  startLine,
});
const deciding = (ranges) =>
  ranges.map((source) => ({ kind: "source", ...source }));

function approve(report, reference, payload) {
  const sources = payload.use?.evidence ?? payload.sources;
  const dependencies = payload.use?.premises ?? payload.dependencies ?? [];
  const sourceIds = sources.map(evidenceHash);
  for (const [index, source] of sources.entries())
    report.claimEvidence.sources[sourceIds[index]] = source;
  report.claims.push({
    ...reference,
    state: "approved",
    payload: structuredClone(payload),
    dependencies,
    decision: {
      evidenceKeys: [...sourceIds, ...dependencies.map(dependencyKey)],
    },
    evidence: { sourceIds, receiptIds: [] },
  });
}

function assessed(...uses) {
  const report = {
    claimEvidence: { sources: {}, receipts: {} },
    claims: [],
    uses: [],
  };
  for (const use of uses) {
    const conclusionClaim = ref(use.location);
    approve(report, conclusionClaim, { kind: "use", use });
    report.uses.push({
      ...structuredClone(use),
      conclusionClaim,
      decidingEvidence: deciding(use.evidence),
    });
  }
  return report;
}

test("each service must cite its own installed version even when the wrong lock was approved", async () => {
  const fixture = await mixedFixture(root);
  const cite = (...args) => range(fixture.sha, ...args);
  const build = cite("Dockerfile", 4, 5);
  const notesLock = cite("notes/package-lock.json", 13);
  const reviewsLock = cite("reviews/package-lock.json", 13);
  const common = {
    component: "linkify-it",
    deployment: "configured",
    reason: "Version in selected build",
  };
  const notes = {
    ...common,
    location: "notes",
    version: "5.0.0",
    verdict: "potentially_exploitable",
    evidence: [
      notesLock,
      cite("compose.yaml", 5),
      build,
      cite("server.mjs", 3, 5),
      cite("server.mjs", 12),
    ],
  };
  const reviews = {
    ...common,
    location: "reviews",
    version: "5.0.2",
    verdict: "ruled_out",
    evidence: [reviewsLock, cite("compose.yaml", 10), build],
  };
  const buildReport = (rows, pkg = false) =>
    repositoryFixture(
      {
        cve: reviewedCve,
        verdict: "potentially_exploitable",
        target: { repository: basename(fixture.repo), sha: fixture.sha },
        ...assessed(...rows),
      },
      pkg,
    );
  const grade = (...rows) => gradeMixed(buildReport(rows), fixture);
  const wrongCheckout = buildReport([notes, reviews]);
  wrongCheckout.target.sha = "0".repeat(40);
  assert.throws(() => gradeMixed(wrongCheckout, fixture), /fixture checkout/u);
  const wrongAnalyzer = buildReport([notes, reviews]);
  wrongAnalyzer.vulnerabilities[0].findings[0].analyzer = "stacks";
  assert.throws(
    () => gradeMixed(wrongAnalyzer, fixture),
    /repository findings only/u,
  );
  const pkg = buildReport([reviews, notes], true);
  assert.deepEqual(gradeMixed(pkg, fixture, true).outcomes, [
    { service: "notes", version: "5.0.0", verdict: "potentially_exploitable" },
    { service: "reviews", version: "5.0.2", verdict: "ruled_out" },
  ]);
  const declared = cite("reviews/package-lock.json", 9);
  for (const wrong of [notesLock, declared]) {
    const evidence = [wrong, ...reviews.evidence.slice(1)];
    assert.throws(
      () => grade(notes, { ...reviews, evidence }),
      /installed version evidence for reviews/,
    );
  }
  assert.throws(
    () => grade({ ...notes, evidence: notes.evidence.slice(0, -1) }, reviews),
    /request reaches parser/,
  );
  const unbound = notes.evidence.toSpliced(-2, 1, cite("server.mjs", 4, 5));
  assert.throws(
    () => grade({ ...notes, evidence: unbound }, reviews),
    /multiline dependency import/,
  );
  assert.throws(
    () =>
      grade(
        { ...notes, evidence: [...notes.evidence, cite("../outside", 1)] },
        reviews,
      ),
    /fixture checkout/,
  );
});

const call = range("rev", "server", 4);
const lock = range("rev", "lockfile", 1);
const build = range("rev", "build", 2);
const verify = (report) =>
  approvedCitations(report, report.uses[0], (source) => source);

test("approved context can be displayed while only selected source decides the verdict", () => {
  const report = assessed({ location: "notes", evidence: [call, lock] });
  const use = report.uses[0];
  report.claims[0].decision.evidenceKeys = [evidenceHash(call)];
  assert.throws(() => verify(report), /source selected by the reviewer/);
  use.decidingEvidence = deciding([call]);
  assert.deepEqual(verify(report), [call]);
  use.evidence = [build, call];
  assert.throws(() => verify(report), /reported ranges match approved/);
});

test("displayed evidence must resolve to the exact approved claim and its original excerpts", () => {
  for (const [change, error] of [
    [(claim) => claim.revision++, /one exact claim revision/],
    [(claim) => delete claim.payload.use.evidence, /approved source evidence/],
    [
      (claim) => (claim.evidence.sourceIds = [evidenceHash(lock)]),
      /approved source reference/,
    ],
    [
      (claim, sources) => (sources[evidenceHash(call)] = lock),
      /original approved source/,
    ],
  ]) {
    const report = assessed({ location: "notes", evidence: [call] });
    change(report.claims[0], report.claimEvidence.sources);
    assert.throws(() => verify(report), error);
  }
});

test("a flattened report must display the exact transitive premises and their selected ranges", () => {
  const parent = ref("binding");
  const child = ref("version");
  const report = assessed({
    location: "notes",
    evidence: [call],
    premises: [parent],
  });
  approve(report, parent, {
    kind: "premise",
    sources: [build],
    dependencies: [child],
  });
  approve(report, child, { kind: "premise", sources: [lock] });
  const use = report.uses[0];
  const sources = [call, build, lock];
  use.decidingEvidence = deciding(sources);
  // Older projections only included the conclusion's own range in evidence.
  assert.deepEqual(new Set(verify(report)), new Set(sources));
  use.supportingClaims = [child, parent];
  use.evidence = [lock, call, build];
  assert.deepEqual(new Set(verify(report)), new Set(sources));
  for (const [change, error] of [
    [(view) => view.evidence.shift(), /reported ranges match/],
    [
      (view) => view.evidence.push(range("rev", "extra", 1)),
      /reported ranges match/,
    ],
    [
      (view) => view.supportingClaims.shift(),
      /every reviewer-selected premise/,
    ],
    [
      (view) => (view.supportingClaims[0] = { ...child, revision: 2 }),
      /every reviewer-selected premise/,
    ],
    [(_view, parent) => (parent.payload.dependencies = []), /approved payload/],
    [
      (_view, parent) => parent.decision.evidenceKeys.pop(),
      /every reviewer-selected premise/,
    ],
    [(_view, parent) => (parent.state = "rejected"), /approved premise/],
  ]) {
    const changed = structuredClone(report);
    change(changed.uses[0], changed.claims[1]);
    assert.throws(() => verify(changed), error);
  }
});

test("the evidence grader checks citations against the stdio server's original replies", async () => {
  const records = join(root, "records.json");
  const transcript = join(root, "calls.jsonl");
  await jsonFile(records, {
    notes: {
      release_record: "Build 1 ran in service notes.",
      request_record: "A guest reached service notes.",
    },
  });
  const queries = [
    {
      id: 1,
      method: "initialize",
      params: {
        protocolVersion: "2025-03-26",
        capabilities: {},
        clientInfo: { name: "test", version: "1" },
      },
    },
    { method: "notifications/initialized" },
    { id: 2, method: "tools/list" },
    ...["release_record", "request_record"].map((name, i) => ({
      id: i + 3,
      method: "tools/call",
      params: { name, arguments: { service: "notes" } },
    })),
  ];
  const cli = execFileSync(
    process.execPath,
    [
      join(import.meta.dirname, "fixtures", "evidence-server.mjs"),
      records,
      transcript,
    ],
    {
      input:
        queries
          .map((q) => JSON.stringify({ jsonrpc: "2.0", ...q }))
          .join("\n") + "\n",
      encoding: "utf8",
    },
  );
  const replies = cli
    .trim()
    .split("\n")
    .map((line) => JSON.parse(line).result);
  assert.deepEqual(
    replies[1].tools.map((t) => t.name),
    ["release_record", "request_record"],
  );
  const calls = (await readFile(transcript, "utf8"))
    .trim()
    .split("\n")
    .map((line) => JSON.parse(line));
  assert.deepEqual(
    calls.map((c) => c.result),
    replies.slice(2),
  );
  assert.match(calls[0].result.content[0].text, /Build 1 ran in service notes/);
  assert.match(
    calls[1].result.content[0].text,
    /A guest reached service notes/,
  );

  const report = assessed({
    location: "notes",
    evidence: [],
    observations: [],
  });
  const [use] = report.uses;
  const [claim] = report.claims;
  const server = "service_records";
  for (const call of calls) {
    const { tool } = call;
    const quote = call.result.content[0].text;
    const supports = [tool === "request_record" ? "access" : "running"];
    const result = { content: [{ text: quote, type: "text" }] };
    const receipt = { arguments: { service: "notes" }, result, server, tool };
    const key = evidenceHash(receipt);
    report.claimEvidence.receipts[key] = receipt;
    use.observations.push({
      server,
      tool,
      sha256: key,
      record: quote,
      supports,
    });
    use.decidingEvidence.push({
      kind: "receipt",
      receiptId: key,
      originalPayloadSha256: evidenceHash(result),
    });
    claim.decision.evidenceKeys.push(key);
    claim.evidence.receiptIds.push(key);
    claim.payload.use.observations.push({
      server,
      tool,
      sha256: key,
      quote,
      supports,
    });
  }
  const grade = () =>
    gradeEvidenceSource(report, use, { calls, withAccess: true });
  grade();
  const selected = claim.decision.evidenceKeys.pop();
  assert.throws(grade, /actual request_record/);
  claim.decision.evidenceKeys.push(selected);
  use.observations[1].sha256 = claim.evidence.receiptIds[0];
  assert.throws(
    grade,
    /runtime citations belong to the independently approved claim/,
  );
  use.observations[1].sha256 = selected;
  // The approved claim is still internally consistent, but now conflicts with the transcript.
  calls[1].result.content[0].text = "Different response";
  assert.throws(grade, /actual request_record/);
});

test("the optional suite grades a caller's actual route and config in the same assessed use", async () => {
  const { cases } = await import("./upstream/cases.mjs");
  const { gradeSnapshot, validateSnapshot } =
    await import("./upstream/grade.mjs");
  const scenario = cases.find((c) => c.id === "unmounted-route");
  const repo = await mkdtemp(join(root, "route-"));
  await mkdir(join(repo, "service"));
  for (const file of scenario.stage) {
    const destination = join(repo, file.destination);
    if (file.kind === "json") await jsonFile(destination, file.value);
    else
      await cp(join(import.meta.dirname, "upstream", file.source), destination);
  }
  const commit = commitFixture(repo);
  assert.deepEqual(validateSnapshot(scenario, repo, commit), {
    identityGroups: 2,
    decidingGroups: 3,
  });
  const caller = {
    component: "linkify-it",
    location: "inbox",
    version: null,
    verdict: "ruled_out",
    reason: "Route is unmounted",
    place: { revision: commit },
  };
  const guard = range(commit, "service/server.cjs", 11, 14);
  const config = range(commit, "service/deploy.json", 2);
  const searches = [
    {
      source: "Checkout trace graph",
      tool: "trace-code",
      scope: ["package=linkify-it", "paths=service"],
      startedAt: null,
      finishedAt: "2025-08-14T00:00:00Z",
      result: "matches",
      completeness: "partial",
      details: [],
      evidenceReferences: [],
    },
  ];
  const buildReport = (uses, audit = searches) =>
    repositoryFixture({
      ...assessed(...uses),
      cve: scenario.cve,
      verdict: uses[0].verdict,
      searches: audit,
      target: { repository: basename(repo), sha: commit },
    });
  const grade = (uses, audit) =>
    gradeSnapshot(buildReport(uses, audit), scenario, repo, commit);
  const complete = { ...caller, evidence: [guard, config] };
  assert.deepEqual(grade([complete]).errors, []);
  const routed = { ...scenario, route: "POST /inbox" };
  const missing = { ...complete, reason: "POST /inbox", evidence: [guard] };
  const wrongRoute = { ...complete, reason: "POST /other", location: "other" };
  const assess = (...uses) =>
    gradeSnapshot(buildReport(uses), routed, repo, commit);
  assert.equal(
    assess({ ...complete, location: "POST /inbox" }).callerCorrect,
    false,
  );
  assert.equal(
    assess({ ...missing, location: "POST /other" }).callerCorrect,
    false,
  );
  const tied = { ...wrongRoute, version: "9.9.9" };
  assert.equal(assess(missing).errors.length, assess(tied).errors.length);
  for (const result of [
    assess(missing, tied),
    assess(tied, missing),
    assess(wrongRoute, missing),
  ]) {
    assert.equal(result.pass, false);
    assert.equal(result.callerVerdictVersionCorrect, true);
  }
  assert.equal(
    assess(wrongRoute, { ...missing, version: "9.9.9" })
      .callerVerdictVersionCorrect,
    false,
  );
  // The best-supported finding can have a different verdict. Both accuracy
  // counts must be independent of which finding breaks a tie on evidence.
  const uncertain = {
    ...complete,
    location: "worker",
    reason: "POST /inbox",
    verdict: "unknown",
  };
  for (const uses of [
    [missing, uncertain],
    [uncertain, missing],
  ]) {
    const report = buildReport(uses);
    report.vulnerabilities[0].result.verdict = "ruled_out";
    const result = gradeSnapshot(report, routed, repo, commit);
    assert.equal(result.pass, false);
    assert.equal(result.callerVerdictVersionCorrect, true);
    assert.equal(result.verdictCorrect, true);
    report.vulnerabilities[0].result.verdict = "unknown";
    const wrong = gradeSnapshot(report, routed, repo, commit);
    assert.equal(wrong.callerVerdictVersionCorrect, false);
  }
  const hosted = buildReport([complete]);
  const issue = hosted.vulnerabilities[0];
  issue.result.review = { status: "not_reviewed" };
  delete issue.analyses[0].claims;
  delete issue.findings[0].conclusionClaim;
  const recorded = {};
  for (const ref of complete.evidence) {
    const bytes = await readFile(join(repo, ref.path));
    const source = {
      ...ref,
      blob: git(repo, "rev-parse", commit + ":" + ref.path),
      contentSha256: sha256(bytes),
      excerpt: bytes
        .toString("utf8")
        .split("\n")
        .slice(ref.startLine - 1, ref.endLine)
        .join("\n"),
    };
    recorded[evidenceHash(source)] = source;
  }
  issue.analyses[0].evidence.sources = recorded;
  const gradeHosted = () =>
    gradeSnapshot(hosted, scenario, repo, commit, { hosted: true });
  assert.equal(gradeHosted().pass, true);
  issue.analyses[0].coverage.limitations.push("Unchecked caller");
  assert.equal(gradeHosted().pass, false);
  issue.analyses[0].coverage.limitations.pop();
  const unknown = { ...complete, location: "worker", verdict: "unknown" };
  assert.equal(grade([complete, unknown]).pass, true);
  issue.findings.push({ ...issue.findings[0], ...unknown });
  issue.result.findingRefs.push(1);
  assert.equal(gradeHosted().verdictLabelCorrect, false);
  issue.findings.pop();
  issue.result.findingRefs.pop();
  assert.throws(
    () => gradeSnapshot(hosted, scenario, repo, commit),
    /final result review/u,
  );
  const [id, source] = Object.entries(recorded)[0];
  source.excerpt = "different contents";
  assert.throws(gradeHosted, /hosted source identity/u);
  delete recorded[id];
  recorded[evidenceHash(source)] = source;
  assert.throws(gradeHosted, /original source excerpt/u);
  const untraced = grade([complete], []);
  assert.equal(untraced.pass, false);
  assert.match(untraced.errors.join(" "), /checkout tracer outcome/);
  assert.equal(untraced.verdictLabelCorrect, true);
  const other = { ...complete, location: "worker" };
  assert.equal(grade([complete, other]).pass, true);
  const positive = { ...other, verdict: "potentially_exploitable" };
  assert.deepEqual(grade([complete, positive]).errors, [
    "final result contradicts findings or coverage",
  ]);
  const falseAlarm = grade([positive, complete]);
  assert.equal(falseAlarm.pass, false);
  assert.equal(falseAlarm.verdictLabelCorrect, false);
  assert.equal(falseAlarm.location, "inbox");
  assert.deepEqual(falseAlarm.errors, ["expected final result ruled_out"]);
  const undecided = buildReport([complete]);
  undecided.vulnerabilities[0].result.verdict = "unknown";
  assert.deepEqual(gradeSnapshot(undecided, scenario, repo, commit).errors, [
    "expected final result ruled_out",
  ]);
  const split = grade([
    { ...caller, evidence: [guard] },
    { ...caller, location: "other", evidence: [config] },
  ]);
  assert.equal(split.pass, false);
  assert.match(split.errors.join(" "), /citation missing/);
});

for (const [suite, count] of [
  ["thumbor", 4],
  ["zulip", 3],
]) {
  const { cases } = await import("./upstream/cases.mjs");
  const suiteCases = cases.filter((c) => c.suite === suite);
  test(`${suite} questions share one pinned application`, async () => {
    const { questions } = await import("./upstream/skill-questions.mjs");
    const { namesCaller } = await import("./upstream/grade.mjs");
    const first = suiteCases[0];
    assert.equal(new Set(suiteCases.map((c) => c.route)).size, count);
    for (const c of suiteCases) {
      assert.equal(c.repository, first.repository);
      assert.equal(c.revision, first.revision);
      assert.deepEqual(c.stage, first.stage);
      assert(questions.get(c.id).includes(c.route));
      assert(!JSON.stringify(c.stage).includes(c.route));
      const sibling = suiteCases.find((other) => other !== c);
      assert(namesCaller(c, c.route + ": get /srv/uploads", "handlers/image"));
      assert(!namesCaller(c, c.route + ":resize"));
      assert(
        !namesCaller(c, c.route + " but not " + sibling.route.split(" ")[1]),
      );
    }
  });

  test(
    `${suite} grades reject a sibling caller even on the same source and verdict`,
    {
      skip:
        !process.env.UPSTREAM_EVAL_CACHE &&
        "set UPSTREAM_EVAL_CACHE to the verified upstream cache",
    },
    async () => {
      const { runBaseline } = await import("./upstream/skill-baseline.mjs");
      const { materialize } = await import("./upstream/assets.mts");
      const repo = await materialize(
        process.env.UPSTREAM_EVAL_CACHE,
        join(root, suite),
        suiteCases[0],
      );
      const sha = commitFixture(repo);
      // Quote actual lines from the pinned source. A correct label alone must not
      // rescue an answer that traces the other request with that same label.
      const answers = new Map(
        suiteCases.map((c) => {
          const evidence = c.evidenceGroups.map(
            ([{ path, contains, line }]) => {
              const source = git(repo, "show", sha + ":" + path);
              const offset = source.indexOf(contains);
              assert.notEqual(offset, -1, path + ": " + contains);
              const startLine =
                line ?? source.slice(0, offset).split("\n").length;
              const endLine = startLine + contains.split("\n").length - 1;
              return {
                path,
                startLine,
                endLine,
                code: source
                  .split("\n")
                  .slice(startLine - 1, endLine)
                  .join("\n"),
              };
            },
          );
          return [
            c.id,
            {
              verdict:
                c.verdict === "potentially_exploitable"
                  ? "exploitable"
                  : c.verdict,
              dependency_version: c.version,
              reason: c.route,
              evidence,
            },
          ];
        }),
      );
      for (const c of suiteCases) {
        const own = answers.get(c.id);
        const sibling =
          suiteCases.find((s) => s.id !== c.id && s.verdict === c.verdict) ??
          suiteCases.find((s) => s.id !== c.id);
        const other = answers.get(sibling.id);
        const grade = async (answer) =>
          (await runBaseline(async () => ({ answer }), c, repo, sha)).grade;
        const valid = await grade(own);
        assert(valid.pass, valid.errors.join("\n"));
        assert((await grade({ ...own, reason: "**" + c.route + "**" })).pass);
        const ambiguous = {
          ...own,
          reason:
            c.route + " reaches the builder but " + other.reason + " does not",
          evidence: [...own.evidence, ...other.evidence],
        };
        assert.equal((await grade(ambiguous)).callerCorrect, false);
        const wrongCaller = await grade({ ...own, reason: other.reason });
        assert(!wrongCaller.pass && wrongCaller.verdictCorrect);
        assert(!wrongCaller.callerCorrect && wrongCaller.evidenceCorrect);
        assert(
          wrongCaller.errors.includes("Wrong or missing caller in conclusion"),
        );
        assert(!(await grade({ ...own, reason: c.route + ".bak" })).pass);
        const wrongPath = await grade({ ...own, evidence: other.evidence });
        assert(
          !wrongPath.pass &&
            wrongPath.verdictCorrect &&
            !wrongPath.evidenceCorrect,
        );
      }
    },
  );
}

test("the skill and standalone adapter use the same 30 blind questions and verify exact source lines", async () => {
  const { runAdapter } = await import("./upstream/adapter.mjs");
  const { runBaseline } = await import("./upstream/skill-baseline.mjs");
  const { questions } = await import("./upstream/skill-questions.mjs");
  const { cases } = await import("./upstream/cases.mjs");
  assert.equal(questions.size, 30);
  assert.deepEqual([...questions.keys()].sort(), cases.map((c) => c.id).sort());
  const repo = join(root, "skill-baseline");
  await mkdir(repo);
  await writeFile(join(repo, "source.js"), "export const version = '2';\n");
  const sha = commitFixture(repo);
  const scenario = {
    id: "address-backport",
    version: "2",
    verdict: "ruled_out",
    evidenceGroups: [
      [{ path: "source.js", contains: "version", completeFile: true }],
    ],
  };
  const fixture = {
    verdict: "ruled_out",
    dependency_version: "2",
    reason: "The fixed version is installed.",
    evidence: [
      {
        path: "source.js",
        startLine: 1,
        endLine: 1,
        code: "export const version = '2';",
      },
    ],
  };
  const adapter = join(root, "baseline-adapter.mjs");
  await writeFile(
    adapter,
    `import fs from "node:fs";
    if (!fs.readFileSync(0,"utf8").includes("CVE-2025-14874")) process.exit(2);
    if (!fs.existsSync("source.js")) process.exit(3);
    console.log(JSON.stringify(${JSON.stringify(fixture)}));`,
  );
  const { grade, usage } = await runBaseline(
    (cwd, prompt) => runAdapter([process.execPath, adapter], cwd, prompt),
    scenario,
    repo,
    sha,
  );
  assert.equal(grade.pass, true);
  assert.equal(usage, null);
  fixture.evidence[0].code = "inexact citation";
  const negative = await runBaseline(
    async () => ({ answer: fixture, usage: null }),
    scenario,
    repo,
    sha,
  );
  assert.equal(negative.grade.pass, false);
  assert.equal(negative.grade.evidenceCorrect, false);
  const missing = await runBaseline(
    async () => ({ answer: null, usage: null }),
    scenario,
    repo,
    sha,
  );
  assert.equal(missing.grade.pass, false);
  assert.equal(missing.grade.verdictCorrect, false);
  assert(missing.grade.errors.includes("Missing verified source citation"));
});

test("only a reviewer-selected Git receipt with an exact checkout excerpt counts as a citation", async () => {
  const repo = await mkdtemp(join(root, "receipt-"));
  const path = "workers.txt";
  const bytes = "first\r\nsecond\r\n";
  await writeFile(join(repo, path), bytes);
  const commit = commitFixture(repo);
  const blob = git(repo, "rev-parse", commit + ":" + path);
  const read = sourceReader(repo, commit);
  const returned = { sourceId: "a".repeat(64), startLine: 2, endLine: 2 };
  const requested = { ...returned };
  function grade(text, selected = true) {
    const receipt = {
      server: "dependency_investigation",
      tool: "read-source",
      arguments: requested,
      result: {
        structuredContent: {
          ...returned,
          request: { kind: "git", path, commit },
          git: { blob },
          sha256: sha256(bytes),
          text,
        },
      },
    };
    const receiptId = evidenceHash(receipt);
    const report = assessed({ location: "workers", evidence: [] });
    const [claim] = report.claims;
    const [use] = report.uses;
    report.claimEvidence.receipts[receiptId] = receipt;
    claim.evidence.receiptIds.push(receiptId);
    if (selected) {
      claim.decision.evidenceKeys.push(receiptId);
      use.decidingEvidence.push({
        kind: "receipt",
        receiptId,
        originalPayloadSha256: evidenceHash(receipt.result),
      });
    }
    return approvedCitations(report, use, read);
  }
  assert.deepEqual(grade("second\r\n"), [
    { path, startLine: 2, endLine: 2, excerpt: "second", totalLines: 2 },
  ]);
  assert.deepEqual(grade("second\r\n", false), []);
  assert.throws(() => grade("first\r\n"), /quoted source/);
  requested.sourceId = "b".repeat(64);
  assert.throws(() => grade("second\r\n"), /captured source request/);
});

test("a reviewer-selected row verifies its linked reply, origin, exact selection and displayed record", () => {
  const raw = {
    server: "catalog",
    tool: "read_mcp_resource",
    arguments: { server: "catalog", uri: "fixture:services" },
    result: {
      contents: [
        {
          uri: "fixture:services",
          text: '{"services":[{"name":"one"},{"name":"two"}]}',
        },
      ],
    },
    linkedFrom:
      "7777777777777777777777777777777777777777777777777777777777777777",
    originThreadId: "host",
    originCallId: "fixture-1",
    contentSha256: [
      "5575802f2adae1be43d65b482ee44f5568d35c0feecb3024f218076e2588ee4e",
    ],
  };
  const id = "92b85bb735e04dd12e34f0fbdceddaa012963470f37e0808e45c6cdc46c72313",
    originalPayloadSha256 =
      "9772b6fced00a9d09e0ceff9832e93e931553aab3af6dde1ed399ff6e1c92de8";
  const selection = { record: ["services", 1], textBlock: 0 };
  const origin = {
    arguments: raw.arguments,
    parentReceiptId: raw.linkedFrom,
    tool: raw.tool,
  };
  const key =
    "bf4589062f0ae6836d6b5749ce92c4b345960879710bbba9738105cd17522d4e";
  const shown = {
    kind: "receipt",
    receiptId: id,
    originalPayloadSha256,
    selection,
  };
  const chosen = {
    key,
    receiptId: id,
    originalPayloadSha256,
    server: "catalog",
    origin,
    selection,
    result: { name: "two" },
  };
  const selectedKey = "receipt:" + key;
  const report = assessed({ location: "sample", evidence: [] });
  const [use] = report.uses;
  const [claim] = report.claims;
  use.decidingEvidence = [shown];
  claim.decision.evidenceKeys = [selectedKey];
  claim.evidence.receiptIds = [selectedKey];
  report.claimEvidence.receipts = {
    [id]: { ...raw, sha256: id },
    [selectedKey]: chosen,
  };
  const check = () => verify(report);
  chosen.origin = { ...origin, parentReceiptId: "wrong" };
  assert.throws(check, /selected row origin/);
  chosen.origin = origin;
  assert.deepEqual(check(), []);
  chosen.result = { name: "one" };
  assert.throws(check, /selected value in original reply/);
  chosen.result = { name: "two" };
  use.decidingEvidence = [
    { ...shown, selection: { textBlock: 0, record: ["services", 0] } },
  ];
  assert.throws(check, /receipt selected by the reviewer/);
  use.decidingEvidence = [shown];
  report.claimEvidence.receipts[id].originCallId = "different";
  assert.throws(check, /receipt identity/);
});
