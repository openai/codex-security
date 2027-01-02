import { describe, expect, test } from "bun:test";
import { continuumObservations } from "../src/continuum-validation-evidence.js";
import { assessPluginFindings } from "../src/plugin-validation.js";
import type { ContinuumAwsLauncher } from "../src/continuum-validation-provider.js";
import {
  continuumTestRepository,
  provider,
  recorded,
  submittedFinding as finding,
  transport,
} from "./support/continuum-validation-fixtures.js";

const context = continuumTestRepository();
const validate = (fake = recorded) =>
  provider(transport(fake)).validate(finding, context);
const config = {
  provider: "continuum",
  continuum: { environment_id: recorded.environmentId },
};
function assessment(launcher: ContinuumAwsLauncher) {
  return (retry?: Parameters<typeof assessPluginFindings>[4]) =>
    assessPluginFindings(
      config,
      [finding],
      context,
      () => provider(launcher),
      retry,
    );
}
function addArtifact(
  fixture: typeof recorded,
  artifact: { artifactId: string; artifactType: string; createdAt: string },
) {
  const { artifactId, artifactType, createdAt } = artifact;
  fixture.artifacts[artifactId] = artifact;
  fixture.artifactLists[artifactType].items.push({ artifactId, createdAt });
}
function validation(fixture: typeof recorded) {
  return fixture.artifacts[proofId].body.validationEvidence;
}

function reachability(fixture: typeof recorded) {
  const signals = fixture.artifacts[scoreId].body.prevalidationSignals.signals;
  return signals.find(
    (s: { dimension: string }) => s.dimension === "LIKELIHOOD_ASSESSMENT",
  ).preconditions.reachableFromAttacker;
}

// The recorded issue has no finding-specific result. Supply independent
// synthetic AWS PerFindingResult data to exercise the positive path.
const step = {
  step: 1,
  claim: "PRIVATE_CLAIM: Evaluating supplied template text permits injection.",
  source: "src/templates.py:23",
};
const httpProof = {
  httpMethod: "POST",
  targetUrl: "https://example.invalid/PRIVATE_PATH",
  payload: "PRIVATE_PAYLOAD",
  responseStatus: 200,
  responseSnippet: "PRIVATE_RESPONSE",
  effect: "BEHAVIOR_CHANGED",
};

function withObservation(
  proof: Record<string, unknown> = {
    reasoningChain: [step],
    exploitArtifact: httpProof,
  },
) {
  const fixture = structuredClone(recorded);
  validation(fixture).perFindingResults = [
    {
      findingId: finding["findingId"],
      exploitable: "EXPLOITABLE",
      ...structuredClone(proof),
    },
  ];
  return fixture;
}

const proofId = recorded.artifactLists.VALIDATION_EVIDENCE.items[0].artifactId;
const scoreId = recorded.artifactLists.EVIDENCE.items[0].artifactId;

function scoringFixture() {
  const fake = withObservation();
  const proof = fake.artifacts[proofId];
  const score = fake.artifacts[scoreId];
  const signal = score.body.prevalidationSignals.signals[0];
  return {
    fake,
    issue: fake.issue,
    proof,
    score,
    signal,
    exploitability: signal.exploitability,
  };
}

test("a sparse score reads preconditions before impact and refuses an explicit null signal", async () => {
  const { fake, score, signal } = scoringFixture();
  const signals = [signal];
  score.body.prevalidationSignals.signals = signals;
  signals.length = 2;
  let measured = false;
  signal.preconditions = {
    get condition() {
      measured = true;
      return { basis: "CODE", value: true, reason: "condition" };
    },
  };
  Object.defineProperty(signal, "impactDimensions", {
    get: () => ({
      impact: { basis: "GRAPH", value: measured, reason: "impact" },
    }),
  });
  const launch = transport(fake);
  const validation = provider(async (operation, args, abort) => {
    if (operation === "get-code-issue-artifact" && args.at(-1) === scoreId)
      return score;
    return launch(operation, args, abort);
  });

  const result = await validation.validate(finding, context);
  expect(result.disposition).toBe("reportable");
  expect(result.record?.scoringArtifactId).toBe(scoreId);
  expect(result.record?.reasons).toEqual(
    expect.arrayContaining([
      { basis: "CODE", reason: "condition: true — condition" },
      { basis: "GRAPH", reason: "impact: true — impact" },
    ]),
  );

  signals[1] = null;
  const invalid = (await validation.validate(finding, context)).record;
  expect(invalid?.scoringPending).toBe(true);
  expect(invalid?.scoringArtifactId).toBeUndefined();
});

test("a folded duplicate follows the latest issue verdict with or without membership", async () => {
  const fake = structuredClone(recorded);
  const duplicate = fake.findings[finding.findingId];
  delete duplicate.createdIssueId;
  duplicate.status = "DISCARDED";
  duplicate.discardReason = "DUPLICATE_OF_OPEN_ISSUE";
  duplicate.duplicateOfIssueId = fake.issueId;

  const rerun = structuredClone(fake.artifacts[proofId]);
  rerun.artifactId = "rerun";
  rerun.createdAt = "2026-11-06T15:45:00Z";
  rerun.body.validationEvidence = {
    terminalStatus: "COMPLETED",
    exploitable: "UNCERTAIN",
    perFindingResults: [
      { findingId: "original", exploitable: "NOT_EXPLOITABLE" },
    ],
  };
  addArtifact(fake, rerun);
  for (const ids of [["original", finding.findingId], ["original"]]) {
    fake.issue.findingIds = ids;
    const result = await validate(fake);
    expect(result.disposition).toBe("deferred");
    expect(result.record).toMatchObject({
      validationArtifactId: "rerun",
      resultScope: "issue",
      verdict: "UNCERTAIN",
    });
  }
});

test.each(["member", "failed issue", "sibling"])(
  "tied member and %s validations are independent of list order",
  async (competitor) => {
    const { fake, proof } = scoringFixture();
    const other = structuredClone(proof);
    other.artifactId = "concurrent";
    const evidence = other.body.validationEvidence;
    if (competitor === "failed issue") {
      delete evidence.perFindingResults;
      evidence.terminalStatus = "FAILED";
    } else {
      evidence.perFindingResults[0].exploitable = "NOT_EXPLOITABLE";
      if (competitor === "sibling")
        evidence.perFindingResults[0].findingId = "sibling";
    }
    addArtifact(fake, other);
    const items = fake.artifactLists.VALIDATION_EVIDENCE.items;
    for (let i = 0; i < 2; i++) {
      items.reverse();
      const { record, disposition, unavailable } = await validate(fake);
      if (competitor === "sibling") {
        expect(record?.validationArtifactId).toBe(proofId);
        expect(disposition).toBe("reportable");
        continue;
      }
      expect(disposition).toBe("deferred");
      expect(record?.verdict).toBe("UNKNOWN");
      expect(record?.validationArtifactId).toBeUndefined();
      expect(record?.scoringArtifactId).toBeUndefined();
      expect(record?.freshness.evidenceCreatedAt).toBe(proof.createdAt);
      expect(record?.freshness.validatedAt).toBeUndefined();
      expect(unavailable).toContain(proofId);
      expect(unavailable).toContain(other.artifactId);
    }
  },
);

test.each([
  ["SUBMITTED", "historical"],
  ["VALIDATING", "sibling"],
])(
  "keeps polling a %s finding with only %s evidence",
  async (status, evidence) => {
    const { fake, proof } = scoringFixture();
    const first = structuredClone(fake);
    if (evidence === "historical") {
      first.artifacts[proofId].createdAt = "2026-11-06T15:19:00Z";
      first.artifactLists.VALIDATION_EVIDENCE.items[0].createdAt =
        first.artifacts[proofId].createdAt;
    } else {
      first.issue.findingIds.push("sibling");
      validation(first).perFindingResults[0].findingId = "sibling";
    }
    let polls = 0;
    const { record } = await provider(async (operation, args) => {
      if (operation === "get-code-finding") polls++;
      const response = await transport(polls < 2 ? first : fake)(
        operation,
        args,
      );
      if (operation === "get-code-finding" && polls === 1)
        response["status"] = status;
      return response;
    }).validate(finding, context);
    expect(polls).toBe(2);
    expect(record?.resultScope).toBe("finding");
    expect(record?.freshness.evidenceCreatedAt).toBe(proof.createdAt);
  },
);

describe("recorded shape, anonymised replay", () => {
  test("keeps the recorded singleton's verdict, GRAPH exposure and severity on the issue", async () => {
    const result = await validate();
    expect(result.report).toContain(
      "Issue reachable from attacker (basis GRAPH)",
    );
    expect(result.report).toContain("likelihood HIGH × impact HIGH");
    expect(result.report).toContain(
      "Deployment source identity is not compared",
    );
    expect(result.record).toMatchObject({
      verdict: "EXPLOITABLE",
      terminalStatus: "COMPLETED",
      severityBefore: "high",
      severityAfter: "high",
      providerSeverity: "critical",
      resultScope: "issue",
      issueFindingCount: 1,
      claimMatch: "unknown",
      reachableFromAttacker: true,
      freshness: { stale: false },
    });
    const url = `https://us-east-1.console.aws.amazon.com/continuum/environments/${recorded.environmentId}/code-vulnerabilities/issues/${recorded.issueId}?region=us-east-1`;
    expect(result.record?.issueUrl).toBe(url);
    expect(result.provenance.referenceUrl).toBe(url);
    expect(result.provenance.referenceId).toBe(recorded.issueId);
    expect(result.report).toContain(url);
    expect(result.record?.reasons).toContainEqual(
      expect.objectContaining({
        basis: "GRAPH",
        reason: expect.stringContaining("reachableFromAttacker: true"),
      }),
    );
    expect(result.record?.reasons).toContainEqual(
      expect.objectContaining({
        basis: "FINDING",
        reason: expect.stringContaining("configurationNeeded"),
      }),
    );
  });
});

describe("explicitly fake outcome variations", () => {
  test.each([
    ["NO_SOURCE_AVAILABLE", "UNCERTAIN", true],
    ["PARTIAL", "EXPLOITABLE", false],
    ["COMPLETED", "UNCERTAIN", false],
    ["COMPLETED", undefined, false],
  ] as const)(
    "keeps %s distinct from verdict %s and retains the finding's severity",
    async (terminalStatus, exploitable, failed) => {
      const fake = withObservation();
      validation(fake).terminalStatus = terminalStatus;
      validation(fake).exploitable = exploitable;
      validation(fake).perFindingResults[0].exploitable = exploitable;
      fake.issue.severity = "LOW";
      reachability(fake).value = false;
      const result = await validate(fake);
      expect(result.disposition).toBe("deferred");
      expect(result.record).toMatchObject({
        terminalStatus,
        verdict: exploitable ?? "UNKNOWN",
        severityAfter: "high",
      });
      expect(result.record?.freshness.validatedAt).toBeUndefined();
      expect(result.provenance.validatedAt).toBeUndefined();
      expect(Boolean(result.unavailable)).toBe(failed);
    },
  );

  test("returns a failed bundle immediately with its selected verdict even without scoring", async () => {
    const fake = withObservation();
    validation(fake).terminalStatus = "FAILED";
    validation(fake).exploitable = "UNCERTAIN";
    validation(fake).perFindingResults.unshift({
      findingId: "sibling",
      exploitable: "NOT_EXPLOITABLE",
    });
    fake.artifactLists.EVIDENCE.items = [];
    const result = await validate(fake);
    expect(result.unavailable).toContain("FAILED");
    expect(result.report).toContain(proofId);
    expect(result.report).toContain(fake.artifacts[proofId].createdAt);
    expect(result.record).toMatchObject({
      terminalStatus: "FAILED",
      verdict: "EXPLOITABLE",
      resultScope: "finding",
      severityAfter: "high",
      claimMatch: "unknown",
    });
    expect(result.record?.freshness.validatedAt).toBeUndefined();
  });

  test("does not synthesize a timestamp when the validation artifact omits it", async () => {
    const fake = structuredClone(recorded);
    delete fake.artifacts[proofId].createdAt;
    const result = await validate(fake);
    expect(result.record?.verdict).toBe("EXPLOITABLE");
    expect(result.provenance.validatedAt).toBeUndefined();
    expect(result.record?.freshness.validatedAt).toBeUndefined();
    expect(result.report).not.toContain("current at submission");
  });

  test("keeps issue exposure separate from finding severity", async () => {
    const fake = withObservation();
    fake.issue.severity = "LOW";
    Object.assign(reachability(fake), {
      value: false,
      basis: "GRAPH",
      reason: "NOT_EXPOSED: the observed deployment has no public ingress.",
    });
    const result = await validate(fake);
    expect(result.record).toMatchObject({
      resultScope: "finding",
      providerSeverity: "low",
      severityAfter: "high",
    });
    expect(result.report).toContain(
      "not reachable from attacker (basis GRAPH)",
    );
    expect(result.report).not.toContain("lower priority");
    expect(finding.severity.level).toBe("high");
  });

  test("issue ARN scoring preserves a future reachability basis and excludes raw proof", async () => {
    const { fake, score } = scoringFixture();
    const raw = {
      code: { proofCode: [{ content: "PRIVATE_CODE" }] },
      output: "PRIVATE_CONSOLE",
      payload: "PRIVATE_PAYLOAD",
    };
    validation(fake).executedProof = raw;
    validation(fake).perFindingResults[0].executedProof = raw;
    reachability(fake).basis = "FUTURE_SOURCE";
    reachability(fake).reason = "The finding describes a public route.";
    for (const signal of score.body.prevalidationSignals.signals)
      signal.subjectRef = fake.issue.issueArn;
    const res = await validate(fake);
    expect(res.record).toMatchObject({
      resultScope: "finding",
      validationArtifactId: proofId,
      scoringArtifactId: scoreId,
      freshness: { scoredAt: score.createdAt },
    });
    expect(res.report).toContain(
      "Issue reachable from attacker (basis FUTURE_SOURCE)",
    );
    expect(res.record?.reasons).toContainEqual({
      basis: "FUTURE_SOURCE",
      reason:
        "reachableFromAttacker: true — The finding describes a public route.",
    });
    expect(JSON.stringify(res)).not.toContain("PRIVATE_");
  });

  test.each([
    {
      name: "conflicting members",
      results: [
        { findingId: finding.findingId, exploitable: "NOT_EXPLOITABLE" },
        { findingId: finding.findingId, exploitable: "UNCERTAIN" },
      ],
    },
    { name: "missing verdict", results: [{ findingId: finding.findingId }] },
    {
      name: "sibling only",
      results: [{ findingId: "sibling", exploitable: "NOT_EXPLOITABLE" }],
    },
  ])("uses the issue verdict for $name", async ({ results }) => {
    const fake = structuredClone(recorded);
    Object.assign(validation(fake), {
      perFindingResults: results,
      reasoningChain: [step],
      exploitArtifact: httpProof,
    });
    const result = await validate(fake);
    expect(result.record).toMatchObject({
      verdict: "EXPLOITABLE",
      resultScope: "issue",
      claimMatch: "unknown",
      severityAfter: "high",
    });
    expect(JSON.stringify(result)).not.toContain("PRIVATE_");
  });

  test("reports issue scoring for a conclusive legacy verdict without run status", async () => {
    const fake = withObservation();
    delete validation(fake).terminalStatus;
    delete reachability(fake).value;
    const result = await validate(fake);
    expect(result.disposition).toBe("reportable");
    expect(result.record?.scoringArtifactId).toBe(scoreId);
    expect(result.record?.terminalStatus).toBeUndefined();
    expect(result.record?.reachableFromAttacker).toBeUndefined();
    expect(result.report).toContain(
      "No issue reachability signal was returned.",
    );
  });

  test("selects proof and score by microsecond instant across offsets and missing times", async () => {
    const { fake, proof, score } = scoringFixture();
    for (const [artifact, createdAt] of [
      [proof, "2026-11-06T16:40:18.536989+01:00"],
      [score, "2026-11-06T10:42:53.583051-05:00"],
    ]) {
      addArtifact(fake, {
        ...structuredClone(artifact),
        artifactId: "older" + artifact.artifactId,
        createdAt,
      });
      addArtifact(fake, {
        ...artifact,
        artifactId: "undated" + artifact.artifactId,
        createdAt: "invalid",
      });
      fake.artifactLists[artifact.artifactType].items.reverse();
    }
    const older = fake.artifacts["older" + proofId];
    older.body.validationEvidence.perFindingResults[0].exploitable =
      "NOT_EXPLOITABLE";
    const assertLatest = async () => {
      const result = await validate(fake);
      expect(result.disposition).toBe("reportable");
      expect(result.record).toMatchObject({
        validationArtifactId: proofId,
        scoringArtifactId: scoreId,
        verdict: "EXPLOITABLE",
        freshness: { evidenceCreatedAt: "2026-11-06T15:40:18.536990+00:00" },
      });
    };
    await assertLatest();
    // The newest summary can lack a usable date while an older one still has it.
    const lists = [proof, score].map(
      ({ artifactType }) => fake.artifactLists[artifactType].items,
    );
    for (const item of lists.flat()) {
      if (item.artifactId === proofId || item.artifactId === scoreId)
        item.createdAt = "invalid";
    }
    await assertLatest();
    for (const items of lists) {
      for (const item of items.reverse()) delete item.createdAt;
    }
    await assertLatest();
  });

  test.each([true, false])(
    "checks whether a concurrent issue score is also linked (%s)",
    async (linked) => {
      const { fake, score } = scoringFixture();
      const concurrent = {
        ...structuredClone(score),
        artifactId: "concurrent",
      };
      if (!linked)
        concurrent.body.prevalidationSignals.signals[0].exploitability.sourceValidationArtifactId =
          "other";
      addArtifact(fake, concurrent);
      const { record } = await validate(fake);
      expect(record?.verdict).toBe("EXPLOITABLE");
      expect(record?.scoringArtifactId).toBe(linked ? undefined : scoreId);
      expect(record?.freshness.scoredAt).toBe(score.createdAt);
      expect(record?.scoringPending).toBe(linked ? true : undefined);
      expect(record?.reachableFromAttacker).toBe(linked ? undefined : true);
    },
  );

  test("uses the newest linked evidence while retaining severity if a newer issue score is unrelated", async () => {
    const { fake, score } = scoringFixture();
    addArtifact(fake, {
      ...structuredClone(score),
      artifactId: "unrelated",
      createdAt: fake.issue.updatedAt,
    });
    fake.artifacts.unrelated.body.prevalidationSignals.signals[0].exploitability.sourceValidationArtifactId =
      "other-proof";
    for (const signal of score.body.prevalidationSignals.signals)
      delete signal.computed;
    fake.issue.severityReasoning = "UNRELATED_FACTORS";
    const result = await validate(fake);
    expect(result.record).toMatchObject({
      scoringArtifactId: scoreId,
      severityAfter: "high",
      providerSeverity: "critical",
      reachableFromAttacker: true,
    });
    expect(JSON.stringify(result)).not.toContain("UNRELATED_FACTORS");
  });

  test.each([
    ["proof", "createdAt", "2026-11-01T00:00:00Z"],
    ["proof", "createdAt", "invalid"],
    ["score", "createdAt", undefined],
    ["score", "createdAt", "2026-11-06T16:40:18.536989+01:00"],
    ["issue", "updatedAt", "2026-11-06T10:42:53.583051-05:00"],
    ["exploitability", "sourceValidationArtifactId", "other-proof"],
    ["exploitability", "verdict", "NOT_EXPLOITABLE"],
    ["signal", "subjectRef", undefined],
    [
      "signal",
      "subjectRef",
      recorded.issue.issueArn.replace(
        recorded.environmentId,
        "other-environment",
      ),
    ],
  ] as const)(
    "rejects scoring when %s.%s is %s",
    async (record, field, value) => {
      const fixture = scoringFixture();
      fixture[record][field] = value;
      reachability(fixture.fake).reason = "PRIVATE_PRECONDITION";
      fixture.issue.severityReasoning = "PRIVATE_FACTORS";
      const result = await validate(fixture.fake);
      expect(result.record?.scoringArtifactId).toBeUndefined();
      expect(result.record?.reachableFromAttacker).toBeUndefined();
      expect(JSON.stringify(result)).not.toMatch(
        /PRIVATE_PRECONDITION|PRIVATE_FACTORS|likelihood HIGH × impact HIGH/,
      );
    },
  );

  test("unknown exposure is not inferred from a NOT_EXPOSED phrase", async () => {
    const fake = structuredClone(recorded);
    Object.assign(reachability(fake), {
      value: "UNKNOWN",
      basis: "INFERRED",
      reason:
        "NOT_EXPOSED cannot be established because the deployment graph is unavailable.",
    });
    const result = await validate(fake);
    expect(result.report).toContain("exposure unknown (basis INFERRED)");
    expect(result.report).not.toContain("lower priority");
  });

  test("distinguishes a member verdict from the issue verdict referenced by the scorer", async () => {
    const fake = withObservation({
      exploitable: "NOT_EXPLOITABLE",
      exploitArtifact: { ...httpProof, effect: "NO_EFFECT" },
      reasoningChain: [
        step,
        { ...step, step: 2, claim: "PRIVATE_SECOND_CLAIM" },
      ],
    });
    fake.issue.findingIds.push("sibling");
    validation(fake).perFindingResults.unshift({
      findingId: "sibling",
      exploitable: "EXPLOITABLE",
    });
    const member = fake.findings[finding.findingId];
    member.duplicateOfIssueId = recorded.issueId;
    member.createdIssueId = "previous";
    const result = await validate(fake);
    expect(result.record?.verdict).toBe("NOT_EXPLOITABLE");
    expect(result.record?.resultScope).toBe("finding");
    expect(result.record?.claimMatch).toBe("unknown");
    expect(result.record?.issueVerdict).toBe("EXPLOITABLE");
    expect(result.record?.scoringArtifactId).toBe(scoreId);
    expect(result.report).toContain("finding verdict: NOT_EXPLOITABLE");
    expect(result.report).toContain("issue verdict: EXPLOITABLE");
    expect(result.record?.severityAfter).toBe("high");
    expect(result.record?.reachableFromAttacker).toBe(true);
    expect(JSON.stringify(result)).not.toContain("PRIVATE_");
    expect(result.record).not.toHaveProperty("proofObservation");
  });

  test("labels scoring that predates joining a shared issue", async () => {
    const fake = structuredClone(recorded);
    fake.issue.findingIds.push("sibling");
    const result = await provider(transport(fake), {
      now: () => new Date("2026-11-07"),
      delay: async () => {
        throw Error("Unexpected delay");
      },
    }).validate(finding, context);
    expect(result.record).toMatchObject({
      verdict: "EXPLOITABLE",
      resultScope: "issue",
      joinedValidatedIssue: true,
      freshness: { stale: true },
    });
    expect(result.report).toContain(
      "joined an issue Continuum had already validated",
    );
    expect(result.report).toContain("proof predates this submission");
  });
  test("a shared issue waits only until evidence is available", async () => {
    const fake = structuredClone(recorded);
    fake.issue.findingIds.push("sibling");
    const aws = transport(fake);
    let polls = 0;
    const result = await provider(async (op, args) => {
      if (op === "get-code-finding") polls++;
      if (op === "list-code-issue-artifacts" && polls === 1)
        return { items: [] };
      return aws(op, args);
    }).validate(finding, context);
    expect(polls).toBe(2);
    expect(result.record).toMatchObject({
      verdict: "EXPLOITABLE",
      resultScope: "issue",
      issueFindingCount: 2,
      joinedValidatedIssue: false,
      severityAfter: "high",
      providerSeverity: "critical",
    });
    expect(result.report).toContain("issue-level result");
  });
  test.each(["EVIDENCE", scoreId])(
    "keeps the validated verdict and stops polling when reading %s fails",
    async (target) => {
      const launch = transport(withObservation());
      const diagnostic = "AccessDeniedException\nSynthetic score read failure";
      let polls = 0;
      const result = await provider(async (op, args) => {
        if (op === "get-code-finding") polls++;
        if (args.at(-1) === target) throw new Error(diagnostic);
        return launch(op, args);
      }).validate(finding, context);
      expect(result.unavailable).toContain(diagnostic);
      expect(polls).toBe(1);
      expect(result.report).toContain(diagnostic);
      expect(result.record).toMatchObject({
        verdict: "EXPLOITABLE",
        resultScope: "finding",
        terminalStatus: "COMPLETED",
        validationArtifactId: proofId,
        issueId: recorded.issueId,
        scoringPending: true,
        disposition: "deferred",
        unavailable: result.unavailable,
      });
      expect(result.record?.scoringArtifactId).toBeUndefined();
    },
  );

  test.each([
    "between polls",
    "first score",
    "score error",
    "same issue",
    "changed issue",
    "invalid issue",
  ])(
    "a deadline retains the pending verdict only for its issue (%s)",
    async (stage) => {
      let milliseconds = 0;
      const launch = transport();
      const p = provider(
        async (op, args, signal) => {
          if (
            op === "list-code-issue-artifacts" &&
            args.at(-1) === "EVIDENCE"
          ) {
            if (stage === "score error") {
              milliseconds = 60_000;
              throw new Error("Synthetic scoring access denied");
            }
            if (stage !== "first score") return { items: [] };
            milliseconds = 60_000;
          }
          const response = await launch(op, args, signal);
          if (
            op === "get-code-finding" &&
            milliseconds &&
            stage !== "between polls"
          ) {
            if (stage === "changed issue")
              response["mergedIntoIssueId"] = "new";
            if (stage === "invalid issue")
              response["mergedIntoIssueId"] = " " + recorded.issueId;
            milliseconds = 60_000;
          }
          return response;
        },
        {
          now: () => new Date(milliseconds),
          delay: async (ms) => {
            milliseconds += ms;
          },
        },
      );
      const result = await p.validate(finding, context);
      if (stage === "changed issue" || stage === "invalid issue") {
        expect(continuumObservations.get(result.record!)?.issueChanged).toBe(
          true,
        );
        expect(result.record?.verdict).toBe("UNAVAILABLE");
        if (stage === "changed issue")
          expect(result.record?.issueId).toBe("new");
        else {
          expect(result.record?.issueId).toBeUndefined();
          expect(result.record?.issueUnlinked).toBe(true);
        }
        return;
      }
      expect(
        continuumObservations.get(result.record!)?.issueChanged,
      ).toBeUndefined();
      expect(result.unavailable).toContain("timed out");
      if (stage === "score error")
        expect(result.unavailable).toContain("Synthetic scoring access denied");
      expect(result.record).toMatchObject({
        issueId: recorded.issueId,
        verdict: "EXPLOITABLE",
        terminalStatus: "COMPLETED",
        validationArtifactId: proofId,
        scoringPending: true,
        disposition: "deferred",
      });
      expect(result.record?.scoringArtifactId).toBeUndefined();
      expect(result.report).toContain("Retry");
    },
  );
});

test("a sibling's disputed score cannot mask an older individual verdict on retry", async () => {
  const { fake, proof, score } = scoringFixture();
  fake.issue.findingIds.push("sibling");
  const sibling = structuredClone(proof);
  sibling.artifactId = "siblingproof";
  sibling.createdAt = "2026-11-06T15:41:00Z";
  sibling.body.validationEvidence.perFindingResults[0].findingId = "sibling";
  fake.artifacts[sibling.artifactId] = sibling;
  fake.artifactLists.VALIDATION_EVIDENCE.items = [sibling];
  for (const artifactId of ["siblingscore1", "siblingscore2"]) {
    const tied = { ...structuredClone(score), artifactId };
    tied.body.prevalidationSignals.signals[0].exploitability.sourceValidationArtifactId =
      sibling.artifactId;
    addArtifact(fake, tied);
  }
  const assess = assessment(transport(fake));
  const first = await assess();
  expect(first.records.items[0]).toMatchObject({
    resultScope: "issue",
    scoringPending: true,
    freshness: { scoredAt: score.createdAt },
  });

  proof.body.validationEvidence.perFindingResults[0].exploitable =
    "NOT_EXPLOITABLE";
  fake.artifactLists.VALIDATION_EVIDENCE.items.push(proof);
  // A pre-upgrade cache lacks the marker. The live poll still sees the same sibling proof.
  const retry = JSON.parse(JSON.stringify(first.retry));
  delete retry[0].siblingOnly;
  const next = await assess(retry);
  expect(JSON.stringify(next.records)).not.toContain(sibling.artifactId);
  expect(next.records.items[0]).toMatchObject({
    resultScope: "finding",
    verdict: "NOT_EXPLOITABLE",
    scoringArtifactId: scoreId,
  });
  expect(next.retry).toBeNull();
});

test.each(["finding", "issue", "direct merge"])(
  "retries after a link change (%s) show observed issue IDs without restoring the verdict",
  async (side) => {
    const launch = transport();
    let stage: "linked" | "detached" | "offline" | "relink" | "merged" =
      "linked";
    const assess = assessment(async (op, args) => {
      if (op === "list-code-issue-artifacts" && args.at(-1) === "EVIDENCE")
        return { items: [] };
      if (op === "get-code-" + side && stage === "offline")
        throw Error("Offline");
      if (
        stage === "relink" &&
        op === "get-code-issue" &&
        args.at(-1) === "new"
      )
        throw Error("Issue read failed");
      const response = await launch(op, args);
      if (op === "get-code-issue" && stage === "detached" && side === "issue")
        response["findingIds"] = ["sibling"];
      if (
        op === "get-code-finding" &&
        stage === "detached" &&
        side === "finding"
      ) {
        delete response["createdIssueId"];
        delete response["duplicateOfIssueId"];
        delete response["mergedIntoIssueId"];
      }
      if (stage === "relink" || stage === "merged") {
        if (op === "get-code-finding") response["mergedIntoIssueId"] = "new";
        if (op === "get-code-issue") {
          response["issueId"] = "new";
          response["issueArn"] = recorded.issue.issueArn.replace(
            recorded.issueId,
            "new",
          );
        }
      }
      return response;
    });
    let result = await assess();
    const first = result.records.items[0]!;
    expect(first).toMatchObject({
      issueId: recorded.issueId,
      verdict: "EXPLOITABLE",
      scoringPending: true,
    });
    const steps =
      side === "direct merge"
        ? (["relink"] as const)
        : (["detached", "offline", "relink"] as const);
    for (const next of steps) {
      stage = next;
      result = await assess(result.retry!);
      const item = result.records.items[0]!;
      expect(item).toMatchObject({
        findingArn: first.findingArn,
        verdict: "UNAVAILABLE",
      });
      expect(item.issueUnlinked).toBe(
        side === "direct merge" ? undefined : true,
      );
      if (next === "relink") expect(item.unavailable).toBe("Issue read failed");
      const id =
        next === "relink"
          ? "new"
          : side === "issue"
            ? first.issueId
            : undefined;
      expect(item.issueId).toBe(id);
      if (id) {
        expect(item.issueArn).toBe(
          recorded.issue.issueArn.replace(recorded.issueId, id),
        );
        expect(result.summary).toContain(id);
      } else expect(item.issueArn).toBeUndefined();
      expect(item.validationArtifactId).toBeUndefined();
      expect(item.providerSeverity).toBeUndefined();
      expect(result.summary).not.toContain("EXPLOITABLE");
    }
    stage = "merged";
    result = await assess(result.retry!);
    expect(result.records.items[0]?.issueId).toBe("new");
    expect(result.records.items[0]?.issueUnlinked).toBeUndefined();
  },
);

test.each(["EVIDENCE", "VALIDATION_EVIDENCE"])(
  "rejects %s returned for another requested ID",
  async (kind) => {
    const fake = withObservation();
    fake.artifacts[fake.artifactLists[kind].items[0].artifactId].artifactId =
      "other";
    const result = await validate(fake);
    expect(result.record?.verdict).toBe("UNAVAILABLE");
    expect(result.unavailable).toContain("different artifact");
  },
);

test("refuses evidence from an issue in a different environment", async () => {
  const fake = withObservation();
  fake.issue.issueArn = recorded.issue.issueArn.replace(
    recorded.environmentId,
    "foreign",
  );
  const result = await validate(fake);
  expect(result.unavailable).toContain("different issue");
  expect(result.record?.verdict).toBe("UNAVAILABLE");
});
test.each(["FAILED", "PARTIAL", "COMPLETED"])(
  "a newer %s issue run supersedes an earlier finding verdict",
  async (terminalStatus) => {
    const fake = withObservation();
    const newer = {
      ...fake.artifacts[proofId],
      artifactId: "failednewer",
      createdAt: "2026-11-06T20:00:00Z",
      body: {
        validationEvidence: {
          terminalStatus,
          exploitable: "UNCERTAIN",
        },
      },
    };
    addArtifact(fake, newer);
    fake.issue.updatedAt = "2026-11-06T20:01:00Z";
    fake.issue.severity = "LOW";
    const { record } = await validate(fake);
    expect(record?.severityAfter).toBe("high");
    expect(record?.terminalStatus).toBe(terminalStatus);
    expect(record?.disposition).toBe("deferred");
    expect(record?.resultScope).toBe("issue");
    expect(record?.validationArtifactId).toBe(newer.artifactId);
    expect(record?.scoringArtifactId).toBeUndefined();
  },
);

test("remembers lost membership while waiting for a linked score", async () => {
  const ready = withObservation();
  const waiting = scoringFixture();
  waiting.exploitability.sourceValidationArtifactId = "olderproof";
  waiting.score.artifactId = "olderscore";
  waiting.fake.artifacts["olderscore"] = waiting.score;
  waiting.fake.artifactLists.EVIDENCE.items[0].artifactId = "olderscore";
  let polls = 0;
  const result = await provider(async (operation, args) => {
    if (operation === "get-code-finding") polls++;
    const response = await transport(polls < 2 ? waiting.fake : ready)(
      operation,
      args,
    );
    if (operation === "get-code-issue" && polls === 2)
      response["findingIds"] = ["sibling"];
    return response;
  }).validate(finding, context);
  expect(polls).toBe(3);
  expect(continuumObservations.get(result.record!)?.issueChanged).toBe(true);
  expect(result.record?.scoringArtifactId).toBe(scoreId);
  expect(JSON.stringify(result)).not.toContain("issueChanged");
});
