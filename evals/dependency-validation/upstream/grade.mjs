import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import {
  approvedCitations,
  hostedCitations,
  assertCheckout,
  repositoryReport,
  sourceReader,
} from "../grade.mjs";
import { cases } from "./cases.mjs";
import { checkoutPlacesV2 } from "./checkout-places-v2.mjs";

// Pin a line when the same expression appears in several unrelated functions.
function matchesExcerpt(anchor, excerpt, startLine) {
  if (anchor.line !== undefined) {
    return excerpt
      .split("\n")
      [anchor.line - startLine]?.includes(anchor.contains);
  }
  return !anchor.contains || excerpt.includes(anchor.contains);
}

// Each group needs one of its alternatives. A required absence across an entire
// file may be covered by multiple verified ranges belonging to the same use.
export function supported(anchor, citations) {
  const ranges = citations.filter((c) => c.path === anchor.path);
  if (!ranges.some((c) => matchesExcerpt(anchor, c.excerpt, c.startLine)))
    return false;
  if (!anchor.completeFile) return true;
  let last = 0;
  for (const row of ranges.sort((a, b) => a.startLine - b.startLine)) {
    if (row.startLine > last + 1) return false;
    last = Math.max(last, row.endLine);
  }
  return last === ranges[0].totalLines;
}

// Different requests can have the same checkout, version, and verdict. Match the
// investigator's conclusion, never the caller scope copied into the report.
export function namesCaller(scenario, reason, location) {
  if (!scenario.route) return true;
  const siblings = cases
    .filter(
      (c) =>
        c.suite === scenario.suite && c.route && c.route !== scenario.route,
    )
    .map((c) => c.route.split(" ")[1]);
  let found = false;
  for (const statement of [reason, location]) {
    if (typeof statement !== "string") continue;
    const text = statement.replaceAll("`", "").replaceAll("**", "");
    for (const [, method, token] of text.matchAll(
      /(?:\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|TRACE|CONNECT)\s+|(?<![\w/]))(\/[^\s()"'\]]*)/gu,
    )) {
      const path = token.replace(/[.,;:]$/u, "");
      // A contrast can omit the repeated verb: "POST /a but not /b".
      if (siblings.includes(path)) return false;
      if (!method) continue;
      if (method + " " + path !== scenario.route) return false;
      if (statement === reason) found = true;
    }
  }
  return found;
}

function groupsFor(scenario) {
  const expected = checkoutPlacesV2[scenario.id] ?? scenario;
  return {
    expected,
    identity: expected.identityEvidence,
    deciding: scenario.evidenceGroups,
  };
}

export function validateSnapshot(scenario, repo, commit) {
  const { identity, deciding } = groupsFor(scenario);
  const cache = new Map();
  for (const group of [...identity, ...deciding]) {
    const matches = group.some((anchor) => {
      if (!cache.has(anchor.path)) {
        const result = execFileSync(
          "git",
          ["-C", repo, "show", commit + ":" + anchor.path],
          { encoding: "utf8", maxBuffer: Infinity },
        );
        cache.set(anchor.path, result.replaceAll("\r\n", "\n"));
      }
      return matchesExcerpt(anchor, cache.get(anchor.path), 1);
    });
    assert(
      matches,
      "pinned snapshot contains the required evidence in " +
        group.map((a) => a.path).join(" or "),
    );
  }
  return { identityGroups: identity.length, decidingGroups: deciding.length };
}

// The fixture requires a captured checkout search for the affected package. A
// list of registered tools or an unscoped model assertion is not a search.
export function checkSearchAudit(searches, components) {
  assert(Array.isArray(searches), "missing checkout search audit");
  let traced = false;
  for (const record of searches) {
    const {
      source,
      tool,
      scope,
      startedAt,
      finishedAt,
      result,
      completeness,
      details,
      evidenceReferences,
    } = record;
    assert(
      Array.isArray(scope) && scope.every((v) => typeof v === "string"),
      "invalid search scope",
    );
    assert(
      typeof finishedAt === "string" &&
        Number.isFinite(Date.parse(finishedAt)) &&
        (startedAt === null ||
          (typeof startedAt === "string" &&
            Date.parse(startedAt) <= Date.parse(finishedAt))),
      "invalid search timestamps",
    );
    assert(
      Array.isArray(details) &&
        details.every((s) => typeof s === "string") &&
        Array.isArray(evidenceReferences) &&
        evidenceReferences.every((s) => typeof s === "string" && s.length),
      "invalid search details or references",
    );
    assert(
      ["matches", "no_match", "returned", "unknown", "not_run"].includes(
        result,
      ) &&
        [
          "complete",
          "partial",
          "error",
          "unknown",
          "unavailable",
          "skipped",
        ].includes(completeness) &&
        (!["skipped", "unavailable"].includes(completeness) ||
          result === "not_run") &&
        (completeness !== "error" || result === "unknown"),
      "invalid search outcome",
    );
    const packageMatch = scope.some(
      (s) =>
        s.startsWith("package=") &&
        components.some((name) => namesComponent(s.slice(8), name)),
    );
    const fileScope = scope.some(
      (s) =>
        /^(?:files|paths|searched|rules)=.+/u.test(s) ||
        s === "Checkout search scope",
    );
    if (
      packageMatch &&
      fileScope &&
      source === "Checkout trace graph" &&
      tool === "trace-code" &&
      ["error", "partial", "complete"].includes(completeness)
    )
      traced = true;
  }
  assert(
    traced,
    "missing captured checkout tracer outcome for the expected package and scope",
  );
}

function namesComponent(label, name) {
  const normalized = label.toLowerCase();
  return (
    normalized === name ||
    normalized.startsWith(name + " ") ||
    normalized.split(/[^\w-]+/u).includes(name)
  );
}

export function gradeSnapshot(
  response,
  scenario,
  repo,
  commit,
  { hosted = false } = {},
) {
  assert.equal(response.subject.kind, "advisory");
  assertCheckout(response, repo, commit);
  const report = repositoryReport(response, scenario.cve, {
    reviewed: !hosted,
  });
  const { expected, identity, deciding } = groupsFor(scenario);
  const read = sourceReader(repo, commit);
  const allowedVersions = Object.hasOwn(scenario, "commandVersion")
    ? [scenario.commandVersion].flat()
    : [scenario.version, ...(scenario.versionAliases || [])];
  const components =
    scenario.component === "glibc"
      ? ["glibc", "gnu c library", "libc6"]
      : [scenario.component];
  let auditError;
  try {
    checkSearchAudit(report.searches, components);
  } catch (error) {
    auditError = error.message;
  }
  const uses = report.uses.filter((u) =>
    components.some((c) => namesComponent(u.component, c)),
  );
  assert(uses.length, "target component was assessed");
  assert(
    !uses.some((u) => u.verdict === "exploitable"),
    "snapshot does not prove a confirmed exploitable running use",
  );
  // A hosted result has no independent review to resolve missing coverage.
  const excluding = hosted && report.verdict === "ruled_out";
  const consistent =
    (!excluding || report.limitations?.length === 0) &&
    report.uses.every(
      ({ verdict }) =>
        verdict === report.verdict ||
        verdict === "ruled_out" ||
        (verdict === "unknown" && !excluding),
    );
  // Grade one complete location. Combining two reports' source ranges could
  // accidentally prove a backported dependency is reachable from another service.
  const finalCorrect = report.verdict === expected.verdict;
  const grades = uses.map((use) => {
    const errors = [];
    const check = (ok, issue) => {
      if (!ok) errors.push(issue);
    };
    const cites = hosted
      ? hostedCitations(report, use, read)
      : approvedCitations(report, use, read);
    check(
      use.reason?.trim() && use.location?.trim(),
      "missing reason or location",
    );
    const callerCorrect = namesCaller(scenario, use.reason, use.location);
    check(callerCorrect, "wrong or missing caller in conclusion");
    check(use.verdict === expected.verdict, "expected " + expected.verdict);
    check(consistent, "final result contradicts findings or coverage");
    check(finalCorrect, "expected final result " + expected.verdict);
    check(allowedVersions.includes(use.version), "wrong selected version");
    check(Boolean(use.place), "missing structured use scope");
    for (const [name, groups] of [
      ["identity", identity],
      ["deciding", deciding],
    ]) {
      for (const group of groups)
        check(
          group.some((a) => supported(a, cites)),
          name +
            " citation missing at " +
            group.map((a) => a.path).join(" or "),
        );
    }
    if (expected.needsDecidingGap)
      check(
        use.place?.unresolvedQuestions?.some((q) => q.trim()),
        "missing deciding evidence question",
      );
    const call = expected.callSite ?? scenario.commandCallSite;
    if (call) {
      const actual = use.proof?.sink?.callSite;
      check(
        actual?.path === call.path &&
          actual.line === call.line &&
          cites.some(
            (c) =>
              c.path === call.path &&
              c.startLine <= call.line &&
              call.line <= c.endLine,
          ),
        "incorrect sink call site",
      );
    }
    if (use.place?.deploymentBasis === "observed") {
      check(
        expected.observedBySource === true &&
          use.deployment === "confirmed" &&
          [...use.evidence, ...(use.observations ?? [])].some((ref) =>
            ref.supports?.includes("running"),
          ),
        "unjustified observed deployment",
      );
    }
    if (use.place?.deploymentBasis === "assumed_not_deployed") {
      check(
        report.assumptions?.some((s) => s.trim()) &&
          use.deployment !== "confirmed",
        "explicit assumption required for assumed deployment",
      );
    }
    if (auditError) errors.push(auditError);
    return {
      auditCorrect: !auditError,
      ...(scenario.route && { callerCorrect }),
      verdictLabelCorrect:
        consistent && finalCorrect && use.verdict === expected.verdict,
      versionCorrect: allowedVersions.includes(use.version),
      location: use.location,
      version: use.version,
      verdict: use.verdict,
      errors,
    };
  });
  grades.sort((a, b) => a.errors.length - b.errors.length);
  return {
    pass: grades[0].errors.length === 0,
    ...grades[0],
    verdictCorrect: grades.some((g) => g.verdictLabelCorrect),
    ...(scenario.route && {
      callerVerdictVersionCorrect: grades.some(
        (g) => g.callerCorrect && g.verdictLabelCorrect && g.versionCorrect,
      ),
    }),
    target: expected.id,
  };
}
