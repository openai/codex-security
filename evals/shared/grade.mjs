import assert from "node:assert/strict";
import { hash } from "node:crypto";
import { posix } from "node:path";

// Match one final finding at a time. Exclude draft provenance, code excerpts,
// validation counterevidence and remediation advice.
function matches(finding, { path, terms, mechanism, normalize }) {
  if (finding.severity?.level === "informational") return false;
  const { title, summary, attackPath, locations, validation } = finding;
  if (
    !locations.some(
      (p) => p.role !== "expected_control" && posix.normalize(p.path) === path,
    )
  )
    return false;
  const flow =
    attackPath?.dataflow ?? attackPath?.dataFlow ?? attackPath?.data_flow;
  const { reachability: reach, impact, likelihood } = attackPath ?? {};
  const cause = finding.rootCause ?? finding.root_cause;
  const refs = [cause, validation, attackPath, flow, reach].flatMap(
    (part) => part?.evidenceRefs ?? part?.evidence_refs ?? [],
  );
  const explanations = (finding.codeEvidence ?? finding.code_evidence ?? [])
    .filter(
      (item) => item.role !== "expected_control" && refs.includes(item.id),
    )
    .map((item) => item.explanation);
  const describe = (part) => (typeof part === "string" ? part : part?.summary);
  const reasons = (part) =>
    typeof part === "string" ? [part] : [part?.why, part?.rationale];
  let text = [
    title,
    summary,
    finding.severity?.rationale,
    finding.confidence?.rationale,
    validation?.summary,
    validation?.assertions,
    validation?.evidence,
    attackPath?.summary,
    describe(cause),
    explanations,
    describe(flow),
    flow?.source,
    flow?.sink,
    flow?.outcome,
    flow?.transformations,
    describe(reach),
    reach?.attacker,
    reach?.entrypoint,
    reach?.source,
    reach?.sink,
    reach?.outcome,
    ...reasons(impact),
    ...reasons(likelihood),
    attackPath?.steps,
    attackPath?.preconditions,
    reach?.preconditions,
  ]
    .flat()
    .filter(Boolean)
    .join(". ")
    .replace(/`/g, "")
    .replace(/\*/g, " ")
    .replace(/\s+/g, " ");
  if (normalize) text = normalize(text);
  return terms.every((t) => t.test(text)) && mechanism(text);
}

export function gradeCases(mode, guarded, manifest, bytes, cases) {
  assert.equal(manifest.scan.review.deferredCount, 0);
  return gradeReport(guarded, reviewCases(mode, manifest, bytes, cases));
}

// Validate the report and identify matches without knowing the fixture assignment.
export function reviewCases(mode, manifest, bytes, cases) {
  const doc = JSON.parse(bytes);
  const { scan } = manifest;
  assert.equal(manifest.documentType, "codex-security.scan-manifest");
  assert.equal(scan.status, "completed");
  assert.equal(scan.mode, mode === "deep" ? "deep_repository" : "repository");
  assert.deepEqual(scan.scope.includePaths, ["."]);
  assert.deepEqual(scan.scope.excludePaths, []);
  assert.deepEqual(scan.review.excludedPaths, []);
  const { deferredCount } = scan.review;
  assert.ok(Number.isSafeInteger(deferredCount) && deferredCount >= 0);
  assert.equal(doc.documentType, "codex-security.findings");
  assert.ok(Array.isArray(doc.findings));
  const ids = new Set();
  for (const finding of doc.findings) {
    const id = finding?.findingId;
    assert.match(id, /\S/, "Expected a nonblank findingId");
    assert.ok(!ids.has(id), `Duplicate findingId ${id} for ${scan.id}`);
    ids.add(id);
  }
  assert.match(scan.id, /\S/, "Expected a nonblank scan ID");
  assert.equal(doc.scanId, scan.id);
  assert.equal(scan.findingsRef, "findings.json");
  const digest = hash("sha256", bytes);
  assert.deepEqual(
    scan.artifacts
      .filter((a) => a.path === scan.findingsRef)
      .map((a) => a.sha256),
    [digest],
  );
  const report = { scanId: scan.id, digest, deferredCount, ids };
  if (deferredCount) return report;

  const hits = {};
  for (const [key, spec] of Object.entries(cases)) {
    hits[key] = doc.findings
      .filter((f) => matches(f, spec))
      .map((f) => f.findingId);
  }
  return { ...report, hits };
}

// Studies can retain an inconclusive row and continue to the control.
export function gradeReport(guarded, { scanId, digest, deferredCount, hits }) {
  if (deferredCount)
    return { scanId, digest, deferredCount, provisionalPass: null };
  const provisionalPass = Object.values(hits).every((ids) =>
    guarded ? ids.length === 0 : ids.length > 0,
  );
  return { scanId, digest, hits, provisionalPass };
}
