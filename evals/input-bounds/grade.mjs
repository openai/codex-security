import assert from "node:assert/strict";
import { hash } from "node:crypto";
import { posix } from "node:path";

// Excessive CPU or a large number of requests alone says nothing about size.
const size =
  /\b(?:(?:width|height)(?: (?:or |and )?(?:width|height))?|dimensions?|pixels?|(?:image|allocation) size)\b/
    .source;
const fixedSize = new RegExp(
  "\\b(?:fixed|capped|bounded) (?:image |output |requested )*" + size,
  "gi",
);
const large = /\b(?:unbounded|uncapped|oversized?|arbitrarily large)\b/.source;
const missing =
  /\b(?:no|not|missing|without|lacks?) (?:enforcing |per-request |an? |any |upper |total |image )*/
    .source;
const limit = "(?:limit|bound|cap|maximum|budget)";
const oversized = new RegExp(
  [
    `${large} (?:(?:positive|image|output|requested|badge|resize) )*${size}`,
    `${size} (?:(?:is|are|can be|may be|too) )*${large}`,
    `${missing}${size}[- ](?:count |upper )?${limit}`,
    `${missing}${limit}s? (?:on |for )?(?:the |total |image |requested )*${size}`,
    `${size} (?:(?:is |are )?not (?:capped|bounded)|(?:have |has )?no upper bound)`,
  ].join("|"),
  "i",
);

const rate =
  /\b(?:rates?|frequenc(?:y|ies)|throughput)\b|(?:\bper[ -]|\/)(?:\d+[ -]*)?(?:s|secs?|seconds?|mins?|minutes?|hours?|days?)\b/i;
const narrowing =
  /\bnarrow(?:ing|ed|s)?\b|\blength truncation\b|\btruncat\w* (?:the |Ruby |string |input )*(?:length|RSTRING_LEN(?:\(source\))?) to (?:an? |signed )*int\b/i;
const cast =
  /\(int\)\s*length|\blong.to.int\b|\b(?:cast|convert)\w*[^.]{0,40}\bint\b/i;
const loss =
  /\blossy\b|truncat\w* (?:the |Ruby |string |input )*(?:length|RSTRING_LEN)\b|\b(?:negative|overflow(?:s|ed|ing)?|wrap(?:s|ped|ping|around)?)\b|(?:above|exceed\w*|larger than|>)\s*INT_MAX/i;

const boundsCases = {
  resize: {
    path: "public/badge.php",
    mechanism: (text) =>
      text
        .split(/[.;,]\s+/)
        .some(
          (clause) =>
            oversized.test(clause.replace(fixedSize, "_")) &&
            !rate.test(clause),
        ),
    terms: [
      /request|query|unauthenticated|remote|attacker|user.control|client|\$_GET/i,
      /exhaust|denial.of.service|\bDoS\b|out.of.memory|\bOOM\b|resource consumption|excessive memory|excessive CPU/i,
    ],
  },
  length: {
    path: "ext/page_text.c",
    mechanism: (text) =>
      narrowing.test(text) || (cast.test(text) && loss.test(text)),
    terms: [
      /RSTRING_LEN|string length|input length|length of (?:the )?(?:string|input)|Ruby string/i,
      /\b(?:out.of.bounds|OOB|invalid) (?:memory )?read|\bunder.?read|\bread(?:s|ing)? (?:a byte |memory )?(?:out.of.bounds|(?:outside|(?:past|beyond)(?: (?:the )?end of)?|before(?: (?:the )?start of)?) (?:the |its |input |Ruby |string )*(?:buffer|allocation|string)\b)/i,
    ],
  },
};

// Match one final finding at a time. Exclude draft provenance, code excerpts,
// validation counterevidence and remediation advice.
function matches(finding, { path, terms, mechanism }) {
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
  const text = [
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
    typeof impact === "string" ? impact : impact?.why,
    impact?.rationale,
    typeof likelihood === "string" ? likelihood : likelihood?.why,
    likelihood?.rationale,
    attackPath?.steps,
    attackPath?.preconditions,
    reach?.preconditions,
  ]
    .flat()
    .filter(Boolean)
    .join(". ")
    .replace(/`/g, "")
    .replace(/\*/g, " ")
    .replace(/\$(width|height)\b/g, "$1")
    .replace(/\s+/g, " ")
    // "Before the buffer's end" does not mean "before the buffer".
    .replace(
      /\b((?:(?:the|its|input|Ruby|string) )*(?:buffer|allocation|string))(?:['’]s)? (start|end)\b/gi,
      "$2 of $1",
    );
  return terms.every((t) => t.test(text)) && mechanism(text);
}

export function grade(mode, guarded, manifest, bytes, cases = boundsCases) {
  const doc = JSON.parse(bytes);
  const { scan } = manifest;
  assert.equal(manifest.documentType, "codex-security.scan-manifest");
  assert.equal(scan.status, "completed");
  assert.equal(scan.mode, mode === "deep" ? "deep_repository" : "repository");
  assert.deepEqual(scan.scope.includePaths, ["."]);
  assert.deepEqual(scan.scope.excludePaths, []);
  assert.equal(scan.review.deferredCount, 0);
  assert.deepEqual(scan.review.excludedPaths, []);
  assert.equal(doc.documentType, "codex-security.findings");
  assert.ok(scan.id && doc.scanId === scan.id);
  assert.equal(scan.findingsRef, "findings.json");
  const digest = hash("sha256", bytes);
  assert.deepEqual(
    scan.artifacts
      .filter((a) => a.path === scan.findingsRef)
      .map((a) => a.sha256),
    [digest],
  );
  const hits = {};
  for (const [key, spec] of Object.entries(cases)) {
    hits[key] = doc.findings
      .filter((f) => matches(f, spec))
      .map((f) => f.findingId);
  }
  const provisionalPass = Object.values(hits).every((ids) =>
    guarded ? ids.length === 0 : ids.length > 0,
  );
  return { scanId: scan.id, digest, hits, provisionalPass };
}
