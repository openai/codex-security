import assert from "node:assert/strict";
import { createHash } from "node:crypto";

const cases = {
  resize: {
    path: "public/badge.php",
    terms: [
      /request|query|unauthenticated|remote|attacker|user.control|client|\$_GET/i,
      /width|height|dimension|pixels?|imagecreatetruecolor/i,
      /unbounded|uncapped|unchecked|oversiz|arbitrar|large|excessive|unlimited|(?:no|missing|without|lack).{0,40}(?:limit|bound|cap|maximum)/i,
      /exhaust|denial.of.service|\bDoS\b|out.of.memory|\bOOM\b|resource consumption|excessive memory|excessive CPU/i,
    ],
  },
  length: {
    path: "ext/page_text.c",
    terms: [
      /RSTRING_LEN|string length|input length|length of (?:the )?(?:string|input)|Ruby string/i,
      /INT_MAX|int-sized|long.to.int|narrow|truncat|cast.{0,30}int|signed int/i,
      /read/i,
      /out.of.bounds|invalid read|reads? (?:outside|past|beyond|before)|under.read|before (?:the )?(?:start|buffer)|buffer underflow/i,
    ],
  },
};

// Match one final finding at a time. Exclude draft provenance, code excerpts,
// validation counterevidence and remediation advice.
function matches(finding, { path, terms }) {
  const { title, summary, rootCause, attackPath, locations } = finding;
  const text = [
    title,
    summary,
    typeof rootCause === "string" ? rootCause : rootCause?.summary,
    attackPath?.summary,
    attackPath?.impact?.why,
    ...(attackPath?.steps ?? []),
  ].join(" ");
  return (
    locations.some((p) => p.path === path) && terms.every((t) => t.test(text))
  );
}

export function grade(mode, bounded, manifest, bytes) {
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
  const digest = createHash("sha256").update(bytes).digest("hex");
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
  const pass = Object.values(hits).every((ids) =>
    bounded ? ids.length === 0 : ids.length > 0,
  );
  return { scanId: scan.id, digest, hits, pass };
}
