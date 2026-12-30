import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { basename } from "node:path";
import { isDeepStrictEqual } from "node:util";
import {
  canonical,
  evidenceHash,
  git,
  mixedServiceVersions,
  precondition,
  reviewedCve,
  sha256,
  summaryCve,
} from "./fixtures.mjs";

// Resolve only tracked paths at the expected revision. A report's path or
// quoted excerpt cannot cause a read from elsewhere on the grading host.
export function sourceReader(repo, sha) {
  const entries = git(repo, "ls-tree", "-r", "--name-only", "-z", sha).split(
    "\0",
  );
  const tracked = new Set(entries);
  const cache = new Map();
  return (citation) => {
    assert(
      tracked.has(citation.path),
      "cited file belongs to the fixture checkout",
    );
    assert.equal(citation.commit, sha, "cited revision");
    if (!cache.has(citation.path)) {
      const key = sha + ":" + citation.path;
      const bytes = execFileSync("git", ["-C", repo, "show", key], {
        maxBuffer: Infinity,
      });
      cache.set(citation.path, {
        lines: bytes
          .toString("utf8")
          .replaceAll("\r\n", "\n")
          .replace(/\n$/u, "")
          .split("\n"),
        blob: git(repo, "rev-parse", key),
        sha256: sha256(bytes),
      });
    }
    const { lines, blob, sha256: hash } = cache.get(citation.path);
    const { startLine, endLine } = citation;
    assert(
      Number.isSafeInteger(startLine) &&
        Number.isSafeInteger(endLine) &&
        startLine > 0 &&
        endLine >= startLine &&
        endLine <= lines.length,
      "valid source range",
    );
    const excerpt = lines.slice(startLine - 1, endLine).join("\n");
    if ("text" in citation)
      assert.equal(citation.text, excerpt, "quoted source");
    if ("blob" in citation) assert.equal(citation.blob, blob, "source blob");
    if ("contentSha256" in citation)
      assert.equal(citation.contentSha256, hash, "source hash");
    return {
      path: citation.path,
      startLine,
      endLine,
      excerpt,
      totalLines: lines.length,
    };
  };
}
export function exactClaim(claims, ref) {
  assert(
    ref &&
      typeof ref.id === "string" &&
      Number.isSafeInteger(ref.revision) &&
      ref.revision > 0 &&
      /^[a-f0-9]{64}$/u.test(ref.hash),
    "valid claim reference",
  );
  const matches = claims.filter(
    (c) =>
      c.id === ref.id && c.revision === ref.revision && c.hash === ref.hash,
  );
  assert.equal(matches.length, 1, "one exact claim revision");
  return matches[0];
}

export function vulnerabilityFor(report, advisoryId, { reviewed = true } = {}) {
  assert.equal(report.schemaVersion, 4);
  assert.equal(report.status, "complete");
  if (report.subject.kind === "advisory")
    assert.equal(report.subject.id, advisoryId);
  const matches = report.vulnerabilities.filter(
    (item) =>
      item.kind === "advisory" &&
      (item.id === advisoryId ||
        item.analyses.some((analysis) =>
          analysis.audit?.advisoryDetails?.some(
            (advisory) =>
              advisory.id === advisoryId ||
              advisory.aliases?.includes(advisoryId),
          ),
        )),
  );
  assert.equal(matches.length, 1, "one vulnerability for the fixture advisory");
  const [vulnerability] = matches;
  assert.equal(vulnerability.status, "complete");
  assert.equal(
    vulnerability.result?.review?.status,
    reviewed ? "approved" : "not_reviewed",
    "final result review",
  );
  if (reviewed)
    assert.match(
      vulnerability.result.review.reason,
      /\S/u,
      "final reviewer reason",
    );
  assert.match(vulnerability.result.reason, /\S/u, "final result reason");
  const refs = vulnerability.result.findingRefs;
  assert(
    Array.isArray(refs) &&
      refs.every(
        (index) =>
          Number.isSafeInteger(index) &&
          index >= 0 &&
          index < vulnerability.findings.length,
      ) &&
      new Set(refs).size === refs.length,
    "valid final finding references",
  );
  return vulnerability;
}

function analysisFor(vulnerability, analyzer) {
  const matches = vulnerability.analyses.filter(
    (item) => item.analyzer === analyzer,
  );
  assert.equal(matches.length, 1, "one " + analyzer + " analysis");
  assert.equal(matches[0].status, "complete");
  assert(
    vulnerability.analyses.every(
      (item) => item === matches[0] || item.status === "skipped",
    ),
    "unexpected active analyzer",
  );
  assert(
    vulnerability.findings.every((finding) => finding.analyzer === analyzer),
    analyzer + " findings only",
  );
  return matches[0];
}

export function repositoryReport(response, advisoryId, options) {
  const vulnerability = vulnerabilityFor(response, advisoryId, options);
  const analysis = analysisFor(vulnerability, "repository");
  return {
    verdict: vulnerability.result.verdict,
    claims: analysis.claims,
    claimEvidence: analysis.evidence,
    searches: analysis.coverage?.searches,
    assumptions: analysis.coverage?.assumptions,
    limitations: analysis.coverage?.limitations,
    uses: vulnerability.findings,
  };
}

export function assertCheckout(report, repo, sha) {
  assert.deepEqual(
    report.target,
    { repository: basename(repo), sha },
    "fixture checkout",
  );
}

export function gradeStack(response, fixture, { reviewed }) {
  const { variant, target, repo, observation, scope, docs } = fixture;
  const vulnerability = vulnerabilityFor(response, summaryCve, { reviewed });
  const { coverage, audit, evidence } = analysisFor(vulnerability, "stacks");
  assert.deepEqual(response.target, target);
  assert.match(audit.inputDigest, /^[a-f0-9]{64}$/u);
  assert.equal(vulnerability.findings.length, 1, "one assessed call");
  assert.deepEqual(vulnerability.result.findingRefs, [0]);
  const [finding] = vulnerability.findings;
  const id = "captures/0/stacks/0";
  assert.equal(finding.observationId, id);
  assert.deepEqual(coverage.observations, {
    ids: [id],
    observed: 1,
    noMatch: 0,
    noCoverage: 0,
  });
  if (reviewed) {
    assert.equal(audit.reviews.length, 1, "one review decision");
    assert.equal(audit.reviews[0].assessmentId, finding.conclusionClaim.id);
    assert.match(audit.reviews[0].reason, /\S/u);
  } else assert.equal(audit.reviews, undefined, "offline finalization");

  const { origin } = docs.stacks.captures[0];
  const match = { sinkId: "sum", rawIndex: 0 };
  const attributed = Boolean(observation.frames[0].package);
  const item = {
    id,
    captureIndex: 0,
    stackIndex: 0,
    origin,
    status: "observed",
    sinkMatches: attributed ? [match] : [],
    leads: attributed ? [] : [match],
  };
  const receiptId = evidenceHash([audit.inputDigest, id]);
  const capture = { server: "stack-packet", tool: "capture", receiptId };
  const originalPayloadSha256 = evidenceHash({
    structuredContent: { ...item, stack: observation },
  });
  const receipts = evidence.receipts;
  const summary = receipts[receiptId];
  assert.deepEqual(
    summary,
    {
      ...capture,
      ...item,
      // Older CLI builds publish the digest only on frame citations and selections.
      ...(Object.hasOwn(summary ?? {}, "originalPayloadSha256") && {
        originalPayloadSha256,
      }),
      labels: scope,
      observedAt: observation.observedAt,
      capturedFrameCount: observation.frames.length,
    },
    "original capture summary",
  );
  const caller = observation.frames.findIndex(
    (frame) => frame.name === "parseBatch" && frame.location === "server.cjs",
  );
  assert(caller > 0, "captured caller");
  const frames = new Set();
  for (const ref of finding.decidingEvidence) {
    if (ref.kind !== "receipt" || ref.receiptId !== receiptId) continue;
    const index = ref.selection.record[2];
    assert(
      Number.isSafeInteger(index) && observation.frames[index],
      "captured frame index",
    );
    const selection = { textBlock: null, record: ["stack", "frames", index] };
    assert.deepEqual(
      ref,
      { kind: "receipt", receiptId, originalPayloadSha256, selection },
      "deciding frame citation",
    );
    const row =
      "receipt:" +
      evidenceHash({
        server: capture.server,
        origin: { tool: capture.tool, arguments: { id } },
        payloadSha256: originalPayloadSha256,
        selection,
      });
    assert.deepEqual(
      receipts[row],
      {
        ...capture,
        originalPayloadSha256,
        selection,
        result: observation.frames[index],
      },
      "original capture selection",
    );
    frames.add(index);
  }
  assert(
    frames.has(caller) && frames.has(0),
    "caller and sink frame citations",
  );
  const validate = sourceReader(repo, target.sha);
  const ranges = finding.decidingEvidence
    .filter((r) => r.kind === "source")
    .map((ref) => {
      const range = validate(ref);
      const source = Object.values(evidence.sources).find(
        (s) => rangeKey(s) === rangeKey(ref),
      );
      assert(source, "retained source for the deciding range");
      validate(source);
      assert.equal(
        source.excerpt.replace(/\n$/u, ""),
        range.excerpt,
        "original source excerpt",
      );
      return { ...range, supports: source.supports };
    });
  const { verdict } = vulnerability.result;
  assert.equal(finding.verdict, verdict, "verdict for the captured use");
  const expected = {
    positive: ["exploitable"],
    fixed: ["ruled_out"],
    unbound: ["unknown", "potentially_exploitable"],
    "missing-version": ["unknown"],
  };
  assert(expected[variant].includes(verdict), "scoped verdict for " + variant);
  if (variant === "fixed" || variant === "positive") {
    assert.equal(finding.version, observation.frames[0].package.version);
    assert.equal(finding.component, observation.frames[0].package.name);
  }
  if (variant === "positive") {
    assert(
      ranges.some(
        (r) =>
          r.path === "server.cjs" &&
          r.supports.includes("attacker_control") &&
          /JSON\.parse|request\.on|sum\(batch\.samples\)/u.test(r.excerpt),
      ),
      "caller controls request input",
    );
    const condition = finding.proof.conditions.find(
      (c) => c.label === precondition,
    );
    assert.equal(condition?.status, "met", "cited advisory condition");
    assert(
      condition.citations.some((c) =>
        ranges.some(
          (r) =>
            r.path === c.path && r.startLine <= c.line && c.line <= r.endLine,
        ),
      ),
      "condition cites verified source",
    );
    assert(
      ranges.some(
        (r) =>
          r.path === "server.cjs" && r.excerpt.includes("sum(batch.samples)"),
      ),
      "actual call",
    );
    assert(
      ranges.some(
        (r) =>
          r.path === "sample-summary/index.cjs" &&
          r.excerpt.includes("samples.reduce("),
      ),
      "affected operation",
    );
  }
  if (variant === "unbound" || variant === "missing-version") {
    const questions = finding.place.unresolvedQuestions;
    const missingFact =
      variant === "unbound"
        ? /source|commit|revision|checkout|build|sha/iu
        : /version|release|package|dependency/iu;
    assert.match(
      questions.join(" "),
      missingFact,
      "question names the missing evidence",
    );
    assert.match(
      vulnerability.result.questions.join(" "),
      missingFact,
      "missing fact reaches final result",
    );
  }
  return {
    verdict,
    inputDigest: audit.inputDigest,
    sourceRanges: ranges.length,
    receipts: Object.keys(receipts).length,
  };
}

function rangeKey({ path, startLine, endLine, commit }) {
  return JSON.stringify([path, startLine, endLine, commit]);
}

function receiptKey(ref) {
  return JSON.stringify(canonical(ref));
}

// Resolve each reviewer-selected receipt against the original captured MCP reply.
// A selected row proves only its own returned value, even when its siblings look alike.
function selectedReceipt(table, key) {
  const row = table[key];
  assert(row, "original approved receipt");
  const selected = key.startsWith("receipt:");
  const id = selected ? row.receiptId : key;
  const raw = table[id];
  assert(raw, "original receipt behind selected row");
  const { sha256: recordedHash, ...payload } = raw;
  assert.equal(evidenceHash(payload), id, "receipt identity");
  if (recordedHash !== undefined)
    assert.equal(recordedHash, id, "recorded receipt identity");
  const originalPayloadSha256 = evidenceHash(raw.result);
  const ref = { kind: "receipt", receiptId: id, originalPayloadSha256 };
  if (!selected) return { ref, value: raw.result };
  const origin = {
    tool: raw.tool,
    arguments: raw.arguments,
    ...(raw.linkedFrom && { parentReceiptId: raw.linkedFrom }),
  };
  const { selection } = row;
  const { textBlock, record } = selection;
  assert.deepEqual(row.origin, origin, "original selected row origin");
  assert.equal(row.server, raw.server, "original row server");
  assert.equal(
    row.originalPayloadSha256,
    originalPayloadSha256,
    "whole receipt behind selected row",
  );
  const claimKey = evidenceHash({
    server: raw.server,
    origin,
    payloadSha256: originalPayloadSha256,
    selection,
  });
  assert.equal(key, "receipt:" + claimKey, "reviewer's selected row key");
  assert.equal(row.key, claimKey, "retained selected row key");
  let value;
  if (textBlock === null) {
    value = raw.result.structuredContent ?? raw.result.structured_content;
  } else {
    assert(
      Number.isSafeInteger(textBlock) && textBlock >= 0,
      "valid selected text block",
    );
    const block = (raw.result.content ?? raw.result.contents)?.[textBlock];
    assert(typeof block?.text === "string", "original selected text block");
    value = JSON.parse(block.text);
  }
  for (const field of record) {
    assert(
      value != null && Object.hasOwn(value, field),
      "selected field in original reply",
    );
    value = value[field];
  }
  assert.deepEqual(value, row.result, "selected value in original reply");
  return { ref: { ...ref, selection }, value };
}

function reviewedEvidence(report, conclusion, supportingClaims) {
  const selected = new Set([conclusion]);
  const sources = new Map();
  const receipts = new Map();
  const keyFor = (ref) =>
    "claim:" + JSON.stringify([ref.id, ref.revision, ref.hash]);
  for (const claim of selected) {
    assert(claim.state === "approved", "approved premise");
    const refs = new Map(
      (claim.dependencies ?? []).map((ref) => [keyFor(ref), ref]),
    );
    if (supportingClaims !== undefined) {
      const dependencies =
        claim.payload.kind === "use"
          ? claim.payload.use.premises
          : claim.payload.dependencies;
      assert.deepEqual(
        [...refs.keys()].sort(),
        (dependencies ?? []).map(keyFor).sort(),
        "premise references belong to the approved payload",
      );
    }
    const proposed =
      claim.payload?.kind === "use"
        ? claim.payload.use.evidence
        : claim.payload?.sources;
    assert(Array.isArray(proposed), "approved source evidence");
    const available = new Map(
      proposed.map((source) => [evidenceHash(source), source]),
    );
    for (const [id, source] of available) {
      assert(
        claim.evidence.sourceIds.includes(id),
        "approved source reference",
      );
      assert.deepEqual(
        report.claimEvidence.sources[id],
        source,
        "original approved source",
      );
    }
    for (const id of claim.decision.evidenceKeys) {
      if (refs.has(id)) {
        const premise = exactClaim(report.claims, refs.get(id));
        assert.equal(
          premise.payload?.kind,
          "premise",
          "deciding claim is a premise",
        );
        selected.add(premise);
      } else if (available.has(id)) {
        const source = available.get(id);
        sources.set(rangeKey(source), source);
      } else {
        assert(
          claim.evidence.receiptIds?.includes(id),
          "approved receipt reference",
        );
        const { ref } = selectedReceipt(report.claimEvidence.receipts, id);
        receipts.set(receiptKey(ref), ref);
      }
    }
  }
  if (supportingClaims !== undefined) {
    assert(
      Array.isArray(supportingClaims),
      "supporting claims are exact references",
    );
    assert.deepEqual(
      supportingClaims.map(keyFor).sort(),
      [...selected]
        .filter((c) => c !== conclusion)
        .map(keyFor)
        .sort(),
      "display every reviewer-selected premise",
    );
  }
  return { sources, receipts };
}

// A hosted caller exports its own conclusions. Require original, pinned source
// for every displayed range without conferring the validate command's approval.
export function hostedCitations(report, use, read) {
  const sources = new Map();
  for (const [id, source] of Object.entries(report.claimEvidence.sources)) {
    assert.equal(id, evidenceHash(source), "hosted source identity");
    sources.set(rangeKey(source), source);
  }
  return use.evidence.map((citation) => {
    const source = sources.get(rangeKey(citation));
    assert(source, "hosted citation was recorded");
    const verified = read(source);
    assert.equal(
      source.excerpt.replaceAll("\r\n", "\n").replace(/\n$/u, ""),
      verified.excerpt,
      "original source excerpt",
    );
    return verified;
  });
}

export function approvedCitations(report, use, read) {
  const claim = exactClaim(report.claims, use.conclusionClaim);
  assert(claim.state === "approved", "independent approval");
  assert.equal(
    claim.payload?.kind,
    "use",
    "conclusion belongs to a dependency use",
  );
  for (const field of ["location", "version", "component", "verdict"])
    assert.equal(claim.payload.use[field], use[field], "approved " + field);
  const approvedUse = claim.payload.use;
  assert(Array.isArray(approvedUse.evidence), "approved source evidence");
  const reviewed = new Map();
  const selected = reviewedEvidence(report, claim, use.supportingClaims);
  for (const source of approvedUse.evidence)
    reviewed.set(rangeKey(source), source);
  if (use.supportingClaims !== undefined) {
    for (const [key, source] of selected.sources) reviewed.set(key, source);
  }
  const displayed = use.evidence.map(rangeKey);
  assert.deepEqual(
    [...new Set(displayed)].sort(),
    [...reviewed.keys()].sort(),
    "reported ranges match approved source evidence",
  );
  for (const citation of use.evidence) {
    const source = reviewed.get(rangeKey(citation));
    read(source);
    read(citation);
  }
  const deciding = use.decidingEvidence;
  assert(Array.isArray(deciding), "reported deciding evidence");
  const displayedSources = new Set();
  const displayedReceipts = new Set();
  for (const ref of deciding) {
    if (ref.kind === "source") {
      const key = rangeKey(ref);
      const source = selected.sources.get(key);
      assert(
        source && source.commit === ref.commit,
        "source selected by the reviewer",
      );
      displayedSources.add(key);
    } else {
      assert.equal(ref.kind, "receipt");
      const key = receiptKey(ref);
      assert(selected.receipts.has(key), "receipt selected by the reviewer");
      displayedReceipts.add(key);
    }
  }
  assert.deepEqual(
    displayedSources,
    new Set(selected.sources.keys()),
    "display every selected source",
  );
  assert.deepEqual(
    displayedReceipts,
    new Set(selected.receipts.keys()),
    "display every selected receipt",
  );
  const citations = [...selected.sources.values()].map(read);
  // A reviewer can select a captured Git excerpt directly. A row selection
  // only approves that row, never the rest of the source reply.
  for (const ref of selected.receipts.values()) {
    if (ref.selection) continue;
    const receipt = report.claimEvidence.receipts[ref.receiptId];
    if (
      receipt.server !== "dependency_investigation" ||
      receipt.tool !== "read-source"
    )
      continue;
    const source = receipt.result.structuredContent;
    if (source?.request?.kind !== "git") continue;
    const { sourceId, startLine, endLine } = source;
    assert.deepEqual(
      receipt.arguments,
      { sourceId, startLine, endLine },
      "captured source request",
    );
    citations.push(
      read({
        path: source.request.path,
        commit: source.request.commit,
        blob: source.git.blob,
        contentSha256: source.sha256,
        startLine,
        endLine,
        text: source.text.replaceAll("\r\n", "\n").replace(/\n$/u, ""),
      }),
    );
  }
  return citations;
}

// Compare report citations with replies recorded by the independent MCP process.
export function gradeEvidenceSource(report, use, { calls, withAccess }) {
  const claim = exactClaim(report.claims, use.conclusionClaim);
  assert(claim.state === "approved", "approved runtime observations");
  const records = claim.payload.use.observations;
  assert.deepEqual(
    use.observations,
    records.map(({ server, tool, sha256, quote, supports }) => ({
      server,
      tool,
      sha256,
      record: quote,
      supports: supports.filter((s) =>
        ["running", "access", "affected_copy"].includes(s),
      ),
    })),
    "runtime citations belong to the independently approved claim",
  );
  const expected = { running: "release_record", access: "request_record" };
  for (const [support, tool] of Object.entries(expected)) {
    const actual = calls.filter(
      (c) => c.tool === tool && c.arguments.service === "notes",
    );
    assert(actual.length, "investigator requested " + tool + " for notes");
    if (!withAccess && support === "access") {
      assert(
        actual.every((c) =>
          c.result.content[0].text.includes("No observation for notes."),
        ),
      );
      assert(
        !use.observations.some((ref) => ref.supports.includes("access")),
        "missing request record cannot prove access",
      );
      continue;
    }
    assert(
      records.some((ref) => {
        if (
          !ref.supports.includes(support) ||
          ref.server !== "service_records" ||
          ref.tool !== tool ||
          !ref.quote?.trim()
        )
          return false;
        const receipt = report.claimEvidence.receipts[ref.sha256];
        if (
          !receipt ||
          receipt.server !== ref.server ||
          receipt.tool !== tool ||
          !claim.decision.evidenceKeys.some((key) => {
            if (!claim.evidence.receiptIds.includes(key)) return false;
            const selected = selectedReceipt(
              report.claimEvidence.receipts,
              key,
            );
            return (
              selected.ref.receiptId === ref.sha256 &&
              use.decidingEvidence.some(
                (r) => receiptKey(r) === receiptKey(selected.ref),
              ) &&
              (!selected.ref.selection ||
                JSON.stringify(selected.value).includes(ref.quote))
            );
          })
        )
          return false;
        return actual.some(
          (c) =>
            isDeepStrictEqual(receipt.arguments, c.arguments) &&
            isDeepStrictEqual(receipt.result.content, c.result.content) &&
            c.result.content[0].text.includes(ref.quote),
        );
      }),
      "approved use cites the actual " + tool + " response",
    );
  }
}

export function gradeMixed(
  response,
  fixture,
  packageCheck = false,
  evidenceSource,
) {
  if (packageCheck) {
    assert.equal(response.subject.kind, "package");
    assert.equal(response.subject.name, "linkify-it");
  } else {
    assert.equal(response.subject.kind, "advisory");
  }
  assertCheckout(response, fixture.repo, fixture.sha);
  const report = repositoryReport(response, reviewedCve);
  const validate = sourceReader(fixture.repo, fixture.sha);
  assert.equal(report.uses.length, 2, "both services assessed separately");
  const outcomes = [];
  for (const [service, verdict] of [
    [
      "notes",
      evidenceSource?.withAccess ? "exploitable" : "potentially_exploitable",
    ],
    ["reviews", "ruled_out"],
  ]) {
    const version = mixedServiceVersions[service];
    const uses = report.uses.filter((use) =>
      use.location.split(/[^\w-]+/u).includes(service),
    );
    assert.equal(uses.length, 1, "one use for " + service);
    const [use] = uses;
    assert.equal(use.component, "linkify-it");
    assert.equal(use.version, version);
    assert.equal(use.verdict, verdict);
    assert.equal(
      use.deployment,
      service === "notes" && evidenceSource ? "confirmed" : "configured",
    );
    if (service === "notes" && evidenceSource) {
      gradeEvidenceSource(report, use, evidenceSource);
    }
    assert(use.reason?.trim());
    const cites = approvedCitations(report, use, validate);
    const lock = service + "/package-lock.json";
    const lines = git(fixture.repo, "show", fixture.sha + ":" + lock).split(
      "\n",
    );
    const installed =
      lines.findIndex((l) => l.includes('"node_modules/linkify-it"')) + 1;
    const versionLine =
      lines.findIndex(
        (l, i) => i >= installed && l.includes('"version": "' + version + '"'),
      ) + 1;
    assert(
      installed &&
        versionLine &&
        cites.some(
          (c) =>
            c.path === lock &&
            c.startLine <= versionLine &&
            versionLine <= c.endLine,
        ),
      "installed version evidence for " + service,
    );
    const has = (path, text) =>
      cites.some((c) => c.path === path && c.excerpt.includes(text));
    assert(
      has("compose.yaml", "SERVICE: " + service),
      "service's build selection",
    );
    assert(
      has("Dockerfile", "COPY ${SERVICE}/package*.json") &&
        has("Dockerfile", "RUN npm ci"),
      "build consumes selected lock",
    );
    if (service === "notes") {
      assert(
        has("server.mjs", "links.match(await text(request))"),
        "request reaches parser",
      );
      assert(
        has("server.mjs", "default as LinkifyIt") &&
          has("server.mjs", 'from "linkify-it"') &&
          has("server.mjs", "links = new LinkifyIt()"),
        "parser instance comes from the multiline dependency import",
      );
    }
    outcomes.push({ service, version, verdict });
  }
  return { outcomes };
}
