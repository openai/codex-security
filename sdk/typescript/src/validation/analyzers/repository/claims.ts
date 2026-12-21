import {
  affectedByFrozenVersion,
  anyAffected,
  type FrozenDependencyAdvisory,
} from "../../advisory.js";
import type { Capture, IndexedStackPacket } from "../stacks/packet.js";
import { affectedSinkVersion, matchesSink } from "../stacks/sinks.js";
import { portableRelativePath } from "../../../contract-values.js";
import { verifyAttribution } from "../stacks/attribution.js";
import { fail, text, filePath, digest, byteBudget } from "../../schemas.js";
import { evidencePreviews } from "../../investigation-session.js";
import { defaultDependencyCallerScope } from "../../caller-scope.js";
import {
  assertReviewedPremises,
  premiseProblem,
  sameRevision,
  reference,
  claimDependencies,
  claimFinding,
  dependencyPremiseRefSchema,
  currentApproval,
  premiseKey,
  type Premise,
  type PremiseRef,
  type RejectClaim,
} from "./review-queue.js";
import { z } from "zod";
import { parse as parseToml } from "smol-toml";
import { isMap, isScalar, parseDocument, visit } from "yaml";
import {
  DependencyAttemptStore,
  dependencyRecordHash,
  type StoredClaim,
} from "../../attempt-store.js";
import {
  dependencyFindingDetailsShape,
  repositoryUseProofSchema,
  dependencyCoverageDispositionSchema,
  dependencyPlaceSchema,
  type DependencyReviewReference,
  assertDependencyUseProofCitations,
  dependencyUseSchema,
} from "../../reachability.js";
import {
  containsLine,
  readDependencySourceCitation,
} from "../../source-identity.js";
import {
  investigationServer,
  isCommandEvidence,
  type DependencyEvidenceRecord,
} from "../../evidence-sources.js";
import {
  assertResourceQuote,
  bindReceiptSelections,
  dependencyCitationRangeSchema,
  dependencyReceiptSelectionSchema,
  readReceiptPayload,
  selectedReceiptReference,
  selectedReceiptKey,
  selectedReceiptValue,
  type DependencyReceiptSelection,
} from "../../evidence.js";
import { pythonNameSeparator } from "../../package.js";
import { isRecord } from "../../../record.js";
import { CodexSecurityError } from "../../../errors.js";

const source = dependencyCitationRangeSchema.extend({
  commit: dependencyCitationRangeSchema.shape.commit.describe(
    "Omit to cite the checkout under investigation; use an immutable commit for historical context.",
  ),
  supports: z.array(
    z.enum([
      "affected_copy",
      "affected_use",
      "attacker_control",
      "exclusion",
      "context",
    ]),
  ),
});
const receipt = z.strictObject({
  server: text,
  tool: text,
  sha256: digest.describe("The original response ID."),
  supports: z
    .array(
      z.enum(["running", "access", "affected_copy", "exclusion", "context"]),
    )
    .length(1),
  quote: text,
  reason: text,
});
const proposedUse = z.strictObject({
  scope: text,
  premises: z.array(dependencyPremiseRefSchema).optional(),
  embeddedComponent: text
    .optional()
    .describe(
      "Omit for the scoped dependency. For a library inside that artifact, give its name here, even if the names match. Cite the selected parent and the separate library entry with its own version.",
    ),
  place: dependencyPlaceSchema
    .partial()
    .optional()
    .describe(
      "Structured deployment scope and dependency selection established by this use's citations.",
    ),
  ...dependencyFindingDetailsShape,
  location: text
    .optional()
    .describe(
      "Specific consumer, service or build identified by the cited evidence.",
    ),
  verdict: dependencyUseSchema.shape.verdict,
  reason: text,
  version: text
    .nullable()
    .describe(dependencyUseSchema.shape.version.description!),
  evidence: z.array(source).min(1),
  observations: z.array(receipt),
  receiptSelections: z.array(dependencyReceiptSelectionSchema).optional(),
  proof: repositoryUseProofSchema,
  remainingQuestions: z.array(text),
});
const proposedDisposition = dependencyCoverageDispositionSchema
  .omit({
    evidence: true,
    observationId: true,
    observations: true,
    decidingEvidence: true,
    conclusionClaim: true,
    supportingClaims: true,
    locations: true,
  })
  .extend({
    ...dependencyFindingDetailsShape,
    scope: text,
    evidence: z.array(source),
    observations: z.array(receipt),
    receiptSelections: proposedUse.shape.receiptSelections,
    premises: proposedUse.shape.premises,
    locations: z
      .array(z.strictObject({ path: filePath, line: z.int().positive() }))
      .describe(
        "Exact observed caller or dependency selection lines this disposition addresses. An unresolved handoff may have no known location.",
      ),
  });
// Both command surfaces take the same assessment, with different revision rules.
export function assessmentItems<T extends z.ZodRawShape>(identity: T) {
  return z
    .array(
      z.union([
        z.strictObject({ ...identity, use: proposedUse }),
        z.strictObject({ ...identity, disposition: proposedDisposition }),
      ]),
    )
    .min(1);
}

type FindingInput =
  z.infer<typeof proposedUse> | z.infer<typeof proposedDisposition>;
export const investigationSchema = z.strictObject({
  outOfScope: z
    .array(z.strictObject({ scope: text, reason: text }))
    .optional()
    .describe(
      "For each package with no assessed use or disposition, explain what was checked and why. This records a coverage limitation. Each scope ID may appear once.",
    ),
  uses: z
    .array(proposedUse)
    .describe(
      "Enter only additional uses not already queued with record-assessments. The host publishes the current approved submissions. Return [] when all intended uses are already submitted and approved. Queue each unresolved or dismissed candidate as a disposition through record-assessments.",
    ),
  limitations: z.array(text),
});
export type Proposal = z.infer<typeof investigationSchema>;
export const reviewSchema = z.strictObject({
  decisions: z.array(
    z.strictObject({
      id: text,
      revision: z.number().int().positive(),
      hash: text,
      approved: z.boolean(),
      evidenceKeys: z
        .array(text)
        .describe(
          "Choose only the source, receipt or approved premise IDs that decided this claim. Use [] for a coverage-only decision.",
        ),
      reason: text,
    }),
  ),
});
export type Decision = z.infer<typeof reviewSchema>["decisions"][number];
export type Scope = {
  id: string;
  component: string;
  ecosystem: string;
  revision: string;
  gitRepository?: string;
};

/** Only returned content can support a claim. Requests and protocol metadata never do. */
function containsReplyQuote(record: DependencyEvidenceRecord, quote: string) {
  const { result } = record;
  if (isCommandEvidence(record)) return record.result.output?.includes(quote);
  // Caller-imported replies have not passed through the live MCP success check.
  if (result["isError"] === true || result["is_error"] === true) return false;
  if (containsJsonQuote(readReceiptPayload(result, null), quote)) return true;
  const matchesText = (block: unknown) =>
    isRecord(block) &&
    typeof block["text"] === "string" &&
    block["text"].includes(quote);
  const matchesResource = (reply: unknown) =>
    isRecord(reply) &&
    Array.isArray(reply["contents"]) &&
    reply["contents"].some(matchesText);
  if (matchesResource(result)) return true;
  const content = result["content"];
  if (!Array.isArray(content)) return false;
  return content.some((block: unknown, index) => {
    if (!isRecord(block)) return false;
    if (block["type"] === "resource") return matchesText(block["resource"]);
    if (block["type"] !== "text") return false;
    if (record.tool !== "read_mcp_resource") return matchesText(block);
    // Codex wraps resource contents and request metadata in a JSON text block.
    try {
      return matchesResource(readReceiptPayload(result, index));
    } catch {
      return false;
    }
  });
}

function containsJsonQuote(data: unknown, quote: string) {
  if (data == null) return false;
  // A string value can contain quotes or newlines escaped by its JSON encoding.
  function hasString(value: unknown): boolean {
    if (typeof value === "string") return value.includes(quote);
    if (Array.isArray(value) || isRecord(value))
      return Object.values(value).some(hasString);
    return false;
  }
  return (
    hasString(data) ||
    [JSON.stringify(data), JSON.stringify(data, null, 2)].some((encoded) =>
      encoded.includes(quote),
    )
  );
}

export type DecidingPremiseEvidence = (
  ref: PremiseRef,
) => DependencyReviewReference[];

type SourceRange = Omit<
  Extract<DependencyReviewReference, { kind: "source" }>,
  "kind"
>;

function sourceReference({ path, commit, startLine, endLine }: SourceRange) {
  return { kind: "source" as const, path, commit, startLine, endLine };
}

function observationReference(ref: {
  sha256: string;
  originalPayloadSha256: string;
}) {
  return {
    kind: "receipt" as const,
    receiptId: ref.sha256,
    originalPayloadSha256: ref.originalPayloadSha256,
  };
}

function coversReference(
  proof: DependencyReviewReference,
  ref: DependencyReviewReference,
  revision: string,
) {
  if (ref.kind === "source")
    return (
      proof.kind === "source" &&
      proof.path === ref.path &&
      (proof.commit ?? revision) === (ref.commit ?? revision) &&
      proof.startLine <= ref.startLine &&
      ref.startLine <= ref.endLine &&
      ref.endLine <= proof.endLine
    );
  return (
    proof.kind === "receipt" &&
    proof.receiptId === ref.receiptId &&
    proof.originalPayloadSha256 === ref.originalPayloadSha256 &&
    dependencyRecordHash(proof.selection ?? null) ===
      dependencyRecordHash(ref.selection ?? null)
  );
}

async function readFindingSources(
  { directory, scope: { revision }, signal }: FindingContext,
  use: FindingInput,
) {
  const evidence = await Promise.all(
    use.evidence.map(async ({ supports, commit, ...range }) => ({
      ...(await readDependencySourceCitation(
        directory,
        commit ?? revision,
        range,
        signal,
      )),
      supports,
    })),
  );
  if (
    evidence.some(
      (ref) =>
        ref.commit !== revision &&
        ref.supports.some((fact) => fact !== "context"),
    )
  )
    fail(
      "Historical citations can explain a change. Cite the selected checkout for facts about its affected copy, use, or exclusion.",
    );
  return evidence;
}

type FindingContext = {
  capture?: Capture;
  directory: string;
  scope: Scope;
  signal: AbortSignal;
  records: ReadonlyMap<string, DependencyEvidenceRecord>;
  callerScope?: string;
  decidingPremiseEvidence: DecidingPremiseEvidence;
};

function identifier(value: string, pythonDistribution = false) {
  const parts = pythonDistribution ? value.split(pythonNameSeparator) : [value];
  const escaped = parts
    .map((part) => part.replace(/[.*+?^${}()|[\]\\]/gu, "\\$&"))
    .join(pythonNameSeparator.source);
  return new RegExp(
    `(?<![\\p{L}\\p{N}_/+~-]|[\\p{L}\\p{N}]\\.)${escaped}(?![\\p{L}\\p{N}_/+~-]|\\.[\\p{L}\\p{N}])`,
    pythonDistribution ? "iu" : "u",
  );
}

// pnpm puts the resolution in an importer field or in a package key.
// Peer suffixes describe the parent package and can mention unrelated versions.
function pnpmVersions(name: string, excerpt: string) {
  const versions: string[] = [];
  visit(parseDocument(excerpt), {
    Pair(_, { key, value }) {
      if (!isScalar(key) || typeof key.value !== "string") return;
      const id = key.value.replace(/^\//u, "");
      let version: unknown;
      if (id === name) {
        if (isMap(value)) version = value.get("version");
        else if (isScalar(value)) version = value.value;
      } else if (id.startsWith(name + "@") || id.startsWith(name + "/"))
        version = id.slice(name.length + 1);
      if (typeof version === "string")
        versions.push(version.split(/[(_]/u)[0]!);
    },
  });
  return versions;
}

// Keep each quoted version associated with its own dependency, even in a
// multi-package deployment reply or a multi-entry lockfile excerpt.
function packageVersions(pkg: { name: string; ecosystem?: string }) {
  const name = identifier(pkg.name, pkg.ecosystem === "PyPI");
  const nuget = pkg.ecosystem === "NuGet";
  const exact = new RegExp(`^${name.source}$`, nuget ? "iu" : name.flags);
  const inline = new RegExp(
    name.source +
      (pkg.ecosystem === "PyPI" ? String.raw`(?:[ \t]*\[[\w., \t-]+\])?` : "") +
      String.raw`(?:\s*(?:@|==?|:)[ \t]*|\s+version\b\s*(?:[:=]\s*)?|[ \t]+(?=v?\d|\())` +
      String.raw`["']?(?:\((v?\d[^\s,()]*)\)|([^\s"',;=(){}\[\]]+))`,
    exact.flags + "g",
  );
  // Yarn selectors state requested ranges. The next line gives the resolution.
  const yarn = new RegExp(
    String.raw`^"?${name.source}@.*:\r?\n[ \t]+version:?[ \t]+["']?([^\s"']+)`,
    name.flags + "gm",
  );
  return (quote: string, path?: string) => {
    if (pkg.ecosystem === "npm" && path?.endsWith("pnpm-lock.yaml"))
      return pnpmVersions(pkg.name, quote);
    const resolved = Array.from(quote.matchAll(yarn), (m) => m[1]!);
    const declarations: string[] = [];
    function collect(value: unknown, key = ""): void {
      const named =
        exact.test(key) ||
        (pkg.ecosystem === "npm" &&
          ("/" + key).endsWith(`/node_modules/${pkg.name}`));
      if (named && typeof value === "string") declarations.push(value);
      if (Array.isArray(value)) return value.forEach((entry) => collect(entry));
      if (!isRecord(value)) return;
      const version =
        (nuget ? value["resolved"] : undefined) ?? value["version"];
      const label = value["package"] ?? value["name"];
      if (
        typeof version === "string" &&
        (named || (typeof label === "string" && exact.test(label)))
      )
        resolved.push(version);
      for (const [field, child] of Object.entries(value)) collect(child, field);
    }

    const text = quote.trim().replace(/,$/u, "");
    const start = text.search(/[\[{]/u);
    const end = Math.max(text.lastIndexOf("}"), text.lastIndexOf("]"));
    try {
      // Cargo and Poetry use TOML. A JSON excerpt may be a single member.
      if (/^\s*name\s*=/mu.test(text)) collect(parseToml(text));
      else if (text.startsWith('"')) collect(JSON.parse(`{${text}}`));
      else if (start >= 0 && end > start)
        collect(JSON.parse(text.slice(start, end + 1)));
    } catch {
      // Partial excerpts can still contain inline pins.
    }
    // A resolved entry outranks a dependency requested by a sibling package.
    if (resolved.length) return resolved;
    const pins = Array.from(
      quote.matchAll(inline),
      (m) => m[1] ?? m[2]!.replace(/[.:]$/u, ""),
    );
    return pins.length ? pins : declarations;
  };
}

async function bindFindingEvidence<T extends FindingInput>(
  context: FindingContext,
  raw: T,
) {
  const {
    scope: { revision },
    records,
    callerScope,
    decidingPremiseEvidence,
  } = context;
  const use = structuredClone(raw);
  const evidence = await readFindingSources(context, use);
  // Match Git paths on the copy, leaving the claim and receipt selectors intact.
  function normalize(site: { path: string }) {
    site.path = portableRelativePath(site.path, "Git source path");
  }
  if ("proof" in use) {
    if (use.proof.sink) normalize(use.proof.sink.callSite);
    for (const condition of use.proof.conditions)
      for (const citation of condition.citations) normalize(citation);
    assertDependencyUseProofCitations(use.proof, evidence, use.location ?? ".");
  } else if (
    !evidence.length &&
    !use.observations.length &&
    !use.receiptSelections?.length &&
    !use.premises?.length
  )
    fail(
      "A coverage disposition requires original source, recorded evidence, or a current approved premise.",
    );
  const observations = use.observations.map((ref) => {
    if (
      ref.server === investigationServer &&
      ref.supports.some((s) => s === "running" || s === "access")
    )
      fail(
        "Local investigation tool results cannot establish that a deployment ran or accepted an external caller.",
      );
    const record = records.get(ref.sha256);
    if (
      !record ||
      record.server !== ref.server ||
      record.tool !== ref.tool ||
      !containsReplyQuote(record, ref.quote)
    )
      fail(
        `Cite a quote from the recorded reply for ${ref.server}/${ref.tool}.`,
      );
    if (record.tool === "read_mcp_resource")
      assertResourceQuote(record, ref.quote);
    return {
      ...ref,
      originalPayloadSha256: dependencyRecordHash(record.result),
    };
  });
  const quotes = (support: "running" | "access") =>
    observations
      .filter((r) => r.supports.includes(support))
      .map((r) => r.quote);
  const running = quotes("running"),
    access = quotes("access");
  const workload = use.place?.workload ?? use.location;
  const name = workload && workload !== "." ? identifier(workload) : undefined;
  for (const quote of running)
    if (!name?.test(quote) || !quote.split(/[^a-zA-Z0-9]+/u).includes(revision))
      fail("Quote the running workload and its full source revision together.");
  for (const quote of access)
    if (!name?.test(quote) || running.some((build) => build.includes(quote)))
      fail("Cite separate evidence of caller access to this workload.");
  if (use.place?.revision && use.place.revision !== revision)
    fail("The reported place revision must agree with the selected checkout.");
  if (use.place?.deploymentBasis === "observed" && !running.length)
    fail("An observed deployment requires a recorded running observation.");
  if (
    use.place?.deploymentBasis === "assumed_not_deployed" &&
    (!use.place.deploymentDetail ||
      !callerScope?.includes(use.place.deploymentDetail) ||
      running.length)
  )
    fail(
      "An assumption that the use is not deployed must identify the caller-supplied boundary.",
    );
  const selections: DependencyReceiptSelection[] = [
    ...(use.receiptSelections ?? []),
  ];
  function siteReference({
    path,
    line,
    commit = revision,
  }: {
    path: string;
    line: number;
    commit?: string;
  }) {
    return sourceReference({ path, commit, startLine: line, endLine: line });
  }
  const details: {
    field: string;
    ref: DependencyReviewReference;
    missing?: string;
  }[] = [];
  use.trace?.forEach((frame, i) => {
    if (frame.kind === "gap") return;
    const { site } = frame;
    normalize(site);
    details.push({
      field: `trace[${i}].site`,
      ref: siteReference(site),
    });
  });
  if ("proof" in use && use.proof.sink) {
    const { callSite, argument } = use.proof.sink;
    if (use.trace?.length || argument || callSite.commit)
      details.push({
        field: "proof.sink.callSite",
        ref: siteReference(callSite),
      });
  }
  use.services?.forEach((entry, i) =>
    entry.evidence.forEach((ref, j) => {
      if (ref.kind === "source") normalize(ref);
      details.push({ field: `services[${i}].evidence[${j}]`, ref });
    }),
  );
  if ("locations" in use)
    for (const site of use.locations) {
      normalize(site);
      const field = `candidate ${site.path}:${site.line}`;
      details.push({
        field,
        ref: siteReference(site),
        missing: `Cite the checked-out source for disposition ${field}.`,
      });
    }
  // Existing callers can bind a row from an observation by citing its original response and selector.
  for (const { ref } of details)
    if (
      ref.kind === "receipt" &&
      ref.selection &&
      observations.some(
        (r) =>
          r.sha256 === ref.receiptId &&
          r.originalPayloadSha256 === ref.originalPayloadSha256,
      ) &&
      !use.receiptSelections?.some((row) => row.receiptId === ref.receiptId)
    )
      selections.push({ receiptId: ref.receiptId, ...ref.selection });
  const boundReceipts = bindReceiptSelections(selections, (id) =>
    records.get(id),
  );
  const rowsByReceipt = Map.groupBy(boundReceipts, (row) => row.receiptId);
  const candidates: { key: string; ref: DependencyReviewReference }[] = [];
  if (details.length) {
    for (const range of evidence)
      candidates.push({
        key: dependencyRecordHash(range),
        ref: sourceReference(range),
      });
    for (const row of boundReceipts)
      candidates.push({
        key: selectedReceiptKey(row),
        ref: selectedReceiptReference(row),
      });
    for (const obs of observations)
      if (!rowsByReceipt.has(obs.sha256))
        candidates.push({ key: obs.sha256, ref: observationReference(obs) });
    for (const premise of use.premises ?? [])
      for (const ref of decidingPremiseEvidence(premise))
        candidates.push({ key: premiseKey(premise), ref });
  }
  const findingEvidence = details.map(({ field, ref, missing }) => {
    const keys = candidates
      .filter((c) => coversReference(c.ref, ref, revision))
      .map((c) => c.key);
    if (!keys.length) {
      if (missing) fail(missing);
      const ranges = new Set<string>();
      if (ref.kind === "source")
        for (const { ref: bound } of candidates)
          if (
            bound.kind === "source" &&
            bound.path === ref.path &&
            (bound.commit ?? revision) === (ref.commit ?? revision)
          )
            ranges.add(bound.startLine + "-" + bound.endLine);
      const allowed = ranges.size
        ? " Bound ranges for this path at this revision: " +
          [...ranges].slice(0, 8).join(", ") +
          (ranges.size > 8 ? " (additional ranges omitted)." : ".")
        : "";
      fail(
        `Unbound finding evidence at ${field}: ${JSON.stringify(ref)}.${allowed}` +
          " Cite a contained range at its Git revision, the exact selected original receipt and payload hash, or an approved premise that selected that evidence.",
      );
    }
    return { field, keys: [...new Set(keys)] };
  });
  const linkedObservations = observations.map((observation) => {
    const rows = rowsByReceipt.get(observation.sha256);
    if (!rows) return { ...observation, evidenceKeys: undefined };
    const evidenceKeys = rows
      .filter((row) => {
        const selected = selectedReceiptValue(
          records.get(row.receiptId)!,
          row.selection,
        );
        return containsJsonQuote(selected, observation.quote);
      })
      .map(selectedReceiptKey);
    if (!evidenceKeys.length)
      fail(
        "The quoted observation is outside this use's selected receipt rows.",
      );
    return { ...observation, evidenceKeys };
  });
  return {
    use,
    evidence,
    observations: linkedObservations,
    boundReceipts,
    findingEvidence,
    running,
    access,
  };
}

type ProposedUse = Proposal["uses"][number];

export function isPositiveUse({ verdict }: ProposedUse) {
  return verdict === "exploitable" || verdict === "potentially_exploitable";
}

export type AssessmentContext = FindingContext & {
  advisoryDetails: FrozenDependencyAdvisory[];
  // Hosted investigations also verify sink ranges and require unique condition labels.
  indexed?: IndexedStackPacket;
};

export async function verifyAssessment(
  context: AssessmentContext,
  item: { use: ProposedUse } | { disposition: DispositionInput },
): Promise<Extract<Claim["value"], { kind: "use" | "disposition" }>> {
  return "use" in item
    ? { kind: "use", use: await verifyProposedUse(context, item.use) }
    : {
        kind: "disposition",
        disposition: await verifyProposedDisposition(context, item.disposition),
      };
}

export function verifyProposedUse(
  context: AssessmentContext,
  use: ProposedUse,
) {
  const { scope, indexed, advisoryDetails } = context;
  const {
    version,
    proof: { conditions },
  } = use;
  const pkg = { name: scope.component, ecosystem: scope.ecosystem };
  let affected =
    version && use.embeddedComponent === undefined
      ? affectedByFrozenVersion(pkg, version, advisoryDetails)
      : undefined;
  if (indexed && version && affected === undefined) {
    const ranges = [...indexed.sinks.values()].filter((s) =>
      matchesSink(
        s,
        use.embeddedComponent ?? scope.component,
        use.proof.sink?.function,
      ),
    );
    if (ranges.length)
      affected = anyAffected(
        ranges.map((s) =>
          affectedSinkVersion(s, version, indexed.packet.sinks),
        ),
      );
  }
  if (
    indexed &&
    new Set(conditions.map((c) => c.label)).size !== conditions.length
  )
    fail("Each advisory condition must have one disposition.");

  return validateDraftFinding({ ...context, use, affectedVersion: affected });
}

type DispositionInput = z.infer<typeof proposedDisposition>;
export async function verifyProposedDisposition(
  options: FindingContext,
  raw: DispositionInput,
) {
  const { scope, callerScope } = options;
  const bound = await bindFindingEvidence(options, raw);
  const input = bound.use;
  if (options.capture) verifyAttribution(options.capture, bound.boundReceipts);
  // Every review receives the effective caller scope, including the default production
  // boundary. Only an operator-supplied scope can support a deployment assumption.
  if (
    input.classification &&
    (input.kind !== "dismissed" ||
      !(callerScope ?? defaultDependencyCallerScope).trim())
  )
    fail(
      "A test-only dismissal requires a caller scope and an observed caller.",
    );
  if (input.kind === "dismissed" && !input.locations.length)
    fail("A dismissal must identify an observed dependency candidate.");
  return {
    ...input,
    location: input.location ?? ".",
    revision: scope.revision,
    evidence: bound.evidence,
    observations: bound.observations,
    boundReceipts: bound.boundReceipts,
    findingEvidence: bound.findingEvidence,
  };
}
export type VerifiedDisposition = Awaited<
  ReturnType<typeof verifyProposedDisposition>
>;

export async function validateDraftFinding(
  options: FindingContext & {
    use: ProposedUse;
    affectedVersion?: boolean;
  },
) {
  const { scope, affectedVersion, capture } = options;
  const {
    use,
    evidence,
    observations,
    boundReceipts,
    findingEvidence,
    running,
    access,
  } = await bindFindingEvidence(options, options.use);
  const revision = scope.revision;
  const component = use.embeddedComponent ?? scope.component;
  const embedded = use.embeddedComponent !== undefined;
  const location = use.location ?? ".";
  const pkg = {
    name: component,
    ecosystem: embedded ? undefined : scope.ecosystem,
  };
  if (capture)
    verifyAttribution(capture, boundReceipts, {
      ...use,
      pkg,
      revision,
      evidence,
    });
  if (running.length && use.version) {
    const versions = packageVersions(pkg);
    const deployed = running.flatMap((quote) => versions(quote));
    // Build pins can fill an omitted version, but cannot override a running copy.
    const copies = deployed.length
      ? deployed
      : [...evidence, ...observations].flatMap((ref) => {
          if (!ref.supports.includes("affected_copy")) return [];
          return "quote" in ref
            ? versions(ref.quote)
            : versions(ref.excerpt, ref.path);
        });
    const selected = use.version;
    if (
      !copies.some(
        (v) => v === selected || v.replace(/^(?:v|==)(?=\d)/u, "") === selected,
      )
    )
      fail(
        "Cite the package and selected version in the running build or its affected_copy evidence. Use an exact package@version pin or the complete resolved lockfile entry.",
      );
  }
  const facts = new Set(evidence.flatMap((ref) => ref.supports));
  if (
    use.verdict !== "ruled_out" &&
    use.proof.conditions.some((c) => c.status === "ruled_out")
  )
    fail(
      "A disproved necessary condition requires a ruled-out use. If an alternative remains possible, leave that condition unresolved.",
    );
  if (isPositiveUse(use)) {
    if (!embedded && affectedVersion === false)
      fail(
        `The frozen advisory excludes version ${use.version} of ${component}.`,
      );
    if (
      !use.proof.sink ||
      !facts.has("affected_use") ||
      (use.version !== null &&
        !facts.has("affected_copy") &&
        !observations.some((record) =>
          record.supports.includes("affected_copy"),
        ))
    )
      fail(
        "Cite the applicable call site and the evidence for any selected version.",
      );
  }
  if (use.verdict === "exploitable") {
    if (
      !use.version ||
      !facts.has("attacker_control") ||
      !use.proof.conditions.length ||
      use.proof.conditions.some((c) => c.status !== "met") ||
      !running.length ||
      !access.length
    )
      fail(
        "An exploitable use needs cited attacker control, all advisory conditions met, and observations of this running workload and caller access.",
      );
  }
  for (const support of ["running", "access"] as const) {
    const keys = observations.flatMap((r) =>
      r.supports.includes(support) ? (r.evidenceKeys ?? [r.sha256]) : [],
    );
    if (keys.length)
      findingEvidence.push({
        field: support === "running" ? "running build" : "caller access",
        keys,
      });
  }
  if (use.verdict === "ruled_out") {
    const disproved = use.proof.conditions.filter(
      (c) => c.status === "ruled_out",
    );
    const supported = disproved.some((c) =>
      c.citations.some((line) =>
        evidence.some(
          (ref) =>
            ref.supports.includes("exclusion") &&
            containsLine(ref, line.path, line.line),
        ),
      ),
    );
    if (
      !facts.has("exclusion") ||
      (!(affectedVersion === false && !embedded) && !supported)
    )
      fail(
        "Ruling out a use needs a verified fixed dependency selection or an exclusion citation for a disproved advisory condition.",
      );
  }
  if (
    (use.verdict === "unknown" || use.verdict === "potentially_exploitable") &&
    !use.remainingQuestions.length
  )
    fail("An unresolved use must identify the missing deciding fact.");
  return {
    ...use,
    evidence,
    observations,
    ...(boundReceipts.length && { boundReceipts }),
    ...(findingEvidence.length && { findingEvidence }),
    location,
    component,
    revision,
  };
}

export type VerifiedUse = Awaited<ReturnType<typeof validateDraftFinding>>;
type ReviewClaim =
  | Premise
  | { kind: "use"; use: VerifiedUse }
  | {
      kind: "disposition";
      disposition: VerifiedDisposition;
    }
  | { kind: "coverage"; limitations: string[] };
export type Claim = StoredClaim<ReviewClaim>;
export class DependencyReviewRejection extends CodexSecurityError {}

function findingSelectionProblem({ id, value }: Claim, decision: Decision) {
  if (!decision.approved) return;
  const missing = claimFinding(value)
    ?.findingEvidence?.filter(
      ({ keys }) => !keys.some((key) => decision.evidenceKeys.includes(key)),
    )
    .map(({ field }) => field);
  if (missing?.length)
    return `Approval of ${id} requires evidence for ${missing.join(", ")}. Select a key from each findingEvidence entry or reject the claim.`;
}

function claimSelections({ value }: Claim) {
  const evidence = value.kind === "premise" ? value : claimFinding(value);
  return evidence?.boundReceipts ?? [];
}

export function claimInputs(claim: Claim) {
  const v = claim.value;
  const finding = claimFinding(v);
  const sources = v.kind === "premise" ? v.sources : (finding?.evidence ?? []);
  const selected = claimSelections(claim);
  const projected = new Set(selected.map((row) => row.receiptId));
  const wholeReceiptIds =
    v.kind === "premise"
      ? v.receiptIds
      : (finding?.observations ?? [])
          .map((r) => r.sha256)
          .filter((id) => !projected.has(id));
  const citedSources = sources.map((source) => ({
    id: dependencyRecordHash(source),
    source,
  }));
  const receiptKeys = [
    ...new Set([...wholeReceiptIds, ...selected.map(selectedReceiptKey)]),
  ];
  const dependencies = claimDependencies(claim);
  // Offer exactly the keys we accept when the reviewer replies.
  const keys = new Set([
    ...citedSources.map(({ id }) => id),
    ...receiptKeys,
    ...dependencies.map(premiseKey),
  ]);
  return {
    sources: citedSources,
    wholeReceiptIds,
    receiptKeys,
    selected,
    dependencies,
    keys,
  };
}

// A rejected correction must not hide the use that a later correction replaces.
export function previousApprovedUse(store: DependencyAttemptStore, id: string) {
  const revision = store.get<number>("approved-use", id);
  if (revision === undefined) return;
  const previous = store.claim<ReviewClaim>(id, revision);
  if (previous?.value.kind === "use")
    return { ...reference(previous), payload: previous.value };
}

export function prepareClaimReview(
  store: DependencyAttemptStore,
  records: Receipts,
  outstanding: Claim[],
) {
  const fits = byteBudget(24_000);
  const receiptIds = new Set<string>();
  const projectedIds = new Set<string>();
  const claims = outstanding.map((c) => {
    const inputs = claimInputs(c);
    const { selected } = inputs;
    for (const id of inputs.wholeReceiptIds) receiptIds.add(id);
    for (const row of selected) projectedIds.add(row.receiptId);
    return {
      ...reference(c),
      payload: c.value,
      previousUse:
        c.revision > 1 ? previousApprovedUse(store, c.id) : undefined,
      availableEvidenceKeys: [...inputs.keys],
      ...(selected.length && {
        receiptSelections: selected.map((row) => {
          const value = selectedReceiptValue(
            records.get(row.receiptId)!,
            row.selection,
          );
          const size = Buffer.byteLength(JSON.stringify(value));
          const inline = size <= 4000 && fits(value);
          return {
            id: selectedReceiptKey(row),
            ...selectedReceiptReference(row),
            ...(inline
              ? { result: value }
              : {
                  instructions:
                    "Read the original row with read-evidence using its receiptId as id and this selection.",
                }),
          };
        }),
      }),
      sources: inputs.sources,
      dependencies: inputs.dependencies,
    };
  });
  const reviewsCoverage = outstanding.some((c) => c.value.kind === "coverage");

  const approvals = new Map<string, Decision | undefined>();
  const previous: Claim[] = [];
  if (reviewsCoverage) {
    const ids = new Set(outstanding.map((c) => c.id));
    for (const claim of store.claims<ReviewClaim>()) {
      if (
        !ids.has(claim.id) &&
        claimFinding(claim.value) &&
        currentApproval(store, claim, approvals)
      )
        previous.push(claim);
    }
  }
  const prerequisites = [...outstanding, ...previous].flatMap(
    claimDependencies,
  );
  const approved = [
    ...previous,
    ...approvedPremises(store, prerequisites, "all", approvals),
  ];
  // Coverage review sees remaining external receipts, but a selected row
  // must not implicitly include the whole result it came from.
  if (reviewsCoverage) {
    for (const c of approved)
      for (const row of claimSelections(c)) projectedIds.add(row.receiptId);
    for (const record of records.values())
      if (
        record.server !== investigationServer &&
        !projectedIds.has(record.sha256)
      )
        receiptIds.add(record.sha256);
  }
  return {
    claims,
    approvedClaims: approved.map((c) => ({
      ...reference(c),
      payload: c.value,
      decision: currentApproval(store, c, approvals),
    })),
    evidence: evidencePreviews(
      [...receiptIds].map((id) => records.get(id)!),
      fits,
    ),
  };
}

/** A malformed reply invalidates the batch. A concurrent edit only supersedes its own decision. */
export function approveDependencyClaims(
  store: DependencyAttemptStore,
  claims: Claim[],
  decisions: Decision[],
  rejectQueued?: RejectClaim,
) {
  const expected = new Map(claims.map((claim) => [claim.id, claim]));
  const rejected = new Map<Claim, string>();
  store.transaction(() => {
    for (const decision of decisions) {
      const claim = expected.get(decision.id);
      if (!claim || !sameRevision(claim, decision))
        fail("Unexpected or repeated claim revision: " + decision.id);
      expected.delete(claim.id);
      const current = store.claim<ReviewClaim>(claim.id);
      if (!current || !sameRevision(current, claim)) {
        rejected.set(
          claim,
          "Independent review does not match the current claim revisions.",
        );
        continue;
      }
      const inputs = claimInputs(claim);
      const reason = premiseProblem(store, inputs.dependencies);
      if (reason) {
        rejected.set(claim, reason);
        continue;
      }
      const allowed = inputs.keys;
      if (
        new Set(decision.evidenceKeys).size !== decision.evidenceKeys.length ||
        decision.evidenceKeys.some((key) => !allowed.has(key)) ||
        (decision.approved && allowed.size > 0 && !decision.evidenceKeys.length)
      )
        fail(
          "Reviewer must select the deciding evidence from this claim's original evidence or approved premises: " +
            claim.id,
        );
      const problem = findingSelectionProblem(claim, decision);
      if (problem) fail(problem);
      store.set("dependency-review", claim.id, decision);
      if (!decision.approved)
        rejected.set(
          claim,
          "Independent review rejected " + claim.id + ": " + decision.reason,
        );
      else if (claim.value.kind === "use" && claim.id.startsWith("assessment:"))
        store.set("approved-use", claim.id, claim.revision);
    }
    if (expected.size)
      fail("Missing decisions for " + [...expected.keys()].join(", "));
  });
  if (rejectQueued)
    rejected.forEach((reason, claim) => rejectQueued(claim, reason));
  else if (rejected.size)
    throw new DependencyReviewRejection([...rejected.values()].join("\n"));
}

// Approval requires every prerequisite. Only the edges selected by the reviewer
// contribute deciding evidence. Both views preserve first-visit order.
function approvedPremises(
  store: DependencyAttemptStore,
  refs: PremiseRef[],
  edges: "all" | "deciding" = "all",
  approvals = new Map<string, Decision | undefined>(),
) {
  const visited = new Map<string, Claim>();
  function visit(ref: PremiseRef) {
    const key = premiseKey(ref);
    if (visited.has(key)) return;
    assertReviewedPremises(store, [ref], approvals);
    const row = store.claim<ReviewClaim>(ref.id, ref.revision)!;
    visited.set(key, row);
    const keys = approvals.get(key)!.evidenceKeys;
    for (const dep of claimDependencies(row))
      if (edges === "all" || keys.includes(premiseKey(dep))) visit(dep);
  }
  refs.forEach(visit);
  return [...visited.values()];
}

type Receipts = ReadonlyMap<string, DependencyEvidenceRecord>;

export function selectedPremises(
  store: DependencyAttemptStore,
  records: Receipts,
  refs: PremiseRef[],
  approvals = new Map<string, Decision | undefined>(),
) {
  const rows = approvedPremises(store, refs, "deciding", approvals);
  return premiseEvidence(
    rows,
    records,
    (row) => new Set(approvals.get(premiseKey(row))!.evidenceKeys),
  );
}

export function premiseEvidence(
  rows: Claim[],
  records: Receipts,
  selected: (row: Claim) => ReadonlySet<string>,
) {
  const evidence: DependencyReviewReference[] = [];
  for (const row of rows) {
    if (row.value.kind !== "premise") continue;
    const keys = selected(row);
    for (const ref of row.value.sources)
      if (keys.has(dependencyRecordHash(ref)))
        evidence.push(sourceReference(ref));
    for (const projection of row.value.boundReceipts ?? [])
      if (keys.has(selectedReceiptKey(projection)))
        evidence.push(selectedReceiptReference(projection));
    for (const id of new Set(row.value.receiptIds))
      if (keys.has(id))
        evidence.push({
          kind: "receipt",
          receiptId: id,
          originalPayloadSha256: dependencyRecordHash(records.get(id)!.result),
        });
  }
  return { claims: rows.map(reference), evidence };
}

type SelectedPremises = ReturnType<typeof selectedPremises>;

function reportedSite<T extends { commit?: string }>(
  site: T,
  revision: string,
) {
  return { ...site, commit: site.commit ?? revision };
}

function publishedFindingEvidence(
  use: VerifiedUse | VerifiedDisposition,
  claim: Claim,
  keys: ReadonlySet<string>,
  selected: SelectedPremises,
) {
  // Review binds an omitted source revision to this checkout. Preserve that
  // binding in each nested citation without mutating the original claim.
  function published<T extends { evidence: DependencyReviewReference[] }>(
    item: T,
  ) {
    return {
      ...item,
      evidence: item.evidence.map((ref) =>
        ref.kind === "source" ? reportedSite(ref, use.revision) : ref,
      ),
    };
  }
  const premiseEvidence = selected.evidence;
  const decidingEvidence: DependencyReviewReference[] = [
    ...use.evidence
      .filter((ref) => keys.has(dependencyRecordHash(ref)))
      .map(sourceReference),
    ...use.observations
      .filter((ref) => !ref.evidenceKeys && keys.has(ref.sha256))
      .map(observationReference),
    ...(use.boundReceipts ?? [])
      .filter((row) => keys.has(selectedReceiptKey(row)))
      .map(selectedReceiptReference),
    ...premiseEvidence,
  ];
  const evidence = use.evidence.map(
    ({ path, commit, startLine, endLine, supports }) => ({
      path,
      commit,
      startLine,
      endLine,
      supports: supports.filter(
        (s) => s === "affected_copy" || s === "affected_use",
      ),
    }),
  );
  const key = (ref: (typeof evidence)[number]) =>
    JSON.stringify([ref.path, ref.commit, ref.startLine, ref.endLine]);
  const ranges = new Set(evidence.map(key));
  for (const ref of premiseEvidence) {
    if (ref.kind !== "source") continue;
    const range = {
      path: ref.path,
      commit: ref.commit ?? use.revision,
      startLine: ref.startLine,
      endLine: ref.endLine,
      supports: [],
    };
    const rangeKey = key(range);
    if (!ranges.has(rangeKey)) {
      evidence.push(range);
      ranges.add(rangeKey);
    }
  }
  return {
    evidence,
    trace: (use.trace ?? []).map((frame) =>
      frame.kind === "gap"
        ? frame
        : { ...frame, site: reportedSite(frame.site, use.revision) },
    ),
    observations: use.observations.map((ref) => ({
      server: ref.server,
      tool: ref.tool,
      sha256: ref.sha256,
      record: ref.quote,
      supports: ref.supports.filter(
        (s) => s === "running" || s === "access" || s === "affected_copy",
      ),
    })),
    decidingEvidence: [
      ...new Map(
        decidingEvidence.map((ref) => [dependencyRecordHash(ref), ref]),
      ).values(),
    ],
    conclusionClaim: reference(claim),
    ...(selected.claims.length && { supportingClaims: selected.claims }),
    services: (use.services ?? []).map(published),
  };
}

export function reportedDisposition(
  disposition: VerifiedDisposition,
  claim: Claim,
  keys: ReadonlySet<string>,
  selected: SelectedPremises,
) {
  const { kind, reason, location, locations, place, handoff, classification } =
    disposition;
  return {
    kind,
    reason,
    location,
    ...(locations.length && { locations }),
    ...(place && { place }),
    ...(handoff && { handoff }),
    ...(classification && { classification }),
    ...publishedFindingEvidence(disposition, claim, keys, selected),
  };
}

export function reportedDeployment(use: VerifiedUse) {
  const runningQuotes = use.observations
    .filter((ref) => ref.supports.includes("running"))
    .map((ref) => ref.quote);
  const running = runningQuotes.length > 0;
  const deploymentBasis =
    use.place?.deploymentBasis === "configured"
      ? ("configured" as const)
      : ("unknown" as const);
  return {
    deployment: running ? ("confirmed" as const) : deploymentBasis,
    place: {
      kind: "unknown" as const,
      environment: null,
      artifact: null,
      observationWindow: null,
      deploymentBasis,
      deploymentDetail: running ? runningQuotes.join("\n") : null,
      dependencySelection: use.version,
      patch: null,
      ...use.place,
      ...(running && { deploymentBasis: "observed" as const }),
      revision: use.revision,
      unresolvedQuestions: [
        ...new Set([
          ...use.remainingQuestions,
          ...(use.place?.unresolvedQuestions ?? []),
        ]),
      ],
    },
  };
}

export function reportedUse(
  use: VerifiedUse,
  claim: Claim,
  evidenceKeys: readonly string[],
  selected: SelectedPremises = { evidence: [], claims: [] },
) {
  const { deployment, place } = reportedDeployment(use);
  const { proof } = use;
  const sink = proof.sink;
  return {
    location: use.location,
    component: use.component,
    version: use.version,
    verdict: use.verdict,
    reason: use.reason,
    deployment,
    ...publishedFindingEvidence(use, claim, new Set(evidenceKeys), selected),
    place,
    proof:
      use.trace?.length && sink
        ? {
            ...proof,
            sink: {
              ...sink,
              callSite: reportedSite(sink.callSite, use.revision),
            },
          }
        : proof,
  };
}

/** Read claims, approvals and their prerequisites in one consistent snapshot. */
export function publishApprovedClaims(
  store: DependencyAttemptStore,
  conclusions: Claim[],
  context: {
    records: Receipts;
    failures: Receipts;
  },
) {
  const { records, failures } = context;
  return store.read(() => {
    const approvals = new Map<string, Decision | undefined>();
    const premises = approvedPremises(
      store,
      conclusions.flatMap(claimDependencies),
      "all",
      approvals,
    );
    const uses: ReturnType<typeof reportedUse>[] = [];
    const dispositions: ReturnType<typeof reportedDisposition>[] = [];
    const sources = new Map<
      string,
      ReturnType<typeof claimInputs>["sources"][number]["source"]
    >();
    // Commands may include unrelated output. Publish only the ones a claim cites.
    const receipts = new Map<string, unknown>(failures);
    for (const [id, record] of records)
      if (!isCommandEvidence(record)) receipts.set(id, record);
    const claims = [...premises, ...conclusions].map((claim) => {
      const review = currentApproval(store, claim, approvals);
      if (!review)
        throw new DependencyReviewRejection(
          "Missing current approval for " + claim.id,
        );

      const { value } = claim;
      const inputs = claimInputs(claim);
      const keys = new Set(review.evidenceKeys);
      for (const { id, source } of inputs.sources) sources.set(id, source);
      for (const id of inputs.wholeReceiptIds) {
        const record = records.get(id);
        if (record && isCommandEvidence(record)) receipts.set(id, record);
      }
      for (const row of inputs.selected) {
        const key = selectedReceiptKey(row);
        if (keys.has(key))
          receipts.set(key, {
            ...row,
            result: selectedReceiptValue(
              records.get(row.receiptId)!,
              row.selection,
            ),
          });
      }

      if (value.kind === "use" || value.kind === "disposition") {
        const selected = selectedPremises(
          store,
          records,
          inputs.dependencies.filter((ref) => keys.has(premiseKey(ref))),
          approvals,
        );
        if (value.kind === "use") {
          uses.push(
            reportedUse(value.use, claim, review.evidenceKeys, selected),
          );
        } else {
          dispositions.push(
            reportedDisposition(value.disposition, claim, keys, selected),
          );
        }
      }
      return {
        ...reference(claim),
        state: "approved" as const,
        payload: value,
        dependencies: inputs.dependencies,
        decision: {
          reason: review.reason,
          evidenceKeys: review.evidenceKeys,
        },
        evidence: {
          sourceIds: inputs.sources.map(({ id }) => id),
          receiptIds: inputs.receiptKeys.filter(
            (key) => !key.startsWith("receipt:") || keys.has(key),
          ),
        },
      };
    });
    return {
      findings: uses,
      dispositions,
      claims,
      evidence: {
        sources: Object.fromEntries(sources),
        receipts: Object.fromEntries(receipts),
      },
    };
  });
}
