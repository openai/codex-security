import {
  prepareContinuumSubmissions,
  type ContinuumReceipt,
} from "./continuum-submissions.js";
import { repositoryFilePath } from "./scanner-import.js";
import { errorMessage } from "./errors.js";
import { compareTimestamps } from "./timestamps.js";
import { validationBatch, validationRecord } from "./validation-batch.js";
import { asRecord } from "./record.js";
import {
  continuumClient,
  continuumCommand,
  type ContinuumClient,
  type ContinuumRequest,
} from "./continuum-collector.js";
import {
  continuumObservations,
  type ContinuumObservation,
  linkedIssueId,
  selectFindingValidationArtifact,
} from "./continuum-validation-evidence.js";
import type { Finding } from "./models.js";
import { resourceNames } from "./validation-provider-report.js";
import {
  type ValidationProvider,
  type ValidationProviderAssessment,
  type ValidationProviderContext,
  type ValidationBasis,
  type ValidationResultScope,
  unavailableAssessment,
  validationText as text,
} from "./validation-provider.js";

const TERMINAL_WITHOUT_ISSUE = new Set(["DISCARDED", "NOT_PURSUED"]);
type Submission = ContinuumReceipt & {
  issueId?: string;
  issueArn?: string;
  issueUnlinked?: true;
  // A retry can leave and return to the same issue before polling ends.
  issueChanged?: true;
  provisional?: PollResult;
};

class ScoreReadError extends Error {}
const scoreTimeout =
  "Continuum timed out waiting for an unambiguous linked issue score. Retry validation to refresh the score.";

export type ContinuumAwsLauncher = (
  operation: string,
  args: readonly string[],
  signal?: AbortSignal,
) => Promise<Record<string, unknown>>;

export interface ContinuumValidationOptions {
  environmentId: string;
  awsProfile?: string;
  awsRegion?: string;
  /** Send each finding’s local validation method and summary to AWS. Defaults to false. */
  includeLocalValidation?: boolean;
  waitMinutes?: number;
  consoleBaseUrl?: string;
  launcher?: ContinuumAwsLauncher;
  now?: () => Date;
  delay?: (milliseconds: number, signal?: AbortSignal) => Promise<void>;
}

type AnyFinding = Finding | Record<string, unknown>;

function continuumIssueUrl(
  { environmentId, consoleBaseUrl }: ContinuumValidationOptions,
  { issueId, issueArn }: Submission,
): string | undefined {
  const region = /^arn:[^:]+:continuum:([a-z0-9-]+):/u.exec(
    issueArn ?? "",
  )?.[1];
  if (!issueId || !region) return;
  const base =
    consoleBaseUrl ?? `https://${region}.console.aws.amazon.com/continuum`;
  return `${base.replace(/\/$/u, "")}/environments/${encodeURIComponent(environmentId)}/code-vulnerabilities/issues/${encodeURIComponent(issueId)}?region=${region}`;
}

function object(value: unknown): Record<string, unknown> {
  return asRecord(value) ?? {};
}

function safeText(value: unknown, limit = 320): string {
  return (text(value) ?? "not returned").replace(/\s+/gu, " ").slice(0, limit);
}

function severityLevel(finding: AnyFinding): string {
  const raw = finding["severity"];
  return (text(object(raw)["level"]) ?? text(raw) ?? "unknown").toLowerCase();
}

function occurrence(finding: AnyFinding): string {
  return (
    text(finding["occurrenceId"]) ??
    text(finding["findingId"]) ??
    text(finding["id"]) ??
    "supplied-finding"
  );
}

const locationPriorities = new Map([
  ["sink", 0],
  ["outcome", 0],
  ["root_control", 0],
  ["vulnerable", 0],
  ["source", 3],
  ["user_input", 3],
  ["entrypoint", 4],
]);

// OCSF assigns IDs 1–5 in order of severity, with 0 for unknown.
const severities = ["informational", "low", "medium", "high", "critical"];

function affectedCode(finding: AnyFinding) {
  const { codeEvidence, locations: broad } = finding;
  const detailed = Array.isArray(codeEvidence) ? codeEvidence : [];
  const rows = [...detailed, ...(Array.isArray(broad) ? broad : [])];
  if (!rows.length) {
    const suppliedLocation = text(finding["location"]);
    const path = text(finding["path"] ?? finding["filePath"]);
    if (path) {
      rows.push({
        path,
        startLine: finding["lineNumber"],
        endLine: finding["endLine"],
      });
    } else if (suppliedLocation) {
      const range = /^(.*?):(\d+)(?:-(\d+))?$/u.exec(suppliedLocation);
      rows.push({
        path: range?.[1] ?? suppliedLocation,
        startLine: range ? Number(range[2]) : undefined,
        endLine: range ? Number(range[3] ?? range[2]) : undefined,
      });
    }
  }

  const locations = [];
  for (const [index, raw] of rows.entries()) {
    const row = object(raw);
    const path =
      repositoryFilePath(row["path"]) ?? repositoryFilePath(row["filePath"]);
    const role = (text(row["role"]) ?? "").toLowerCase();
    const start =
      typeof row["startLine"] === "number" ? row["startLine"] : undefined;
    const end = typeof row["endLine"] === "number" ? row["endLine"] : undefined;
    const priority =
      locationPriorities.get(role) ?? (index < detailed.length ? 2 : 5);
    if (path) locations.push({ priority, path, start, end });
  }
  return locations
    .sort((a, b) => a.priority - b.priority)
    .map(({ path, start, end }) => ({
      file: { name: path.split("/").at(-1), path, type_id: 1 },
      ...(start !== undefined && { start_line: start }),
      ...((end ?? start) !== undefined && { end_line: end ?? start }),
    }));
}

/** Convert a code finding to sink-first OCSF 2002. */
export function findingToOcsf(
  finding: AnyFinding,
  now = new Date(),
  includeLocalValidation = false,
): Record<string, unknown> {
  const id = occurrence(finding);
  const title = text(finding["title"]) ?? id;
  let summary = text(finding["summary"]) ?? title;
  if (includeLocalValidation === true) {
    const validation = object(finding["validation"]);
    for (const field of ["method", "summary"]) {
      const value = validation[field];
      if (typeof value === "string" && /\S/u.test(value))
        summary += `\n\nCodex local validation ${field}\n${value}`;
    }
  }
  const affected = affectedCode(finding);
  if (affected.length === 0)
    throw new Error(`${id} has no code location with real lines`);
  const cwes = object(finding["taxonomy"])["cwe"];
  const firstCwe = Array.isArray(cwes) ? text(cwes[0]) : text(cwes);
  const vulnerability: Record<string, unknown> = {
    title,
    desc: summary,
    affected_code: affected,
    ...(firstCwe
      ? { cwe: { uid: firstCwe, caption: firstCwe } }
      : { advisory: { uid: id, classification: "Codex Security finding" } }),
  };
  const document = {
    activity_id: 1,
    category_uid: 2,
    class_uid: 2002,
    cloud: { provider: "AWS" },
    finding_info: { uid: id, title, desc: summary },
    metadata: {
      product: {
        name: "Codex Security",
        vendor_name: "OpenAI",
        version: "validation-provider/1",
      },
      version: "1.9.0",
    },
    message: summary,
    osint: [{ type_id: 0, value: "Codex Security finding" }],
    severity_id: severities.indexOf(severityLevel(finding)) + 1,
    time: now.getTime(),
    type_uid: 200201,
    vulnerabilities: [vulnerability],
  };
  if (/^.{65537}/su.test(summary))
    throw new Error("Continuum descriptions are limited to 65,536 characters.");
  if (Buffer.byteLength(JSON.stringify(document)) > 256 * 1024)
    throw new Error("Continuum OCSF document exceeds 256 KiB.");
  return document;
}

function evidenceRows(artifact: Record<string, unknown>) {
  const signals = asRecord(object(artifact["body"])["prevalidationSignals"])?.[
    "signals"
  ];
  return Array.isArray(signals) ? signals.map(object) : [];
}

function createdAt(artifact: Record<string, unknown>) {
  const time = text(artifact["createdAt"]) ?? "";
  return Number.isFinite(Date.parse(time)) ? time : "";
}

function linkedScore(
  issue: Record<string, unknown>,
  proof: Record<string, unknown>,
  score: Record<string, unknown>,
): boolean {
  const validated = createdAt(proof);
  const scored = createdAt(score);
  const updated = text(issue["updatedAt"]) ?? "";
  if (!(
    compareTimestamps(validated, scored) <= 0 &&
    compareTimestamps(scored, updated) <= 0
  ))
    return false;
  const rows = evidenceRows(score);
  if (
    rows.some(
      ({ subjectRef }) =>
        typeof subjectRef !== "string" ||
        (subjectRef !== issue["issueId"] && subjectRef !== issue["issueArn"]),
    )
  )
    return false;
  const signals = rows.filter((row) => row["dimension"] === "EXPLOITABILITY");
  const reference = object(signals[0]?.["exploitability"]);
  return (
    signals.length === 1 &&
    reference["sourceValidationArtifactId"] === proof["artifactId"] &&
    reference["verdict"] === validationOutcome(proof).verdict
  );
}

function basisLabel(value: unknown): ValidationBasis {
  const raw = text(value);
  if (!raw) return "INFERRED";
  const known = raw.toUpperCase();
  return ["GRAPH", "CODE", "FINDING", "INFERRED"].includes(known)
    ? known
    : safeText(raw, 80);
}

function scoreDetails(score: Record<string, unknown>) {
  const rows = evidenceRows(score);
  const band = (dimension: string, key: string) => {
    const row = rows.find((row) => text(row["dimension"]) === dimension);
    return text(object(row?.["computed"])[key]);
  };
  const likelihoodBand = band("LIKELIHOOD_ASSESSMENT", "likelihoodBand");
  const impactBand = band("IMPACT_ASSESSMENT", "impactBand");
  const factors =
    likelihoodBand && impactBand
      ? `likelihood ${safeText(likelihoodBand, 80)} × impact ${safeText(impactBand, 80)}`
      : "likelihood and impact not returned";
  const likelihood = rows.find(
    (row) => row["dimension"] === "LIKELIHOOD_ASSESSMENT",
  );
  const row = object(
    object(likelihood?.["preconditions"])["reachableFromAttacker"],
  );
  const value = typeof row["value"] === "boolean" ? row["value"] : undefined;
  const basis = basisLabel(row["basis"]);
  const body = object(score["body"]);
  const graphState = text(
    body["graphStatus"] ?? object(body["prevalidationSignals"])["graphStatus"],
  );
  const caution =
    basis === "GRAPH" &&
    value === false &&
    graphState &&
    /empty|degraded|unavailable/iu.test(graphState)
      ? " Continuum reports an empty or degraded graph."
      : "";
  const signal =
    row["value"] === undefined
      ? "No issue reachability signal was returned."
      : `Basis: ${basis} — reachableFromAttacker: ${value ?? "unknown"} (${safeText(resourceNames(text(row["reason"]) ?? ""), 180)}).${caution}`;
  return { rows, factors, value, basis, signal };
}

function validationBody(artifact: Record<string, unknown>) {
  const body = object(artifact["body"]);
  return object(body["validationEvidence"] ?? body);
}

interface ContinuumOutcome {
  verdict: string;
  terminalStatus?: string;
  statusMessage?: string;
  disposition: ValidationProviderAssessment["disposition"];
  unavailable?: string;
}

function validationOutcome(
  artifact: Record<string, unknown>,
): ContinuumOutcome {
  const validation = validationBody(artifact);
  const verdict =
    text(validation["exploitable"]) ?? text(validation["verdict"]) ?? "UNKNOWN";
  const terminalStatus = text(validation["terminalStatus"]);
  // Older artifacts can carry an explicit verdict without a run status.
  const conclusive =
    (terminalStatus === undefined || terminalStatus === "COMPLETED") &&
    (verdict === "EXPLOITABLE" || verdict === "NOT_EXPLOITABLE");
  const failed =
    terminalStatus === "FAILED" || terminalStatus === "NO_SOURCE_AVAILABLE";
  return {
    verdict,
    terminalStatus,
    disposition: conclusive ? "reportable" : "deferred",
    ...(failed && {
      unavailable: `Continuum validation ended with ${terminalStatus}.`,
    }),
  };
}

async function* issueArtifacts(
  client: ContinuumClient,
  issueId: string,
  kind: "VALIDATION_EVIDENCE" | "EVIDENCE",
) {
  const items = await client.listArtifacts(issueId, kind);
  const readArtifact = (id: string) =>
    client.getArtifact(issueId, { id, type: kind });
  // An undated summary can describe the newest run. Resolve its timestamp
  // before ordering, while keeping dated entries lazy.
  const candidates = [];
  for (const item of items) {
    const summary = object(item);
    const id = text(summary["artifactId"]);
    if (!id) continue;
    const time = createdAt(summary);
    const artifact = time ? undefined : await readArtifact(id);
    candidates.push({
      id,
      artifact,
      time: artifact ? createdAt(artifact) : time,
    });
  }
  function newestFirst(left: string, right: string) {
    if (!left) return right ? 1 : 0;
    if (!right) return -1;
    return compareTimestamps(right, left);
  }
  candidates.sort((a, b) => newestFirst(a.time, b.time));
  for (const [index, candidate] of candidates.entries()) {
    const artifact = candidate.artifact ?? (await readArtifact(candidate.id));
    const next = candidates[index + 1];
    const tied = next && newestFirst(candidate.time, next.time) === 0;
    yield { artifact, tied };
  }
}

interface Scoring {
  score?: Record<string, unknown>;
  pendingScoreReason?: string;
  conflictingScoreTime?: string;
}

type PollResult = ValidationProviderAssessment & {
  observation?: ContinuumObservation;
};

interface SelectedValidation {
  observation?: ContinuumObservation;
  artifact: Record<string, unknown>;
  outcome: ContinuumOutcome;
  scope: ValidationResultScope;
}

async function selectValidation(
  artifacts: ReturnType<typeof issueArtifacts>,
  findingId: string,
): Promise<SelectedValidation | undefined> {
  let issueFallback: SelectedValidation | undefined;
  const applicable: SelectedValidation[] = [];
  const siblings: SelectedValidation[] = [];
  const siblingArtifacts: string[] = [];
  for await (const { artifact, tied } of artifacts) {
    const member = selectFindingValidationArtifact(artifact, findingId);
    const perFinding = member?.scope === "finding";
    const outcome = validationOutcome(perFinding ? member.artifact : artifact);
    if (perFinding || outcome.terminalStatus || outcome.verdict !== "UNKNOWN") {
      const results = validationBody(artifact)["perFindingResults"];
      // A newer issue run supersedes earlier member results unless the
      // bundle explicitly reports results only for other members.
      const siblingOnly =
        !perFinding &&
        Array.isArray(results) &&
        results.length > 0 &&
        results.every((item) => {
          const id = text(object(item)["findingId"]);
          return id && id !== findingId;
        });
      if (siblingOnly) siblingArtifacts.push(String(artifact["artifactId"]));
      (siblingOnly ? siblings : applicable).push({
        artifact,
        outcome,
        scope: perFinding ? "finding" : "issue",
      });
    }
    if (tied) continue;
    if (applicable.length)
      return uniqueValidation(applicable, {
        siblingOnly: false,
        siblingArtifacts,
      });
    issueFallback ??= uniqueValidation(siblings, {
      siblingOnly: true,
      siblingArtifacts,
    });
    siblings.length = 0;
  }
  return issueFallback;
}

function uniqueValidation(
  candidates: SelectedValidation[],
  observation: ContinuumObservation,
): SelectedValidation | undefined {
  const first = candidates[0];
  if (!first) return;
  const ids = [
    ...new Set(candidates.map(({ artifact }) => text(artifact["artifactId"]))),
  ].sort();
  if (ids.length < 2) return { ...first, observation };
  // Preserve the time so remediation can avoid selecting a superseded result.
  return {
    observation,
    artifact: { createdAt: createdAt(first.artifact) },
    scope: "issue",
    outcome: {
      verdict: "UNKNOWN",
      disposition: "deferred",
      unavailable: `Continuum validation artifacts have the same timestamp (${ids.join(", ")}). Retry when a newer result is available.`,
    },
  };
}

export class ContinuumValidationProvider implements ValidationProvider {
  readonly name = "continuum";
  readonly version = "1";
  readonly #options: ContinuumValidationOptions;

  constructor(options: ContinuumValidationOptions) {
    if (!options.environmentId)
      throw new Error("Continuum validation requires environment_id");
    this.#options = options;
  }

  async validate(
    supplied: AnyFinding | string,
    context: ValidationProviderContext,
  ): Promise<ValidationProviderAssessment> {
    return (await this.validateBatch([supplied], context))[0]!;
  }

  async validateBatch(
    supplied: readonly (AnyFinding | string)[],
    context: ValidationProviderContext,
  ): Promise<ValidationProviderAssessment[]> {
    if (supplied.length === 0) return [];
    // Each request can launch an AWS CLI process. Limit both creation and polling.
    const batch = validationBatch(
      this.#options.waitMinutes ?? 45,
      context.signal,
      this.#options,
      4,
    );
    const { now, signal, timedOut } = batch;
    context = { ...context, signal };
    const results: (PollResult | undefined)[] = [];
    const submissions: Submission[] = [];
    const invalid = new Set<number>();
    let send: ContinuumRequest;
    const request: ContinuumRequest = async (...args) => {
      let backoff = 1_000;
      for (;;) {
        if (timedOut())
          throw new Error("Continuum validation deadline reached");
        signal.throwIfAborted();
        try {
          return await send(...args);
        } catch (error) {
          if (
            !/throttl|rate exceeded|too many requests/iu.test(
              errorMessage(error),
            ) ||
            backoff > batch.remaining()
          )
            throw error;
          await batch.delay(backoff, signal);
          backoff = Math.min(backoff * 2, 10_000);
        }
      }
    };
    // Prepare AWS only when there is a valid document to send.
    const prepare = async () => {
      const { launcher, environmentId, awsProfile, awsRegion } = this.#options;
      send = launcher
        ? (operation, args) => launcher(operation, args, signal)
        : await continuumCommand({
            environmentId,
            cwd: context.repositoryPath,
            environment: process.env,
            utf8Input: true,
            signal,
            profile: awsProfile || undefined,
            region: awsRegion || undefined,
            resolveHostPaths: context.resolveHostPaths,
          });
      return prepareContinuumSubmissions(request, environmentId, context);
    };
    let ready: ReturnType<typeof prepare> | undefined;
    const pending = new Set(supplied.keys());
    await batch.each(pending.values(), async (index) => {
      const item = supplied[index]!;
      let document: Record<string, unknown>;
      try {
        if (typeof item === "string")
          throw new Error(
            "not submittable: no structured item or code location",
          );
        document = findingToOcsf(
          item,
          now(),
          this.#options.includeLocalValidation,
        );
      } catch (error) {
        pending.delete(index);
        invalid.add(index);
        results[index] = unavailableAssessment(
          this,
          `${errorMessage(error)} No upload attempted for this finding. Correct the input before submitting again.`,
        );
        return;
      }
      try {
        const submit = await (ready ??= prepare());
        submissions[index] = await submit(document, now());
      } catch (error) {
        pending.delete(index);
        results[index] = unavailableAssessment(this, error);
      }
    });
    const membership = (submission: Submission) =>
      submission.issueUnlinked ? null : submission.issueArn;
    try {
      await batch.poll(pending, 5_000, async (index) => {
        const submission = submissions[index]!;
        const previousIssue = membership(submission);
        const partial = submission.provisional;
        delete submission.provisional;
        try {
          results[index] = await this.#poll(
            supplied[index] as AnyFinding,
            submission,
            request,
            timedOut,
          );
        } catch (error) {
          results[index] =
            timedOut() && membership(submission) === previousIssue && partial
              ? partial
              : unavailableAssessment(this, error);
        } finally {
          if (
            previousIssue !== undefined &&
            membership(submission) !== previousIssue
          )
            submission.issueChanged = true;
        }
        return !!results[index];
      });
    } catch (error) {
      for (const index of pending)
        results[index] = unavailableAssessment(this, error);
    }
    return supplied.map((item, index) => {
      const submission = submissions[index];
      let { observation, ...assessment }: PollResult =
        results[index] ??
        submission?.provisional ??
        unavailableAssessment(
          this,
          `timed out waiting for Continuum validation evidence for ${submission!.findingId}`,
        );
      const finding = typeof item === "string" ? {} : item;
      const record = assessment.record ?? {
        ...validationRecord(
          this.name,
          occurrence(finding),
          severityLevel(finding),
        ),
        ...(invalid.has(index) && { invalidInput: true }),
        unavailable: assessment.unavailable,
      };
      record.disposition = assessment.disposition;
      if (!submission) return { ...assessment, record };
      const { submittedAt, provisional: _, issueChanged, ...ids } = submission;
      const issueUrl = continuumIssueUrl(this.#options, submission);
      const issue = issueUrl ? `[${ids.issueArn}](${issueUrl})` : ids.issueArn;
      const linked = {
        ...record,
        ...ids,
        issueUrl,
        submittedAt: submittedAt.toISOString(),
      };
      if (issueChanged) observation = { ...observation, issueChanged };
      if (observation) continuumObservations.set(linked, observation);
      return {
        ...assessment,
        report: [
          assessment.report.trimEnd(),
          `AWS finding: ${ids.findingArn}`,
          ...(issue ? [`AWS issue: ${issue}`] : []),
        ].join("\n\n"),
        record: linked,
        provenance: {
          ...assessment.provenance,
          referenceId: ids.issueId ?? ids.findingId,
          referenceUrl: issueUrl,
        },
      };
    });
  }

  async #poll(
    finding: AnyFinding,
    submission: Submission,
    request: ContinuumRequest,
    timedOut: () => boolean,
  ): Promise<PollResult | undefined> {
    const { findingId, findingArn, submittedAt } = submission;
    const client = continuumClient(this.#options.environmentId, request);
    const current = await client.getFinding(findingId);
    if (current["findingArn"] !== findingArn)
      throw new Error("Continuum returned another finding while polling.");
    const sourceId = text(current["sourceFindingId"]);
    if (sourceId !== undefined && sourceId !== occurrence(finding))
      throw new Error(
        "Continuum returned another source finding while polling.",
      );
    const status = text(current["status"]);
    const terminal = status && TERMINAL_WITHOUT_ISSUE.has(status);
    const issueId = linkedIssueId(current)?.trim();
    if (terminal || !issueId) {
      delete submission.issueId;
      delete submission.issueArn;
      if (!terminal) {
        submission.issueUnlinked = true;
        return;
      }
      delete submission.issueUnlinked;
      return this.#report(finding, submittedAt, {
        scope: "finding",
        artifact: {},
        outcome: {
          verdict: status,
          statusMessage: text(
            current["statusMessage"] ??
              current["discardReason"] ??
              current["statusReason"],
          ),
          disposition: "not_applicable",
        },
      });
    }
    // Keep the finding's current link even if reading a merge destination
    // fails. A retry must not restore a verdict from the previous issue.
    const scope = findingArn.slice(0, -("/code-findings/" + findingId).length);
    const issueArn = scope + "/code-issues/" + issueId;
    submission.issueId = issueId;
    submission.issueArn = issueArn;
    const issue = await client.getIssue(issueId);
    if (issue["issueArn"] !== issueArn || issue["issueId"] !== issueId)
      throw new Error("Continuum returned a different issue while polling.");
    const ids = issue["findingIds"];
    if (!Array.isArray(ids)) return;
    if (!ids.includes(findingId)) {
      submission.issueUnlinked = true;
      return;
    }
    delete submission.issueUnlinked;
    const validation = await selectValidation(
      issueArtifacts(client, issueId, "VALIDATION_EVIDENCE"),
      findingId,
    );
    if (!validation) return;
    const { outcome, artifact, scope: resultScope } = validation;
    const currentEvidence =
      compareTimestamps(createdAt(artifact), submittedAt.toISOString()) >= 0;
    if (
      (status === "SUBMITTED" || status === "VALIDATING") &&
      (!currentEvidence || resultScope === "issue")
    )
      return;
    const report = (scoring?: Scoring) =>
      this.#report(finding, submittedAt, validation, issue, scoring);
    // An inconclusive or historical run cannot supply current scoring.
    if (
      outcome.disposition !== "reportable" ||
      validationOutcome(artifact).verdict === "UNKNOWN" ||
      !currentEvidence
    )
      return report();

    // A score describes the issue, even if this member has a different verdict.
    // AWS can expose validation before publishing the corresponding score.
    const readScore: ContinuumRequest = (...args) =>
      request(...args).catch((error: unknown) => {
        throw new ScoreReadError(errorMessage(error));
      });
    try {
      let score: Record<string, unknown> | undefined;
      for await (const { artifact: candidate, tied } of issueArtifacts(
        continuumClient(this.#options.environmentId, readScore),
        issueId,
        "EVIDENCE",
      )) {
        if (linkedScore(issue, artifact, candidate)) {
          // Two eligible scores with the same time cannot be ordered. Leave
          // scoring pending until a newer, unambiguous score arrives.
          if (score && score["artifactId"] !== candidate["artifactId"])
            return report({
              pendingScoreReason:
                "Continuum returned conflicting linked issue scores at the same time. Retry validation for a newer score.",
              conflictingScoreTime: createdAt(score),
            });
          score = candidate;
        }
        if (score && !tied) return report({ score });
      }
    } catch (error) {
      if (!(error instanceof ScoreReadError)) throw error;
      const reason = timedOut()
        ? scoreTimeout
        : "Could not read the linked issue score.";
      return report({ pendingScoreReason: `${reason} ${error.message}` });
    }
    // A finished verdict remains useful if its linked score misses the deadline.
    submission.provisional = report({ pendingScoreReason: scoreTimeout });
  }

  #report(
    finding: AnyFinding,
    submittedAt: Date,
    { artifact, scope: resultScope, outcome, observation }: SelectedValidation,
    issue: Record<string, unknown> = {},
    { score, pendingScoreReason, conflictingScoreTime }: Scoring = {},
  ): PollResult {
    const { verdict, terminalStatus, statusMessage } = outcome;
    let { disposition, unavailable } = outcome;
    const ids = issue["findingIds"];
    const issueFindingCount = Array.isArray(ids)
      ? new Set(ids).size
      : undefined;
    const issueVerdict =
      resultScope === "finding" && ids
        ? validationOutcome(artifact).verdict
        : undefined;
    const conclusive = disposition === "reportable";
    const validationArtifactId = text(artifact["artifactId"]);
    const evidenceCreatedAt = createdAt(artifact) || undefined;
    const validatedAt = conclusive ? evidenceCreatedAt : undefined;
    const submitted = submittedAt.toISOString();
    const olderArtifact =
      compareTimestamps(evidenceCreatedAt ?? "", submitted) < 0;
    const stale =
      olderArtifact ||
      compareTimestamps(
        text(issue["updatedAt"] ?? issue["createdAt"]) ?? "",
        submitted,
      ) < 0;
    const joinedValidatedIssue =
      conclusive && resultScope === "issue" && olderArtifact;
    const severity = severityLevel(finding);
    const providerSeverity = text(issue["severity"])?.toLowerCase();
    const status = terminalStatus ? ` (validation run ${terminalStatus})` : "";
    const verdictText = `Continuum ${resultScope} verdict: ${verdict}${status}`;
    const reasons = [{ basis: "INFERRED", reason: verdictText }];
    const report = [
      `**${safeText(finding["title"], 160)}**`,
      resultScope === "issue"
        ? "Continuum returned an issue-level result. The submitted finding has no individual verdict."
        : "Continuum returned a result for the submitted finding.",
      verdictText,
      `Codex finding severity: ${severity} (retained).`,
    ];
    if (statusMessage) report.push(statusMessage);
    if (unavailable && !terminalStatus) report.push(unavailable);
    if (validationArtifactId) {
      report.push(
        "Codex has not independently verified that this result reproduces the submitted flaw. Deployment source identity is not compared.",
      );
      if (issueVerdict)
        report.push(`Continuum issue verdict: ${issueVerdict}.`);
      if (providerSeverity)
        report.push(`Continuum issue severity: ${providerSeverity}.`);
      if (issueFindingCount)
        report.push(`Findings in issue: ${issueFindingCount}.`);
      report.push(
        `Validation artifact: ${validationArtifactId} (${evidenceCreatedAt ?? "creation time unknown"}).`,
      );
      if (stale)
        report.push(
          "Evidence is possibly stale because it predates submission.",
        );
      if (joinedValidatedIssue)
        report.push(
          "This finding joined an issue Continuum had already validated. The issue proof predates this submission.",
        );
      if (terminalStatus === "FAILED")
        report.push(
          "To investigate the failed run, ask AWS privately for worker logs for this validation artifact.",
        );
    }
    let reachableFromAttacker: boolean | undefined;
    if (score) {
      const {
        rows,
        factors,
        basis: signalBasis,
        signal,
        value,
      } = scoreDetails(score);
      reachableFromAttacker = value;
      const exposure =
        reachableFromAttacker === true
          ? "reachable from attacker"
          : reachableFromAttacker === false
            ? "not reachable from attacker"
            : "exposure unknown";
      report.push(
        `Issue ${exposure} (basis ${signalBasis}).`,
        `Issue scoring at ${createdAt(score)}: ${factors}.`,
        signal,
      );
      reasons.push(
        { basis: "INFERRED", reason: factors },
        { basis: signalBasis, reason: signal },
        ...rows.flatMap((row) =>
          Object.entries({
            ...object(row["preconditions"]),
            ...object(row["impactDimensions"]),
          }).map(([name, raw]) => ({
            basis: basisLabel(object(raw)["basis"]),
            reason: `${name}: ${safeText(String(object(raw)["value"]), 80)} — ${safeText(object(raw)["reason"], 180)}`,
          })),
        ),
      );
    } else if (pendingScoreReason) {
      unavailable = pendingScoreReason;
      disposition = "deferred";
      reasons.push({ basis: "INFERRED", reason: unavailable });
      report.push(unavailable);
    }
    return {
      disposition,
      observation,
      ...(unavailable && { unavailable }),
      report: report.join("\n\n"),
      record: {
        ...validationRecord(this.name, occurrence(finding), severity),
        ...outcome,
        disposition,
        unavailable,
        validationArtifactId,
        scoringArtifactId: text(score?.["artifactId"]),
        scoringPending: pendingScoreReason ? true : undefined,
        providerSeverity,
        issueVerdict,
        resultScope,
        issueFindingCount,
        joinedValidatedIssue,
        reachableFromAttacker,
        reasons,
        freshness: {
          evidenceCreatedAt,
          validatedAt,
          scoredAt: score ? createdAt(score) : conflictingScoreTime,
          stale,
          reasons: stale ? ["Evidence predates this submission."] : [],
        },
      },
      provenance: {
        provider: this.name,
        providerVersion: this.version,
        validatedAt,
      },
    };
  }
}

export function continuumProviderFromConfig(
  config: Record<string, unknown>,
): ContinuumValidationProvider {
  return new ContinuumValidationProvider({
    environmentId: text(config["environment_id"]) ?? "",
    awsProfile: text(config["aws_profile"]),
    awsRegion: text(config["aws_region"]),
    includeLocalValidation: config["include_local_validation"] === true,
    waitMinutes:
      typeof config["wait_minutes"] === "number"
        ? config["wait_minutes"]
        : undefined,
    consoleBaseUrl: text(config["console_base_url"]),
  });
}
