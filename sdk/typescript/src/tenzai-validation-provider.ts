import { z } from "zod";
import { validationBatch, validationRecord } from "./validation-batch.js";
import type { waitForRetry } from "./deduplication/retry.js";
import {
  ScannerHttpError,
  type HostedScannerHttpOptions,
} from "./hosted-scanner-http.js";
import type { Finding } from "./models.js";
import type { ValidationProviderSettings } from "./scan-settings.js";
import { asRecord, isRecord } from "./record.js";
import { tenzaiSubmissions, type TenzaiReceipt } from "./tenzai-submissions.js";
import {
  tenzaiConnection,
  tenzaiConsoleId,
  tenzaiId,
  tenzaiOrigin,
  tenzaiTest,
} from "./tenzai-api.js";
import { testScope } from "./tenzai-findings.js";
import {
  unavailableAssessment,
  validationText as text,
  type ValidationItemRecord,
  type ValidationProvider,
  type ValidationProviderAssessment,
  type ValidationProviderContext,
} from "./validation-provider.js";

/** A Test in one of these states has not finished; unknown states must retain their receipt. */
const RUNNING = new Set([
  "PENDING",
  "INITIALIZING",
  "INPROGRESS",
  "PAUSED",
  "CANCELLING",
]);
const POLL_INTERVAL_MS = 60_000;

/** A generic post-scan target check cannot authorize an active test. */
export interface TenzaiValidationContext extends ValidationProviderContext {
  checkOccurrence?: (
    signal: AbortSignal | undefined,
    occurrenceId: string,
  ) => Promise<void>;
  selectedOccurrences?: ReadonlyMap<string, string | undefined>;
}

export interface TenzaiValidationOptions extends HostedScannerHttpOptions {
  now?: () => Date;
  delay?: typeof waitForRetry;
  /** Private host state; defaults to the Codex Security state directory. */
  stateDirectory?: string;
}

const id = z.guid().toLowerCase();

function lines(label: string, value: unknown): string[] {
  const single = text(value);
  if (!Array.isArray(value)) return single ? [`${label}: ${single}`] : [];
  const items = value.flatMap((item) => text(item) ?? []);
  return items.length ? [`${label}:`, ...items.map((item) => `- ${item}`)] : [];
}

// Snapshot the occurrence and exact payload before any asynchronous work.
function prepareClaim(item: Partial<Finding> | string, target: string) {
  const finding = typeof item === "string" ? {} : item;
  const itemId = text(finding.occurrenceId);
  const record = validationRecord(
    "tenzai",
    itemId ?? "unknown",
    finding.severity?.level ?? "unknown",
  );
  try {
    if (!itemId) throw new Error("Tenzai requires a saved finding occurrence.");
    return { itemId, record, lead: findingToTenzaiLead(finding, target) };
  } catch (error) {
    return { record, error };
  }
}
type Claim = ReturnType<typeof prepareClaim>;
type PreparedClaim = Extract<Claim, { lead: object }>;
type Submission = {
  index: number;
  claim: PreparedClaim;
  receipt: TenzaiReceipt & { isCurrent(): Promise<boolean> };
};

const leadLocation = z
  .object({
    path: z.string().trim().min(1),
    startLine: z.int().positive(),
    endLine: z.int().positive().optional(),
  })
  .refine(
    ({ startLine, endLine }) => endLine === undefined || endLine >= startLine,
    "Location endLine must not precede startLine.",
  );
const preconditionList = z.array(z.string()).default([]);

/** Omit codeEvidence. Free-text fields can still quote source or secrets. */
export function findingToTenzaiLead(finding: Partial<Finding>, target: string) {
  const alertId = text(finding.findingId, 200);
  const title = text(finding.title, 200);
  if (!alertId || !title)
    throw new Error("Missing Tenzai finding ID or title.");
  const { taxonomy, attackPath: attack, locations = [] } = finding;
  const cause = finding.rootCause ?? finding.root_cause;
  const reach = attack?.reachability;
  const details = typeof reach === "string" ? { summary: reach } : reach;
  const preconditions = new Set([
    ...preconditionList.parse(attack?.preconditions),
    ...preconditionList.parse(details?.preconditions),
  ]);
  const description = [
    ...lines("Summary", finding.summary),
    ...lines("Root cause", typeof cause === "string" ? cause : cause?.summary),
    ...lines("Reachability", details?.summary),
    ...lines("Attacker", details?.attacker),
    ...lines("Entry point", details?.entrypoint),
    ...lines("Preconditions", [...preconditions]),
    ...lines("Attack", attack?.summary),
    ...lines("Expected outcome", details?.outcome),
  ].join("\n");
  const paths = locations.map((location) => {
    const {
      path,
      startLine,
      endLine = startLine,
    } = leadLocation.parse(location);
    return `${path}:${startLine}-${endLine}`;
  });
  const evidence = [
    ...lines("Code locations", paths),
    ...lines("Remediation tests", finding.remediationTests),
  ].join("\n");
  return {
    profile: "EXTERNAL_LEAD",
    alertId,
    title,
    category: text(taxonomy?.category, 100) ?? "code-finding",
    target,
    ruleId: text(finding.ruleId, 200),
    severity: finding.severity?.level,
    cwe: text(taxonomy?.cwe?.[0], 50),
    description: text(description, 4000),
    supportingEvidence: text(evidence, 10000),
  };
}

/** The console is served beside the API: `api.` becomes `app.`, `x.api.` becomes `x.`. */
function consoleOrigin(apiOrigin: string): string | undefined {
  const url = new URL(apiOrigin);
  if (url.hostname.startsWith("api."))
    url.hostname = `app.${url.hostname.slice(4)}`;
  else if (url.hostname.includes(".api."))
    url.hostname = url.hostname.replace(".api.", ".");
  else return undefined;
  return url.origin;
}

type Api = ReturnType<typeof tenzaiConnection>;

const page = z.object({
  total: z.int(),
  items: z.array(z.record(z.string(), z.unknown())),
  page: z.literal(1).optional(),
  pages: z.literal([0, 1]).optional(),
});
function single(value: unknown) {
  const { total, items, pages } = page.parse(value);
  if (total !== items.length || total > 1 || (pages === 0 && total !== 0))
    throw new Error("Expected a complete single-issue Tenzai test.");
  return items[0];
}

const verdicts = {
  MATERIALIZED: ["reportable", "CONFIRMED", "Tenzai confirmed the lead."],
  INVALIDATED: ["suppressed", "REFUTED", "Tenzai refuted the lead."],
  UNCONFIRMED: [
    "not_applicable",
    "NOT_EXPLOITED",
    "Tenzai did not confirm the lead.",
  ],
} as const;

const waiting = "The Tenzai test is still running. Repeat validation later.";
const deployment = "Deployment revision unverified.";

function tenzaiTargetUrl(target: string): string {
  const url = URL.parse(target);
  if (!url || !/^https?:$/u.test(url.protocol) || url.username || url.password)
    throw new Error(
      "Tenzai target_url must be an HTTP(S) URL without embedded credentials.",
    );
  return url.href;
}

// A finding ID can survive changes to the evidence or attack path across scans.
// The service may omit optional fields, but any it echoes must match this submission.
function checkProfile(
  config: unknown,
  submitted: ReturnType<typeof findingToTenzaiLead>,
) {
  if (config == null) return;
  const { profile, target, alertId, ...optional } = submitted;
  const echo = asRecord(config);
  if (
    echo?.["profile"] !== profile ||
    echo["target"] !== target ||
    echo["alertId"] !== alertId ||
    Object.entries(optional).some(
      ([key, value]) => echo[key] != null && echo[key] !== value,
    )
  )
    throw new Error("Tenzai returned a different submitted claim.");
}

export class TenzaiValidationProvider implements ValidationProvider {
  readonly name = "tenzai";
  readonly version = "1";
  readonly #console?: string;
  readonly #options: TenzaiValidationOptions;
  readonly #app: string;
  readonly #target: string;
  readonly #waitMinutes: number;

  constructor(
    config: ValidationProviderSettings["tenzai"],
    options: TenzaiValidationOptions = {},
  ) {
    if (!config)
      throw new Error(
        "Set scan.validation.tenzai.application_id and target_url in the selected project file.",
      );
    this.#app = tenzaiId(config.application_id, "Tenzai application_id");
    this.#target = tenzaiTargetUrl(config.target_url);
    this.#waitMinutes = config.wait_minutes ?? 120;
    this.#options = { ...options };
    if (config.console_base_url !== undefined)
      this.#console = tenzaiOrigin(
        config.console_base_url,
        "Tenzai console_base_url",
      );
  }

  async validate(
    item: Partial<Finding> | string,
    context: TenzaiValidationContext,
  ) {
    return (await this.validateBatch([item], context))[0]!;
  }

  async validateBatch(
    items: readonly (Partial<Finding> | string)[],
    context: TenzaiValidationContext,
  ): Promise<ValidationProviderAssessment[]> {
    if (!items.length) return [];
    const { now, signal, timedOut, poll } = validationBatch(
      this.#waitMinutes,
      context.signal,
      this.#options,
    );
    const claims = items.map((item) => prepareClaim(item, this.#target));
    const results: ValidationProviderAssessment[] = [];
    const submissions: Submission[] = [];
    let api: Api;
    let submit;
    try {
      api = tenzaiConnection(this.#options, undefined, signal);
      submit = await tenzaiSubmissions(
        api,
        this.#app,
        this.#options,
        context,
        now,
      );
    } catch (error) {
      context.signal?.throwIfAborted();
      return claims.map((claim) => this.#pending(claim, error));
    }
    for (const [index, claim] of claims.entries()) {
      context.signal?.throwIfAborted();
      try {
        if (!claim.lead) throw claim.error;
        if (signal.aborted || timedOut())
          throw new Error("Validation timed out before submission.");
        const receipt = await submit(claim, (previous) =>
          this.#poll(claim, previous, api).catch((error) =>
            this.#pending(claim, error, previous),
          ),
        );
        submissions.push({ index, claim, receipt });
        if (receipt.assessment) results[index] = receipt.assessment;
      } catch (error) {
        results[index] = this.#pending(claim, error);
      }
    }

    const pending = new Set(submissions.filter(({ index }) => !results[index]));
    await poll(pending, POLL_INTERVAL_MS, async ({ index, claim, receipt }) => {
      try {
        const result = await this.#poll(claim, receipt, api);
        results[index] = result ?? this.#pending(claim, waiting, receipt);
        return !!result;
      } catch (error) {
        results[index] = this.#pending(claim, error, receipt);
        return !(
          error instanceof TypeError ||
          (error instanceof ScannerHttpError && error.status >= 500)
        );
      }
    });
    // An earlier result can be superseded while the batch waits for another test.
    for (const { index, claim, receipt } of submissions) {
      context.signal?.throwIfAborted();
      try {
        if (!(await receipt.isCurrent()))
          throw new Error(
            "Tenzai test was replaced. Repeat validation to poll the current test.",
          );
        results[index] ??= this.#pending(claim, waiting, receipt);
      } catch (error) {
        results[index] = this.#pending(claim, error);
      }
    }
    context.signal?.throwIfAborted();
    return results;
  }

  #pending(
    claim: Claim,
    error: unknown,
    submission?: TenzaiReceipt,
    details?: Partial<ValidationItemRecord>,
  ): ValidationProviderAssessment {
    const assessment = unavailableAssessment(this, error);
    if (submission) assessment.provenance.referenceId = submission.testId;
    assessment.record = {
      ...claim.record,
      findingId: submission?.testId,
      submittedAt: submission?.submittedAt,
      disposition: "deferred",
      unavailable: assessment.unavailable,
      invalidInput: !claim.lead || undefined,
      ...details,
    };
    return assessment;
  }

  async #poll(
    claim: PreparedClaim,
    submission: TenzaiReceipt,
    api: Api,
  ): Promise<ValidationProviderAssessment | undefined> {
    const { testId, submittedAt } = submission;
    const applicationId = this.#app;
    const path = `/v1/tests/${testId}`;
    const test = tenzaiTest(await api.call(path), testId, applicationId);
    const status = test["status"];
    const terminalStatus =
      text(isRecord(status) ? status["type"] : status) ?? "UNKNOWN";
    if (RUNNING.has(terminalStatus)) return;
    const failed = [
      "ERROR",
      "FAILED",
      "TERMINATED",
      "CANCELED",
      "CANCELLED",
    ].includes(terminalStatus);
    if (!failed && terminalStatus !== "SUCCESS")
      throw new Error(
        `Unrecognized Tenzai test status ${terminalStatus}. Receipt retained.`,
      );
    const statusMessage = text(asRecord(status)?.["message"]);
    const completedAt = text(test["completedAt"]);
    if (!completedAt && (!failed || test["completedAt"] != null))
      throw new Error(
        "Missing or invalid Tenzai completion time. Receipt retained.",
      );
    if (
      completedAt &&
      (!z.iso.datetime({ offset: true }).safeParse(completedAt).success ||
        Date.parse(completedAt) < Date.parse(submittedAt))
    ) {
      const reason =
        "Tenzai completion time is invalid or predates submission.";
      return this.#pending(claim, reason, submission, {
        freshness: {
          stale: true,
          reasons: [reason],
          evidenceCreatedAt: completedAt,
        },
      });
    }
    checkProfile(test["profileConfig"], claim.lead);
    // A test was created for exactly one claim. A result is usable only for its sole lead.
    const lead = single(await api.call(`${path}/leads?size=100`));
    const found = single(await api.call(`${path}/findings?size=100`));
    const state = text(lead?.["status"]);
    testScope([lead, found].filter(isRecord), testId, applicationId);
    const leadId = lead && id.parse(lead["id"]);
    if (lead?.["alertId"] != null && lead["alertId"] !== claim.lead.alertId)
      throw new Error("Tenzai returned a different lead.");
    if (
      found &&
      (!id.safeParse(found["id"]).success ||
        found["appId"] == null ||
        id.parse(found["leadId"]) !== leadId ||
        state !== "MATERIALIZED" ||
        failed)
    )
      throw new Error(
        "Tenzai finding does not match the submitted test and lead.",
      );
    const closed = text(lead?.["closedReason"]);
    if ((failed && (!lead || state === "OPEN")) || state === "BLOCKED") {
      const reason =
        closed ?? statusMessage ?? (failed ? terminalStatus : "BLOCKED");
      return this.#pending(
        claim,
        `${reason}\nResolve the blocker, then repeat the Tenzai command with only ${claim.itemId}@${testId} to authorize one paid replacement.`,
        submission,
        {
          verdict: "INCONCLUSIVE",
          terminalStatus,
          statusMessage,
          restartRequired: true,
          reasons: [{ basis: "RUNTIME", reason }],
        },
      );
    }
    if (
      failed ||
      (state !== "INVALIDATED" &&
        state !== "UNCONFIRMED" &&
        !(state === "MATERIALIZED" && found))
    )
      throw new Error("Incomplete Tenzai evidence. Receipt retained.");
    const [disposition, verdict, fallback] = verdicts[state];
    const explanation = found ? fallback : (closed ?? fallback);
    const base = this.#console ?? consoleOrigin(api.origin);
    const key = tenzaiConsoleId(text(found?.["applicationFindingId"]) ?? "");
    const issueUrl =
      base &&
      `${base}/apps/${tenzaiConsoleId(applicationId)}/${key ? `findings/${key}` : `tests/${tenzaiConsoleId(testId)}`}`;
    return {
      disposition,
      report: `${explanation} ${deployment}`,
      provenance: {
        provider: this.name,
        providerVersion: this.version,
        referenceId: testId,
        referenceUrl: issueUrl,
        validatedAt: completedAt,
      },
      record: {
        ...claim.record,
        findingId: testId,
        submittedAt,
        verdict,
        disposition,
        terminalStatus,
        statusMessage: [statusMessage, deployment].filter(Boolean).join(" "),
        issueUrl,
        issueId: text(found?.["displayId"]) ?? text(found?.["id"]),
        providerSeverity: text(found?.["severity"])?.toLowerCase(),
        resultScope: "finding",
        reasons: [{ basis: "RUNTIME", reason: explanation }],
        freshness: {
          stale: false,
          reasons: [],
          evidenceCreatedAt: completedAt,
          validatedAt: completedAt,
        },
      },
    };
  }
}
