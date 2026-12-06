import { hash } from "node:crypto";
import { readFile, realpath, rm } from "node:fs/promises";
import { setTimeout as sleep } from "node:timers/promises";
import { join } from "node:path";
import { z } from "zod";
import { scannerHttpError } from "./hosted-scanner-http.js";
import { commandGitProtectionRoots } from "./local-git-metadata.js";
import type { Finding } from "./models.js";
import { withPublicationLock, writeAtomicJson } from "./publication-state.js";
import { asRecord, isRecord } from "./record.js";
import {
  canonicalConfigPath,
  codexSecurityStateDirectory,
  requireOutputOutsideRepositories,
} from "./runtime.js";
import { nullIfMissingFile } from "./targets.js";
import {
  tenzaiConnection,
  tenzaiConsoleId,
  tenzaiOrigin,
  tenzaiTest,
  tenzaiId,
  tenzaiUUID,
} from "./tenzai-collector.js";
import {
  unavailableAssessment,
  type ValidationProvider,
  type ValidationProviderAssessment,
  type ValidationProviderContext,
} from "./validation-provider.js";

/** Tenzai caps these request fields; longer text is truncated before sending. */
const LIMITS = {
  alertId: 200,
  title: 200,
  category: 100,
  severity: 100,
  cwe: 50,
  ruleId: 200,
  description: 4000,
  supportingEvidence: 10000,
} as const;

/** A Test in one of these states has not finished; unknown states must retain their receipt. */
const RUNNING = new Set([
  "PENDING",
  "INITIALIZING",
  "INPROGRESS",
  "CANCELLING",
]);
const DEFAULT_WAIT_MINUTES = 120;
const POLL_INTERVAL_MS = 60_000;

type AnyFinding = Finding | Record<string, unknown>;
type Fetch = (url: URL, init: RequestInit) => Promise<Response>;

export interface TenzaiValidationOptions {
  /** Base URL of the running application the findings are tested against. */
  targetUrl: string;
  /** Existing Tenzai application registered for the target. */
  applicationId: string;
  waitMinutes?: number;
  /** Tenzai web console origin for result links, when it cannot be derived from the API origin. */
  consoleBaseUrl?: string;
  token?: string;
  environment?: NodeJS.ProcessEnv;
  fetch?: Fetch;
  now?: () => Date;
  delay?: (milliseconds: number, signal?: AbortSignal) => Promise<void>;
  /** Private host state; defaults to the Codex Security state directory. */
  stateDirectory?: string;
}

type TenzaiLeadRequest = ReturnType<typeof findingToTenzaiLead>;
const id = z.string().regex(tenzaiUUID).toLowerCase();
const receipt = z.object({
  testId: id,
  submittedAt: z.iso.datetime(),
  restartRequired: z.literal(true).optional(),
});
type Submission = z.infer<typeof receipt> & {
  markRestartRequired: () => Promise<void>;
};

function text(value: unknown): string | undefined {
  return typeof value === "string" && value.trim() ? value.trim() : undefined;
}

function clip(value: string, limit: number): string {
  if (value.length <= limit) return value;
  const prefix = value.slice(0, limit - 1).replace(/[\uD800-\uDBFF]$/u, "");
  return prefix + "…";
}

function lines(label: string, value: unknown): string[] {
  if (Array.isArray(value)) {
    const items = value.flatMap((item) => text(item) ?? []);
    return items.length
      ? [`${label}:`, ...items.map((item) => `- ${item}`)]
      : [];
  }
  const single = text(value);
  return single ? [`${label}: ${single}`] : [];
}

function severityLevel(finding: AnyFinding): string | undefined {
  const severity = finding["severity"];
  return text(isRecord(severity) ? severity["level"] : severity)?.toLowerCase();
}

function occurrence(finding: AnyFinding): string | undefined {
  return text(finding["occurrenceId"]) ?? text(finding["findingId"]);
}

/**
 * Describe one finding as a Tenzai single-issue test request. Tenzai receives
 * the claim and code locations. Free-text fields may quote source or secrets.
 */
export function findingToTenzaiLead(finding: AnyFinding, targetUrl: string) {
  const fields = finding as Record<string, unknown>;
  const findingId = text(fields["findingId"]);
  const title = text(fields["title"]);
  if (findingId === undefined || title === undefined)
    throw new Error("not submittable: no finding identifier or title");
  const taxonomy = asRecord(fields["taxonomy"]) ?? {};
  const attackPath = asRecord(fields["attackPath"]) ?? {};
  const reachability = asRecord(attackPath["reachability"]) ?? {};
  const rootCause = asRecord(fields["rootCause"]) ?? {};
  const cwe = Array.isArray(taxonomy["cwe"])
    ? text(taxonomy["cwe"][0])
    : undefined;
  const severity = severityLevel(finding);
  const ruleId = text(fields["ruleId"]);

  const description = [
    ...lines("Summary", fields["summary"]),
    ...lines("Root cause", rootCause["summary"]),
    ...lines("Attacker", reachability["attacker"]),
    ...lines("Entry point", reachability["entrypoint"]),
    ...lines("Preconditions", reachability["preconditions"]),
    ...lines("Attack", attackPath["summary"]),
    ...lines("Expected outcome", reachability["outcome"]),
  ].join("\n");

  const locations = (
    Array.isArray(fields["locations"]) ? fields["locations"] : []
  )
    .filter(isRecord)
    .flatMap((location) => {
      const path = text(location["path"]);
      if (path === undefined) return [];
      const start = location["startLine"];
      const end = location["endLine"] ?? start;
      return [typeof start === "number" ? `${path}:${start}-${end}` : path];
    });
  const supportingEvidence = [
    ...lines("Code locations", locations),
    ...lines("Remediation tests", fields["remediationTests"]),
  ].join("\n");

  return {
    profile: "EXTERNAL_LEAD",
    alertId: clip(findingId, LIMITS.alertId),
    title: clip(title, LIMITS.title),
    category: clip(
      text(taxonomy["category"]) ?? "code-finding",
      LIMITS.category,
    ),
    target: targetUrl,
    ...(ruleId && { ruleId: clip(ruleId, LIMITS.ruleId) }),
    ...(severity && { severity: clip(severity, LIMITS.severity) }),
    ...(cwe && { cwe: clip(cwe, LIMITS.cwe) }),
    ...(description && { description: clip(description, LIMITS.description) }),
    ...(supportingEvidence && {
      supportingEvidence: clip(supportingEvidence, LIMITS.supportingEvidence),
    }),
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

class HttpError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
  }
}

function connect(options: TenzaiValidationOptions, signal: AbortSignal) {
  const { origin, authorization } = tenzaiConnection(
    options.environment ?? process.env,
    options.token,
  );
  const request = options.fetch ?? fetch;
  return {
    origin,
    async call(path: string, body?: TenzaiLeadRequest): Promise<unknown> {
      signal.throwIfAborted();
      const method = body ? "POST" : "GET";
      const url = new URL(path, origin);
      const response = await request(url, {
        method,
        headers: {
          authorization,
          accept: "application/json",
          ...(body && { "content-type": "application/json" }),
        },
        ...(body && { body: JSON.stringify({ profileConfig: body }) }),
        redirect: "error",
        signal,
      });
      if (!response.ok) {
        // Keep the status for receipt recovery even if the diagnostic stream is aborted.
        const error = await scannerHttpError(method, url, response);
        throw new HttpError(response.status, `Tenzai ${error.message}`);
      }
      return response.json();
    },
  };
}
type Api = ReturnType<typeof connect>;

const page = z.object({
  total: z.number().int(),
  items: z.array(z.record(z.string(), z.unknown())),
  page: z.literal(1).optional(),
  pages: z.union([z.literal(0), z.literal(1)]).optional(),
});
function single(value: unknown) {
  const { total, items } = page.parse(value);
  if (total !== items.length || total > 1)
    throw new Error("Expected a complete single-issue Tenzai test.");
  return items[0];
}

function conclusion(
  state: string | undefined,
  found: boolean,
  reason?: string,
) {
  if (state === "MATERIALIZED" && found)
    return [
      "reportable",
      "CONFIRMED",
      "Tenzai confirmed the submitted lead.",
    ] as const;
  if (state === "INVALIDATED")
    return [
      "suppressed",
      "REFUTED",
      reason ?? "Tenzai refuted the submitted lead.",
    ] as const;
  if (state === "UNCONFIRMED")
    return [
      "not_applicable",
      "NOT_EXPLOITED",
      reason ?? "Tenzai did not confirm the lead.",
    ] as const;
  throw new Error("No matching Tenzai conclusion. Receipt retained.");
}

const waiting = "The Tenzai test is still running. Repeat validation later.";
const deployment = "Deployment revision unverified.";
const restart =
  "Resolve the blocker, then use codex-security validate --scan with this occurrence ID to authorize a new paid Tenzai test.";

function tenzaiTargetUrl(target: unknown): string {
  const url = typeof target === "string" ? URL.parse(target) : null;
  if (!url || !/^https?:$/u.test(url.protocol) || url.username || url.password)
    throw new Error(
      "Tenzai target_url must be an HTTP(S) URL without embedded credentials.",
    );
  return url.href;
}

export function sameTenzaiDestination(
  left: Record<string, unknown>,
  right: Record<string, unknown>,
): boolean {
  return (
    tenzaiTargetUrl(left["target_url"]) ===
      tenzaiTargetUrl(right["target_url"]) &&
    tenzaiId(left["application_id"], "Tenzai application_id") ===
      tenzaiId(right["application_id"], "Tenzai application_id")
  );
}

export class TenzaiValidationProvider implements ValidationProvider {
  readonly name = "tenzai";
  readonly version = "1";
  readonly #target: string;
  readonly #console?: string;
  readonly #options: TenzaiValidationOptions;
  constructor(options: TenzaiValidationOptions) {
    this.#target = tenzaiTargetUrl(options.targetUrl);
    this.#options = {
      ...options,
      applicationId: tenzaiId(options.applicationId, "Tenzai application_id"),
    };
    if (options.consoleBaseUrl !== undefined)
      this.#console = tenzaiOrigin(
        options.consoleBaseUrl,
        "Tenzai console_base_url",
      );
  }
  async validate(
    item: AnyFinding | string,
    context: ValidationProviderContext,
  ) {
    return (await this.validateBatch([item], context))[0]!;
  }

  async validateBatch(
    items: readonly (AnyFinding | string)[],
    context: ValidationProviderContext,
  ): Promise<ValidationProviderAssessment[]> {
    if (!items.length) return [];
    const now = this.#options.now ?? (() => new Date());
    const wait = Math.ceil(
      (this.#options.waitMinutes ?? DEFAULT_WAIT_MINUTES) * 60_000,
    );
    const timeout = AbortSignal.timeout(wait);
    const signal = context.signal
      ? AbortSignal.any([timeout, context.signal])
      : timeout;
    const deadline = now().getTime() + wait;
    const results: ValidationProviderAssessment[] = [];
    const pending = new Map<number, Submission>();
    let api: Api;
    let submit;
    try {
      api = connect(this.#options, signal);
      submit = await this.#submitter(api, context, signal, now);
    } catch (error) {
      context.signal?.throwIfAborted();
      return items.map((item) => this.#pending(item, error));
    }
    for (const [i, item] of items.entries()) {
      let lead: TenzaiLeadRequest;
      try {
        if (typeof item === "string" || !text(item["occurrenceId"]))
          throw new Error(
            "Tenzai requires a structured finding with an occurrenceId.",
          );
        lead = findingToTenzaiLead(item, this.#target);
      } catch (error) {
        results[i] = this.#pending(item, error);
        results[i]!.record!.invalidInput = true;
        continue;
      }
      try {
        const submission = await submit(occurrence(item)!, lead);
        pending.set(i, submission);
        results[i] = this.#pending(item, waiting, submission);
      } catch (error) {
        results[i] = this.#pending(item, error);
      }
    }
    while (pending.size && !signal.aborted && now().getTime() < deadline) {
      for (const [i, submission] of pending) {
        const item = items[i] as AnyFinding;
        try {
          const result = await this.#poll(item, submission, api);
          if (!result) {
            results[i] = this.#pending(item, waiting, submission);
            continue;
          }
          results[i] = result;
        } catch (error) {
          results[i] = this.#pending(item, error, submission);
          if (
            error instanceof TypeError ||
            (error instanceof HttpError && error.status >= 500)
          )
            continue;
        }
        pending.delete(i);
      }
      const ms = Math.min(POLL_INTERVAL_MS, deadline - now().getTime());
      if (pending.size && ms > 0) {
        const delay =
          this.#options.delay ??
          ((ms, signal) => sleep(ms, undefined, { signal }));
        await delay(ms, signal).catch((error) => {
          if (!signal.aborted) throw error;
        });
      }
    }
    context.signal?.throwIfAborted();
    return results;
  }

  async #submitter(
    api: Api,
    context: ValidationProviderContext,
    signal: AbortSignal,
    now: () => Date,
  ) {
    const repository = await realpath(context.repositoryPath);
    const { applicationId, environment, stateDirectory } = this.#options;
    const state = await canonicalConfigPath(
      join(
        stateDirectory ?? codexSecurityStateDirectory(environment),
        "tenzai-submissions",
      ),
    );
    const roots = await commandGitProtectionRoots(
      repository,
      environment ?? process.env,
      signal,
    );
    requireOutputOutsideRepositories([repository, ...roots], state, "state");
    return async (
      occurrenceId: string,
      lead: TenzaiLeadRequest,
    ): Promise<Submission> => {
      const key = hash(
        "sha256",
        JSON.stringify([
          api.origin,
          applicationId,
          repository,
          occurrenceId,
          lead,
        ]),
      );
      const path = join(state, `${key}.receipt.json`);
      const read = () => readFile(path, "utf8").catch(nullIfMissingFile);
      const accepted = await withPublicationLock(
        state,
        key,
        signal,
        async () => {
          const saved = await read();
          let previous;
          if (saved != null) {
            const data: unknown = JSON.parse(saved);
            if (isRecord(data) && data["pending"] === true)
              throw new Error(
                `Tenzai may have accepted this test. Check the application before removing ${path} to authorize another paid test.`,
              );
            previous = receipt.parse(data);
            if (
              !previous.restartRequired ||
              !context.restartFailedOccurrences?.has(occurrenceId)
            )
              return previous;
          }
          const submittedAt = now().toISOString();
          // The POST has no idempotency key. Preserve uncertainty across lost responses and crashes.
          await writeAtomicJson(path, { pending: true, submittedAt });
          let sending = false;
          try {
            await context.checkSubmissionTarget?.(signal);
            signal.throwIfAborted();
            sending = true;
            const created = await api.call(
              `/v1/applications/${applicationId}/tests`,
              lead,
            );
            const accepted = {
              testId: z.object({ id }).parse(created).id,
              submittedAt,
            };
            await writeAtomicJson(path, accepted);
            return accepted;
          } catch (error) {
            const rejected =
              error instanceof HttpError &&
              error.status >= 400 &&
              error.status < 500 &&
              error.status !== 408;
            if (!sending || rejected) {
              if (previous) await writeAtomicJson(path, previous);
              else await rm(path);
            }
            throw error;
          }
        },
      );
      return {
        ...accepted,
        markRestartRequired: () =>
          withPublicationLock(state, key, signal, async () => {
            const saved = await read();
            if (saved && JSON.parse(saved).testId === accepted.testId)
              await writeAtomicJson(path, {
                ...accepted,
                restartRequired: true,
              });
          }),
      };
    };
  }

  #pending(
    item: AnyFinding | string,
    error: unknown,
    submission?: Submission,
  ): ValidationProviderAssessment {
    const assessment = unavailableAssessment(this, error);
    const severity =
      typeof item === "string" ? "unknown" : (severityLevel(item) ?? "unknown");
    if (submission) assessment.provenance.referenceId = submission.testId;
    assessment.record = {
      itemId:
        (typeof item === "string" ? undefined : occurrence(item)) ?? "unknown",
      provider: this.name,
      verdict: "UNAVAILABLE",
      disposition: "deferred",
      unavailable: assessment.unavailable,
      severityBefore: severity,
      severityAfter: severity,
      claimMatch: "unknown",
      reasons: [],
      freshness: { stale: false, reasons: [] },
      ...(submission && {
        findingId: submission.testId,
        submittedAt: submission.submittedAt,
      }),
    };
    return assessment;
  }

  async #poll(
    item: AnyFinding,
    submission: Submission,
    api: Api,
  ): Promise<ValidationProviderAssessment | undefined> {
    const { testId, submittedAt } = submission;
    const { applicationId } = this.#options;
    const path = `/v1/tests/${testId}`;
    const test = tenzaiTest(await api.call(path), testId, applicationId);
    const status = test["status"];
    const terminalStatus =
      text(isRecord(status) ? status["type"] : status) ?? "UNKNOWN";
    if (RUNNING.has(terminalStatus)) return;
    const failed = ["ERROR", "FAILED", "CANCELED", "CANCELLED"].includes(
      terminalStatus,
    );
    if (!failed && terminalStatus !== "SUCCESS")
      throw new Error(
        `Unrecognized Tenzai test status ${terminalStatus}. Receipt retained.`,
      );
    const statusMessage = text(asRecord(status)?.["message"]);
    const completedAt = text(test["completedAt"]);
    if (!failed && !completedAt)
      throw new Error("Missing Tenzai completion time. Receipt retained.");
    if (
      completedAt &&
      (!z.iso.datetime({ offset: true }).safeParse(completedAt).success ||
        Date.parse(completedAt) < Date.parse(submittedAt))
    ) {
      const reason =
        "Tenzai completion time is invalid or predates submission.";
      const stale = this.#pending(item, reason, submission);
      stale.record!.freshness = {
        stale: true,
        reasons: [reason],
        evidenceCreatedAt: completedAt,
      };
      return stale;
    }
    // A test was created for exactly one claim. A result is usable only for its sole lead.
    const lead = single(await api.call(`${path}/leads?size=100`));
    const found = single(await api.call(`${path}/findings?size=100`));
    const state = text(lead?.["status"]);
    const alertId = clip(text(item["findingId"])!, LIMITS.alertId);
    const config = test["profileConfig"];
    if (config != null) {
      const profile = asRecord(config);
      if (
        profile?.["alertId"] !== alertId ||
        profile["profile"] !== "EXTERNAL_LEAD" ||
        profile["target"] !== this.#target
      )
        throw new Error("Tenzai returned a different submitted claim.");
    }
    const leadId = lead && id.parse(lead["id"]);
    if (
      lead &&
      (id.parse(lead["testId"]) !== testId ||
        (lead["alertId"] != null && lead["alertId"] !== alertId) ||
        (lead["appId"] != null && id.parse(lead["appId"]) !== applicationId))
    )
      throw new Error("Tenzai returned a different lead.");
    if (
      found &&
      (!id.safeParse(found["id"]).success ||
        id.parse(found["testId"]) !== testId ||
        id.parse(found["appId"]) !== applicationId ||
        id.parse(found["leadId"]) !== leadId ||
        state !== "MATERIALIZED" ||
        failed)
    )
      throw new Error(
        "Tenzai finding does not match the submitted test and lead.",
      );
    const closed = text(lead?.["closedReason"]);
    const reason = statusMessage ?? closed;
    if ((failed && (!lead || state === "OPEN")) || state === "BLOCKED") {
      if (!submission.restartRequired) await submission.markRestartRequired();
      const pending = this.#pending(item, restart, submission);
      Object.assign(pending.record!, {
        verdict: "INCONCLUSIVE",
        terminalStatus,
        statusMessage,
        restartRequired: true,
        reasons: [{ basis: "RUNTIME", reason: reason ?? terminalStatus }],
      });
      return pending;
    }
    if (failed || !lead)
      throw new Error("Incomplete Tenzai evidence. Receipt retained.");
    const [disposition, verdict, explanation] = conclusion(
      state,
      !!found,
      closed,
    );
    const base = this.#console ?? consoleOrigin(api.origin);
    const key = tenzaiConsoleId(text(found?.["applicationFindingId"]) ?? "");
    const issueUrl =
      base &&
      `${base}/apps/${tenzaiConsoleId(applicationId)}/${key ? `findings/${key}` : `tests/${tenzaiConsoleId(testId)}`}`;
    const severity = severityLevel(item) ?? "unknown";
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
        itemId: occurrence(item)!,
        provider: this.name,
        verdict,
        disposition,
        terminalStatus,
        statusMessage: [statusMessage, deployment].filter(Boolean).join(" "),
        findingId: testId,
        submittedAt,
        issueUrl,
        issueId: text(found?.["displayId"]) ?? text(found?.["id"]),
        severityBefore: severity,
        severityAfter: severity,
        providerSeverity: text(found?.["severity"])?.toLowerCase(),
        resultScope: "finding",
        claimMatch: "unknown",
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

export function tenzaiProviderFromConfig(
  config: Record<string, unknown>,
): TenzaiValidationProvider {
  return new TenzaiValidationProvider({
    targetUrl: text(config["target_url"]) ?? "",
    applicationId: text(config["application_id"]) ?? "",
    consoleBaseUrl: text(config["console_base_url"]),
    waitMinutes:
      typeof config["wait_minutes"] === "number"
        ? config["wait_minutes"]
        : undefined,
  });
}
