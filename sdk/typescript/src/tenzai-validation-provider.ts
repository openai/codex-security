import { hash } from "node:crypto";
import { readFile, realpath, rm } from "node:fs/promises";
import { join } from "node:path";
import { z } from "zod";
import type { Finding } from "./models.js";
import { withPublicationLock, writeAtomicJson } from "./publication-state.js";
import { isRecord } from "./record.js";
import {
  canonicalConfigPath,
  codexSecurityStateDirectory,
  requireOutputOutsideRepositories,
} from "./runtime.js";
import { nullIfMissingFile } from "./targets.js";
import { TENZAI_API_ORIGIN } from "./tenzai-collector.js";
import {
  unavailableAssessment,
  type ValidationItemRecord,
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

/** A Test in one of these states has not finished; a paused Test has stopped. */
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
  /**
   * Tenzai API origin for SDK callers. Project files cannot set it: the access
   * token is sent only to the hosted service or to TENZAI_API_URL, which is
   * chosen in the same place as the token.
   */
  apiUrl?: string;
  /** Use this Tenzai application instead of the one named after the target host. */
  applicationId?: string;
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

export interface TenzaiLeadRequest {
  profile: "EXTERNAL_LEAD";
  alertId: string;
  title: string;
  category: string;
  target: string;
  ruleId?: string;
  severity?: string;
  cwe?: string;
  description?: string;
  supportingEvidence?: string;
}

const receipt = z.object({
  testId: z.string().min(1),
  applicationId: z.string().min(1),
  submittedAt: z.string().min(1),
});
type Receipt = z.infer<typeof receipt>;
type Submission = Receipt & { receiptPath: string };
interface TenzaiApi {
  origin: string;
  get(path: string): Promise<unknown>;
  post(path: string, body: unknown): Promise<unknown>;
}

function text(value: unknown): string | undefined {
  return typeof value === "string" && value.trim() ? value.trim() : undefined;
}

function clip(value: string, limit: number): string {
  return value.length <= limit ? value : `${value.slice(0, limit - 1)}…`;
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
  const severity = (finding as Record<string, unknown>)["severity"];
  return text(isRecord(severity) ? severity["level"] : severity)?.toLowerCase();
}

function occurrence(finding: AnyFinding): string | undefined {
  const fields = finding as Record<string, unknown>;
  return text(fields["occurrenceId"]) ?? text(fields["findingId"]);
}

/**
 * Describe one finding as a Tenzai single-issue test request. Tenzai receives
 * the claim and where it lives in the source, never the source itself.
 */
export function findingToTenzaiLead(
  finding: AnyFinding,
  targetUrl: string,
): TenzaiLeadRequest {
  const fields = finding as Record<string, unknown>;
  const findingId = text(fields["findingId"]);
  const title = text(fields["title"]);
  if (findingId === undefined || title === undefined)
    throw new Error("not submittable: no finding identifier or title");
  const taxonomy = isRecord(fields["taxonomy"]) ? fields["taxonomy"] : {};
  const attackPath = isRecord(fields["attackPath"]) ? fields["attackPath"] : {};
  const reachability = isRecord(attackPath["reachability"])
    ? attackPath["reachability"]
    : {};
  const rootCause = isRecord(fields["rootCause"]) ? fields["rootCause"] : {};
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
    "",
    "Reported from source review only; no runtime request was made.",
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

function httpsOrigin(value: string, label: string): string {
  const url = URL.parse(value);
  if (
    url === null ||
    url.protocol !== "https:" ||
    url.username ||
    url.password ||
    url.search ||
    url.hash ||
    (url.pathname !== "/" && url.pathname !== "")
  )
    throw new Error(
      `${label} must be an https origin without a path, such as ${TENZAI_API_ORIGIN}.`,
    );
  return url.origin;
}

const BASE62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

/** Tenzai console links carry UUIDs as 22 base62 characters. */
function base62(uuid: string): string | undefined {
  const hex = uuid.replaceAll("-", "");
  if (!/^[0-9a-f]{32}$/iu.test(hex)) return undefined;
  let value = BigInt(`0x${hex}`);
  let encoded = "";
  while (value > 0n) {
    encoded = BASE62[Number(value % 62n)] + encoded;
    value /= 62n;
  }
  return encoded.padStart(22, "0");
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

function defaultDelay(milliseconds: number, signal?: AbortSignal) {
  return new Promise<void>((resolve, reject) => {
    const abort = () => {
      clearTimeout(timer);
      reject(signal!.reason);
    };
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", abort);
      resolve();
    }, milliseconds);
    if (signal?.aborted) abort();
    else signal?.addEventListener("abort", abort, { once: true });
  });
}

function page(value: unknown): Record<string, unknown>[] {
  const items = isRecord(value) ? value["items"] : undefined;
  return Array.isArray(items) ? items.filter(isRecord) : [];
}

/** Provider explanations are conclusions for a report, not proof bodies. */
function reasonText(value: unknown): string | undefined {
  const reason = text(value)?.replace(/\s+/gu, " ");
  return reason === undefined ? undefined : clip(reason, 600);
}

export class TenzaiValidationProvider implements ValidationProvider {
  readonly name = "tenzai";
  readonly version = "1";
  readonly #options: TenzaiValidationOptions;
  readonly #target: string;

  constructor(options: TenzaiValidationOptions) {
    const target = URL.parse(options.targetUrl ?? "");
    if (target === null || !/^https?:$/u.test(target.protocol))
      throw new Error(
        "Tenzai validation requires target_url, the http(s) URL of the running application.",
      );
    this.#options = options;
    this.#target = target.toString();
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
    const now = this.#options.now ?? (() => new Date());
    const wait = Math.ceil(
      (this.#options.waitMinutes ?? DEFAULT_WAIT_MINUTES) * 60_000,
    );
    const deadline = now().getTime() + wait;
    const delay = this.#options.delay ?? defaultDelay;
    const timeout = AbortSignal.timeout(wait);
    const timedOut = () => timeout.aborted || now().getTime() >= deadline;
    const signal = context.signal
      ? AbortSignal.any([context.signal, timeout])
      : timeout;

    const results: ValidationProviderAssessment[] = new Array(supplied.length);
    const submissions: (Submission | undefined)[] = new Array(supplied.length);
    let pending = supplied.map((_, index) => index);
    const interrupted = new Map<number, unknown>();
    try {
      const api = this.#api(signal);
      const submit = await this.#submitter(api, context, signal, now);
      // Submit the complete scope before waiting on any result.
      for (const index of pending) {
        const item = supplied[index]!;
        let lead: TenzaiLeadRequest;
        try {
          if (typeof item === "string")
            throw new Error("not submittable: no structured finding");
          lead = findingToTenzaiLead(item, this.#target);
        } catch (error) {
          const reason = error instanceof Error ? error.message : String(error);
          results[index] = {
            ...unavailableAssessment(
              this,
              `${reason} No Tenzai test was started for this finding.`,
            ),
            record: {
              ...this.#record(item, "UNAVAILABLE"),
              invalidInput: true,
            },
          };
          continue;
        }
        try {
          submissions[index] = await submit(lead);
        } catch (error) {
          signal.throwIfAborted();
          results[index] = this.#failed(item, error);
        }
      }
      pending = pending.filter((index) => !results[index]);

      for (;;) {
        for (const index of pending) {
          const submission = submissions[index]!;
          try {
            const assessment = await this.#poll(
              supplied[index] as AnyFinding,
              submission,
              api,
            );
            interrupted.delete(index);
            if (assessment) results[index] = assessment;
          } catch (error) {
            if (context.signal?.aborted) throw error;
            // A rejected request will not succeed later; a network failure or
            // server error may, so the test keeps being polled until the deadline.
            const status = (error as { status?: number }).status;
            if (status !== undefined && status >= 400 && status < 500)
              results[index] = this.#accepted(
                supplied[index] as AnyFinding,
                submission,
                unavailableAssessment(this, error),
              );
            else interrupted.set(index, error);
          }
        }
        pending = pending.filter((index) => !results[index]);
        if (pending.length === 0 || timedOut()) break;
        await delay(
          Math.min(POLL_INTERVAL_MS, Math.max(0, deadline - now().getTime())),
          signal,
        ).catch(() => undefined);
        if (context.signal?.aborted) throw context.signal.reason;
      }
    } catch (error) {
      for (const index of pending)
        results[index] ??= this.#failed(supplied[index]!, error);
      pending = [];
    }
    // Still running at the deadline: the receipt lets a later run keep polling.
    for (const index of pending) {
      const submission = submissions[index];
      results[index] = submission
        ? this.#accepted(
            supplied[index] as AnyFinding,
            submission,
            unavailableAssessment(
              this,
              interrupted.has(index)
                ? `The Tenzai test could not be read before the deadline: ${interrupted.get(index) instanceof Error ? (interrupted.get(index) as Error).message : String(interrupted.get(index))} Repeat validation later to collect its result.`
                : "The Tenzai test is still running. Repeat validation later to collect its result.",
            ),
          )
        : this.#failed(supplied[index]!, "No Tenzai test was started.");
    }
    return results;
  }

  #api(signal: AbortSignal): TenzaiApi {
    const environment = this.#options.environment ?? process.env;
    const origin = httpsOrigin(
      this.#options.apiUrl ??
        environment["TENZAI_API_URL"] ??
        TENZAI_API_ORIGIN,
      "Tenzai API origin (TENZAI_API_URL)",
    );
    const token =
      this.#options.token ?? environment["TENZAI_SERVICE_ACCOUNT_TOKEN"];
    if (!token)
      throw new Error(
        "Tenzai validation requires an access token in TENZAI_SERVICE_ACCOUNT_TOKEN.",
      );
    if (/[\0\r\n]/u.test(token))
      throw new Error(
        "TENZAI_SERVICE_ACCOUNT_TOKEN cannot contain a NUL or line break.",
      );
    const request = this.#options.fetch ?? fetch;
    const call = async (
      method: "GET" | "POST",
      path: string,
      body?: unknown,
    ): Promise<unknown> => {
      const url = new URL(path, origin);
      const response = await request(url, {
        method,
        headers: {
          accept: "application/json",
          authorization: `Bearer ${token}`,
          ...(body !== undefined && { "content-type": "application/json" }),
        },
        ...(body !== undefined && { body: JSON.stringify(body) }),
        redirect: "error",
        signal,
      });
      const raw = await response.text();
      if (!response.ok) {
        const error = new Error(
          `Tenzai ${method} ${url.pathname} failed (HTTP ${response.status})${raw ? `: ${clip(raw, 400)}` : "."}`,
        ) as Error & { status?: number };
        error.status = response.status;
        throw error;
      }
      return raw ? (JSON.parse(raw) as unknown) : null;
    };
    return {
      origin,
      get: (path: string) => call("GET", path),
      post: (path: string, body: unknown) => call("POST", path, body),
    };
  }

  /** Use the application named after the target host, creating it on first use. */
  async #application(api: TenzaiApi) {
    if (this.#options.applicationId) return this.#options.applicationId;
    const name = new URL(this.#target).host;
    const find = async () =>
      page(
        await api.get(
          `/v1/applications?${new URLSearchParams({ name, size: "100" })}`,
        ),
      ).find((app) => text(app["name"])?.toLowerCase() === name.toLowerCase());
    const existing = await find();
    if (existing) return z.string().min(1).parse(existing["id"]);
    try {
      const created = await api.post("/v1/applications", {
        name,
        description:
          "Created by Codex Security to test findings against this target.",
        targets: [{ url: this.#target }],
        credentials: { items: [], guidelines: null },
        code: { sources: [], guidelines: null },
        resources: { sources: [], guidelines: null },
        guidelines: null,
      });
      return z
        .string()
        .min(1)
        .parse(isRecord(created) && created["id"]);
    } catch (error) {
      // A concurrent run created the same-named application first.
      if ((error as { status?: number }).status !== 422) throw error;
      const winner = await find();
      if (!winner) throw error;
      return z.string().min(1).parse(winner["id"]);
    }
  }

  /** Persist each started test so a later run polls it instead of starting another. */
  async #submitter(
    api: TenzaiApi,
    context: ValidationProviderContext,
    signal: AbortSignal,
    now: () => Date,
  ) {
    const repository = await realpath(context.repositoryPath);
    const state = await canonicalConfigPath(
      join(
        this.#options.stateDirectory ??
          codexSecurityStateDirectory(this.#options.environment),
        "tenzai-submissions",
      ),
    );
    requireOutputOutsideRepositories([repository], state, "state");
    let checked: Promise<void> | undefined;
    let application: Promise<string> | undefined;
    return async (lead: TenzaiLeadRequest): Promise<Submission> => {
      const key = hash(
        "sha256",
        JSON.stringify([
          api.origin,
          this.#options.applicationId ?? "",
          repository,
          lead,
        ]),
      );
      const receiptPath = join(state, `${key}.receipt.json`);
      return withPublicationLock(state, key, signal, async () => {
        const saved = await readFile(receiptPath, "utf8").catch(
          nullIfMissingFile,
        );
        if (saved != null)
          return { ...receipt.parse(JSON.parse(saved)), receiptPath };
        // Verify the scan snapshot once, and only when a new test will start.
        if (context.checkSubmissionTarget)
          await (checked ??= context.checkSubmissionTarget(signal));
        const applicationId = await (application ??= this.#application(api));
        const created = await api.post(
          `/v1/applications/${encodeURIComponent(applicationId)}/tests`,
          { profileConfig: lead },
        );
        const accepted: Receipt = {
          testId: z
            .string()
            .min(1)
            .parse(isRecord(created) && created["id"]),
          applicationId,
          submittedAt: now().toISOString(),
        };
        await writeAtomicJson(receiptPath, accepted);
        return { ...accepted, receiptPath };
      });
    };
  }

  /** Read one test. Returns nothing while it is still running. */
  async #poll(
    finding: AnyFinding,
    submission: Submission,
    api: TenzaiApi,
  ): Promise<ValidationProviderAssessment | undefined> {
    const id = encodeURIComponent(submission.testId);
    const test = await api.get(`/v1/tests/${id}`);
    const status = isRecord(test) ? test["status"] : undefined;
    const testStatus =
      text(isRecord(status) ? status["type"] : status)?.toUpperCase() ??
      "UNKNOWN";
    // Tenzai confirms the lead first and records the finding as the test ends,
    // so the conclusion is read only once the test has finished.
    if (RUNNING.has(testStatus)) return undefined;
    const statusMessage = reasonText(
      isRecord(status) ? status["message"] : undefined,
    );
    const lead = page(await api.get(`/v1/tests/${id}/leads?size=100`))[0];
    const found = page(await api.get(`/v1/tests/${id}/findings?size=100`))[0];
    const leadStatus = text(lead?.["status"])?.toUpperCase();
    const closed = reasonText(lead?.["closedReason"]);
    const completedAt = text(isRecord(test) ? test["completedAt"] : undefined);

    const conclude = (
      disposition: ValidationProviderAssessment["disposition"],
      verdict: string,
      reason: string,
      unavailable?: string,
    ): ValidationProviderAssessment => {
      const providerSeverity = text(found?.["severity"])?.toLowerCase();
      const issueUrl = this.#consoleUrl(api, submission, found);
      const record: ValidationItemRecord = {
        ...this.#record(finding, verdict),
        findingId: submission.testId,
        submittedAt: submission.submittedAt,
        ...(text(found?.["displayId"]) && {
          issueId: text(found?.["displayId"]),
        }),
        ...(issueUrl && { issueUrl }),
        disposition,
        terminalStatus: testStatus,
        ...(statusMessage && { statusMessage }),
        ...(providerSeverity && { providerSeverity }),
        resultScope: "finding",
        // Tenzai exploited the flaw over the network, as an attacker would.
        ...(disposition === "reportable" && { reachableFromAttacker: true }),
        reasons: [{ basis: "RUNTIME", reason }],
        freshness: {
          ...(completedAt && {
            evidenceCreatedAt: completedAt,
            validatedAt: completedAt,
          }),
          stale: false,
          reasons: [],
        },
        ...(unavailable && { unavailable }),
      };
      return {
        disposition,
        report: `Tenzai ${verdict.toLowerCase().replaceAll("_", " ")}: ${reason}`,
        provenance: {
          provider: this.name,
          providerVersion: this.version,
          referenceId: submission.testId,
          ...(issueUrl && { referenceUrl: issueUrl }),
          ...(completedAt && { validatedAt: completedAt }),
        },
        ...(unavailable && { unavailable }),
        record,
      };
    };

    if (leadStatus === "MATERIALIZED" || found)
      return conclude(
        "reportable",
        "CONFIRMED",
        "Tenzai reproduced the flaw on the running application and recorded a finding.",
      );
    if (leadStatus === "INVALIDATED")
      return conclude(
        "suppressed",
        "REFUTED",
        closed ??
          "Tenzai tested the flaw on the running application and disproved it.",
      );
    if (leadStatus === "UNCONFIRMED")
      return conclude(
        "not_applicable",
        "NOT_EXPLOITED",
        closed ??
          "Tenzai did not exploit the flaw because its impact on the running application would be low.",
      );
    // No conclusion was reached. Forget the test so a later run starts a new
    // one after the blocker, such as missing credentials, has been cleared.
    await rm(submission.receiptPath, { force: true });
    const reason =
      statusMessage ??
      closed ??
      (leadStatus === "BLOCKED"
        ? "Tenzai is blocked on a prerequisite such as credentials or access."
        : `The Tenzai test ended (${testStatus}) without a conclusion.`);
    return conclude(
      "deferred",
      "INCONCLUSIVE",
      reason,
      "The Tenzai test ended without a conclusion. Resolve the reported blocker, then repeat validation to start a new test.",
    );
  }

  /** Link to the confirmed finding, or to the test, in the Tenzai console. */
  #consoleUrl(
    api: TenzaiApi,
    submission: Submission,
    found: Record<string, unknown> | undefined,
  ): string | undefined {
    const configured = this.#options.consoleBaseUrl;
    const base = configured
      ? httpsOrigin(configured, "Tenzai console_base_url")
      : consoleOrigin(api.origin);
    const application = base62(submission.applicationId);
    if (base === undefined || application === undefined) return undefined;
    const finding = base62(text(found?.["applicationFindingId"]) ?? "");
    if (finding) return `${base}/apps/${application}/findings/${finding}`;
    const test = base62(submission.testId);
    return test && `${base}/apps/${application}/tests/${test}`;
  }

  #record(finding: AnyFinding | string, verdict: string): ValidationItemRecord {
    const severity =
      typeof finding === "string"
        ? "unknown"
        : (severityLevel(finding) ?? "unknown");
    return {
      itemId:
        (typeof finding === "string" ? undefined : occurrence(finding)) ??
        "unknown",
      provider: this.name,
      verdict,
      // Tenzai's result is supplemental: it never changes the Codex severity.
      severityBefore: severity,
      severityAfter: severity,
      reasons: [],
      // Codex has not independently reproduced the claim.
      claimMatch: "unknown",
      freshness: { stale: false, reasons: [] },
    };
  }

  /** A finding no test could be started for still reports why, as a record. */
  #failed(
    finding: AnyFinding | string,
    reason: unknown,
  ): ValidationProviderAssessment {
    const assessment = unavailableAssessment(this, reason);
    return {
      ...assessment,
      record: {
        ...this.#record(finding, "UNAVAILABLE"),
        disposition: "deferred",
        unavailable: assessment.unavailable!,
      },
    };
  }

  /** Keep the accepted test's identity on a result that is not final yet. */
  #accepted(
    finding: AnyFinding,
    submission: Submission,
    assessment: ValidationProviderAssessment,
  ): ValidationProviderAssessment {
    return {
      ...assessment,
      provenance: {
        ...assessment.provenance,
        referenceId: submission.testId,
      },
      record: {
        ...this.#record(finding, "UNAVAILABLE"),
        findingId: submission.testId,
        submittedAt: submission.submittedAt,
        disposition: "deferred",
        ...(assessment.unavailable && { unavailable: assessment.unavailable }),
      },
    };
  }
}

export function tenzaiProviderFromConfig(
  config: Record<string, unknown>,
): TenzaiValidationProvider {
  return new TenzaiValidationProvider({
    targetUrl: text(config["target_url"]) ?? "",
    applicationId: text(config["application_id"]),
    consoleBaseUrl: text(config["console_base_url"]),
    waitMinutes:
      typeof config["wait_minutes"] === "number"
        ? config["wait_minutes"]
        : undefined,
  });
}
