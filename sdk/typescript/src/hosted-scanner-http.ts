import { retryAfterDateDelay, waitForRetry } from "./deduplication/retry.js";
import {
  canonicalNumber,
  checkReportNumber,
} from "./external-import-contract.js";
import { CodexSecurityError, errorMessage } from "./errors.js";
import { normalizeHostedGitRepositoryUrl } from "./hosted-git-repository.js";
import { sortedJsonMembers } from "./record.js";
import { record } from "./scanner-import.js";
import { declaredScannerRepositoryUrl } from "./scanner-repository-url.js";

export interface HostedScannerHttpOptions {
  environment?: NodeJS.ProcessEnv;
  fetch?: (url: URL, init: RequestInit) => Promise<Response>;
  signal?: AbortSignal;
}

// Our minimum Node runtime provides source-aware JSON parsing. Our SDK targets ES2022 types.
export const wireJson = JSON as JSON & {
  rawJSON(source: string): { rawJSON: string };
  isRawJSON(value: unknown): value is { rawJSON: string };
};
export function hostedNumberToken(value: unknown): string | undefined {
  return wireJson.isRawJSON(value) ? value.rawJSON : undefined;
}

// Raw JSON numbers are represented as JavaScript objects during lossless parsing.
export function hostedResponseRecord(value: unknown, label: string) {
  return record(hostedNumberToken(value) ?? value, label);
}

/** Keep wire numbers exact. Native SDK numbers must round-trip through JSON. */
export function parseHostedScannerJson(
  source: string,
  numbers: "raw" | "native" = "raw",
): unknown {
  return JSON.parse(
    source,
    (_key: string, value: unknown, context?: { source?: string }) => {
      if (typeof value !== "number") return value;
      const raw = wireJson.rawJSON(context!.source!);
      if (numbers === "raw") return raw;
      checkReportNumber(raw);
      return value;
    },
  );
}

/** Order members on capture so replay ignores differences in vendor member order. */
export function stringifyHostedResponse(
  value: unknown,
  formatNumber?: (token: string) => string,
): string {
  return JSON.stringify(value, (_key, field: unknown) => {
    if (wireJson.isRawJSON(field))
      return formatNumber
        ? wireJson.rawJSON(formatNumber(field.rawJSON))
        : field;
    return sortedJsonMembers(field);
  });
}

/** Store native evidence by exact numeric value, independently of its wire spelling. */
export function stringifyHostedEvidence(value: unknown): string {
  return stringifyHostedResponse(value, canonicalNumber);
}

export function hostedRepositoryUrl(value: unknown, label: string): string {
  // Hosted Git URLs retain %23 and %3F as path bytes; a literal query or fragment is rejected.
  return declaredScannerRepositoryUrl(value, label, "local", {
    allowEncodedQueryAndFragment: true,
  });
}

/** Normalize the provider's HTTP or independently identified SSH repository address. */
export function hostedNativeRepositoryUrl(
  value: unknown,
  label: string,
  additionalGitHost?: string,
): string {
  const source = additionalGitHost ? `https://${additionalGitHost}` : undefined;
  const normalized =
    typeof value === "string" && value.trim() === value
      ? normalizeHostedGitRepositoryUrl(value, source, source !== undefined)
      : value;
  return hostedRepositoryUrl(normalized, label);
}

export function scannerEnvironmentValue(
  environment: NodeJS.ProcessEnv,
  requested: string,
) {
  const exact = environment[requested];
  if (process.platform !== "win32") return exact;
  // A scan can override a case-insensitive process.env with its own spelling.
  function callerDeclares(key: string): boolean {
    for (
      let owner: object | null = environment;
      owner && owner !== process.env;
      owner = Object.getPrototypeOf(owner)
    ) {
      if (Object.hasOwn(owner, key)) return true;
    }
    return false;
  }
  if (exact !== undefined && callerDeclares(requested)) return exact;
  // Node includes enumerable prototype keys and sorts competing spellings.
  const keys: string[] = [];
  for (const name in environment) {
    if (name.toUpperCase() === requested) keys.push(name);
  }
  keys.sort();
  const key = keys.find(callerDeclares) ?? keys[0];
  if (key !== undefined) return key === requested ? exact : environment[key];
}

/** Use the selected vendor credential only with its configured service origin. */
export function hostedScannerToken(
  environment: NodeJS.ProcessEnv,
  tokenName: string,
  explicitToken: string | undefined,
  origin: string,
  ...originNames: string[]
): string | undefined {
  const token =
    explicitToken ?? scannerEnvironmentValue(environment, tokenName);
  if (token) {
    for (const name of originNames) {
      const configured = scannerEnvironmentValue(environment, name);
      if (!configured) continue;
      if (URL.parse(configured)?.origin !== origin)
        throw new Error(
          `${name} does not match ${origin}. Select a matching API origin and ${tokenName} before collecting findings.`,
        );
      break;
    }
  }
  return token;
}

function retryAfterMs(response: Response): number | undefined {
  if (response.status !== 429) return;
  const hint = response.headers.get("retry-after");
  if (!hint) return;
  const delay = /^\d+$/u.test(hint)
    ? Number(hint) * 1000
    : retryAfterDateDelay(hint, response.headers.get("date"));
  return delay <= 10_000 ? delay : undefined;
}

// A proxy's failure page can be arbitrarily large, including when chunked or compressed.
// Bound only the remote diagnostic; successful vendor findings use the normal parser.
const HTTP_ERROR_DETAIL_BYTES = 64 * 1024;

export class ScannerHttpError extends CodexSecurityError {
  constructor(
    readonly status: number,
    message: string,
    options?: ErrorOptions,
  ) {
    super(message, options);
  }
}

async function scannerHttpError(
  method: "GET" | "POST",
  url: URL,
  response: Response,
  signal?: AbortSignal,
) {
  const retry = response.headers.get("retry-after");
  const status = `${method} ${url.origin}${url.pathname} failed (HTTP ${response.status})${retry ? `; Retry-After: ${retry}` : ""}`;
  const reader = response.body?.getReader();
  if (!reader) return new ScannerHttpError(response.status, `${status}.`);
  const decoder = new TextDecoder();
  let remaining = HTTP_ERROR_DETAIL_BYTES;
  let detail = "";
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) {
        detail += decoder.decode();
        break;
      }
      const prefix = value.subarray(0, remaining);
      detail += decoder.decode(prefix, { stream: true });
      remaining -= prefix.byteLength;
      if (prefix.byteLength < value.byteLength) {
        void reader.cancel().catch(() => undefined);
        detail += `\nShowing the first ${HTTP_ERROR_DETAIL_BYTES} bytes of the error response.`;
        break;
      }
    }
  } catch (cause) {
    // Preserve a rejected POST status even when cancellation interrupts its diagnostics.
    if (method === "GET") signal?.throwIfAborted();
    const received = detail ? `: ${detail}` : "";
    return new ScannerHttpError(
      response.status,
      `${status}${received}\nReading the error response failed: ${errorMessage(cause)}`,
      { cause },
    );
  } finally {
    reader.releaseLock();
  }
  return new ScannerHttpError(
    response.status,
    `${status}${detail ? `: ${detail}` : "."}`,
  );
}

export function hostedScannerHttp(
  dependencies: HostedScannerHttpOptions,
  callerSignal?: AbortSignal,
  parse = parseHostedScannerJson,
) {
  const { signal: transportSignal } = dependencies;
  const signal =
    callerSignal && transportSignal
      ? AbortSignal.any([callerSignal, transportSignal])
      : (callerSignal ?? transportSignal);
  signal?.throwIfAborted();
  const request = dependencies.fetch?.bind(dependencies) ?? fetch;
  async function requestJson(url: URL, authorization: string, body?: object) {
    signal?.throwIfAborted();
    if (/[\0\r\n]/u.test(authorization))
      throw new Error("Scanner API token cannot contain a NUL or line break.");
    const method = body === undefined ? "GET" : "POST";
    const attempt = () =>
      request(new URL(url), {
        method,
        headers: {
          accept: "application/vnd.api+json, application/json",
          authorization,
          ...(body && { "content-type": "application/json" }),
        },
        ...(body && { body: JSON.stringify(body) }),
        redirect: "error",
        signal,
      });
    let response = await attempt();
    // A POST can start a paid test. Only replay reads.
    const delay = method === "GET" ? retryAfterMs(response) : undefined;
    if (delay !== undefined) {
      void response.body?.cancel().catch(() => undefined);
      if (delay > 0) await waitForRetry(delay, signal);
      signal?.throwIfAborted();
      response = await attempt();
    }
    if (!response.ok)
      throw await scannerHttpError(method, url, response, signal);
    return parse(
      new TextDecoder("utf-8", { fatal: true }).decode(
        await response.arrayBuffer(),
      ),
    );
  }
  return {
    signal,
    requestJson,
    getJson: (url: URL, auth: string) => requestJson(url, auth),
  };
}
