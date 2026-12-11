import { z } from "zod";
import { CodexSecurityError } from "./errors.js";
import {
  hostedScannerHttp,
  scannerEnvironmentValue,
  type HostedScannerHttpOptions,
} from "./hosted-scanner-http.js";
import { isRecord } from "./record.js";
import { requiredText, text } from "./scanner-import.js";
import { TENZAI_TOKEN_ENV } from "./tenzai-environment.js";

export const tenzaiUUID = z.regexes.guid;
const TENZAI_API_ORIGIN = "https://api.tenzai.io";

const BASE62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

// Tenzai console links encode the API UUID as 22 base62 characters.
export function tenzaiId(input: string, label = "Tenzai Test ID"): string {
  const value = input.trim();
  if (tenzaiUUID.test(value)) return value.toLowerCase();
  if (/^[0-9A-Za-z]{22}$/u.test(value)) {
    let number = 0n;
    for (const character of value)
      number = number * 62n + BigInt(BASE62.indexOf(character));
    if (number >> 128n === 0n) {
      const hex = number.toString(16).padStart(32, "0");
      return [
        hex.slice(0, 8),
        hex.slice(8, 12),
        hex.slice(12, 16),
        hex.slice(16, 20),
        hex.slice(20),
      ].join("-");
    }
  }
  throw new CodexSecurityError(
    `${label} must be a UUID or the 22-character ID in the Tenzai console link.`,
  );
}

/** Tenzai console links carry UUIDs as 22 base62 characters. */
export function tenzaiConsoleId(uuid: string): string | undefined {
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

export function tenzaiOrigin(configured: string, label: string): string {
  const url = URL.parse(configured);
  if (url?.protocol !== "https:" || url.href !== `${url.origin}/`)
    throw new CodexSecurityError(`${label} must be an HTTPS origin.`);
  return url.origin;
}

/** The non-secret parts of a host's authorization for a Tenzai deployment. */
export function tenzaiDestination(environment = process.env) {
  const origin = tenzaiOrigin(
    scannerEnvironmentValue(environment, "TENZAI_API_URL") ?? TENZAI_API_ORIGIN,
    "TENZAI_API_URL",
  );
  const orgId =
    scannerEnvironmentValue(environment, "TENZAI_ORG_ID") || undefined;
  return {
    origin,
    orgId: orgId && tenzaiUUID.test(orgId) ? orgId.toLowerCase() : orgId,
  };
}

export function tenzaiConnection(
  dependencies: HostedScannerHttpOptions,
  suppliedToken?: string,
  callerSignal?: AbortSignal,
) {
  const environment = dependencies.environment ?? process.env;
  const { origin, orgId } = tenzaiDestination(environment);
  const token = requiredText(
    suppliedToken ?? scannerEnvironmentValue(environment, TENZAI_TOKEN_ENV),
    "Tenzai access token (TENZAI_SERVICE_ACCOUNT_TOKEN)",
  );
  if (/[\0\r\n]/u.test(token))
    throw new Error(
      "TENZAI_SERVICE_ACCOUNT_TOKEN cannot contain a NUL or line break.",
    );
  const authorization = `Bearer ${token}`;
  const { signal, requestText } = hostedScannerHttp(dependencies, callerSignal);
  async function call(path: string, body?: object): Promise<unknown> {
    const url = new URL(path, origin);
    if (orgId) url.searchParams.set("org_id", orgId);
    return JSON.parse(await requestText(url, authorization, body));
  }
  return { origin, orgId, signal, call };
}

export function tenzaiTest(
  test: unknown,
  testId: string,
  applicationId?: string,
) {
  if (
    !isRecord(test) ||
    text(test["id"])?.toLowerCase() !== testId ||
    (applicationId &&
      text(test["applicationId"])?.toLowerCase() !== applicationId)
  )
    throw new CodexSecurityError(
      "Tenzai returned a different Test or application than requested.",
    );
  return test;
}
