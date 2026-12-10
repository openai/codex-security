import { CodexSecurityError } from "./errors.js";
import {
  hostedScannerHttp,
  scannerEnvironmentValue,
  type HostedScannerHttpOptions,
} from "./hosted-scanner-http.js";
import { isRecord } from "./record.js";
import { requiredText, text } from "./scanner-import.js";
import { TENZAI_TOKEN_ENV } from "./tenzai-environment.js";

export const TENZAI_API_ORIGIN = "https://api.tenzai.io";

const BASE62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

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
  if (
    url === null ||
    url.protocol !== "https:" ||
    url.username ||
    url.password ||
    url.search ||
    url.hash ||
    url.pathname !== "/"
  )
    throw new CodexSecurityError(
      `${label} must be an https origin without a path.`,
    );
  return url.origin;
}

export function tenzaiConnection(
  dependencies: HostedScannerHttpOptions,
  suppliedToken?: string,
  callerSignal?: AbortSignal,
) {
  const environment = dependencies.environment ?? process.env;
  const origin = tenzaiOrigin(
    scannerEnvironmentValue(environment, "TENZAI_API_URL") ?? TENZAI_API_ORIGIN,
    "Tenzai API origin",
  );
  const token = requiredText(
    suppliedToken ?? scannerEnvironmentValue(environment, TENZAI_TOKEN_ENV),
    "Tenzai access token (TENZAI_SERVICE_ACCOUNT_TOKEN)",
  );
  if (/[\0\r\n]/u.test(token))
    throw new Error(
      "TENZAI_SERVICE_ACCOUNT_TOKEN cannot contain a NUL or line break.",
    );
  const authorization = `Bearer ${token}`;
  const orgId = scannerEnvironmentValue(environment, "TENZAI_ORG_ID");
  const { signal, requestText } = hostedScannerHttp(dependencies, callerSignal);
  async function call(path: string, body?: object): Promise<unknown> {
    const url = new URL(path, origin);
    if (orgId) url.searchParams.set("org_id", orgId);
    return JSON.parse(await requestText(url, authorization, body));
  }
  return { origin, signal, call };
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
