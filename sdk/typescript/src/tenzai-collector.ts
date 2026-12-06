import { CodexSecurityError } from "./errors.js";
import {
  hostedScannerHttp,
  scannerEnvironmentValue,
  stringifyHostedEvidence,
  type HostedScannerHttpOptions,
} from "./hosted-scanner-http.js";
import { isRecord } from "./record.js";
import { array, requiredText, text } from "./scanner-import.js";

export const TENZAI_API_ORIGIN = "https://api.tenzai.io";
export const tenzaiCollectionFormat = "tenzai-test-findings-collection/v1";

export const tenzaiUUID =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/iu;
const BASE62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
const PAGE_SIZE = 100;

/**
 * The lowercase UUID an identifier names. Tenzai console links carry a UUID
 * as 22 base62 characters; the API takes the UUID itself.
 */
export function tenzaiId(input: unknown, label: string): string {
  const value = requiredText(input, label).trim();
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

export interface TenzaiCollectionOptions {
  /** Tenzai Test whose findings are collected, by UUID or console link ID. */
  testId: string;
  /** Collect only these findings, by native UUID or display ID such as FIND-123. */
  findingIds?: readonly string[];
  token?: string;
  signal?: AbortSignal;
}

/**
 * A complete single-page findings response, the shape `publish findings
 * --provider tenzai` reads, with the collection scope alongside it.
 */
export interface TenzaiCollectionReport {
  format: typeof tenzaiCollectionFormat;
  apiOrigin: string;
  testId: string;
  appId?: string;
  findingCount: number;
  items: Record<string, unknown>[];
  total: number;
  page: 1;
  pages: 1;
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
    (url.pathname !== "/" && url.pathname !== "")
  )
    throw new CodexSecurityError(
      `${label} must be an https origin without a path.`,
    );
  return url.origin;
}

export function tenzaiConnection(
  environment: NodeJS.ProcessEnv,
  suppliedToken?: string,
) {
  const origin = tenzaiOrigin(
    scannerEnvironmentValue(environment, "TENZAI_API_URL") ?? TENZAI_API_ORIGIN,
    "Tenzai API origin",
  );
  const token = requiredText(
    suppliedToken ??
      scannerEnvironmentValue(environment, "TENZAI_SERVICE_ACCOUNT_TOKEN"),
    "Tenzai access token (TENZAI_SERVICE_ACCOUNT_TOKEN)",
  );
  if (/[\0\r\n]/u.test(token))
    throw new Error(
      "TENZAI_SERVICE_ACCOUNT_TOKEN cannot contain a NUL or line break.",
    );
  return { origin, authorization: `Bearer ${token}` };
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

/** Collect one Tenzai Test's findings through the Tenzai API without changing Tenzai. */
export async function collectTenzaiFindings(
  options: TenzaiCollectionOptions,
  dependencies: HostedScannerHttpOptions = {},
): Promise<TenzaiCollectionReport> {
  const environment = dependencies.environment ?? process.env;
  const { origin, authorization } = tenzaiConnection(
    environment,
    options.token,
  );
  const testId = tenzaiId(options.testId, "Tenzai Test ID");
  const { getJson, signal } = hostedScannerHttp(dependencies, options.signal);
  const base = `${origin}/v1/tests/${encodeURIComponent(testId)}`;
  // Collectors keep vendor numbers exact on the wire; Tenzai findings carry
  // only small scores and line numbers, so plain JSON is what the reader takes.
  const get = async (url: URL) =>
    JSON.parse(
      stringifyHostedEvidence(await getJson(url, authorization)),
    ) as unknown;

  const test = tenzaiTest(await get(new URL(base)), testId);
  const appId = text(test["applicationId"])?.toLowerCase();

  const collected: Record<string, unknown>[] = [];
  const seen = new Set<string>();
  let expected: number | undefined;
  for (let page = 1; ; page++) {
    const endpoint = new URL(`${base}/findings`);
    endpoint.search = new URLSearchParams({
      page: String(page),
      size: String(PAGE_SIZE),
    }).toString();
    const document = await get(endpoint);
    if (!isRecord(document))
      throw new CodexSecurityError("Tenzai returned an invalid findings page.");
    const total = document["total"];
    // Offset pagination can skip or repeat a row if findings change between reads.
    if (
      typeof total !== "number" ||
      (expected !== undefined && total !== expected)
    )
      throw new CodexSecurityError(
        "Tenzai findings changed across pages; retry the collection.",
      );
    expected = total;
    const rows = array(document["items"], "Tenzai findings");
    for (const row of rows) {
      if (!isRecord(row))
        throw new CodexSecurityError("Tenzai returned an invalid finding.");
      const id = requiredText(row["id"], "Tenzai finding ID").toLowerCase();
      if (seen.has(id))
        throw new CodexSecurityError(
          "Tenzai repeated findings across pages; retry the collection.",
        );
      if (
        text(row["testId"])?.toLowerCase() !== testId ||
        (appId &&
          row["appId"] != null &&
          text(row["appId"])?.toLowerCase() !== appId)
      )
        throw new CodexSecurityError(
          "Tenzai returned a finding from a different Test or application than requested.",
        );
      seen.add(id);
      collected.push(row);
    }
    if (collected.length >= total || rows.length === 0) break;
  }
  if (collected.length !== expected)
    throw new CodexSecurityError(
      "Tenzai returned an incomplete findings list; retry the collection.",
    );
  signal?.throwIfAborted();

  let items = collected;
  if (options.findingIds?.length) {
    const wanted = [...new Set(options.findingIds)];
    items = wanted.map((selected) => {
      const matches = collected.filter(
        (row) =>
          text(row["id"])?.toLowerCase() === selected.toLowerCase() ||
          row["displayId"] === selected,
      );
      if (matches.length !== 1)
        throw new CodexSecurityError(
          `Tenzai Test ${testId} has ${matches.length === 0 ? "no" : "more than one"} finding matching ${selected}.`,
        );
      return matches[0]!;
    });
    if (new Set(items).size !== items.length)
      throw new CodexSecurityError(
        "Select each Tenzai finding once, by its UUID or its display ID.",
      );
  }
  return {
    format: tenzaiCollectionFormat,
    apiOrigin: origin,
    testId,
    ...(appId ? { appId } : {}),
    findingCount: items.length,
    items,
    total: items.length,
    page: 1,
    pages: 1,
  };
}
