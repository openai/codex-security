import { TENZAI_TOKEN_ENV } from "./tenzai-environment.js";
import { z } from "zod";
import { CodexSecurityError } from "./errors.js";
import {
  hostedScannerHttp,
  scannerEnvironmentValue,
  type HostedScannerHttpOptions,
} from "./hosted-scanner-http.js";
import { isRecord } from "./record.js";
import { array, record, requiredText, text } from "./scanner-import.js";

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
export const tenzaiCollectionSchema = z.object({
  format: z.literal(tenzaiCollectionFormat),
  apiOrigin: z.string(),
  testId: z.string(),
  appId: z.string().optional(),
  findingCount: z.number().int().nonnegative(),
  items: z.array(z.record(z.string(), z.unknown())),
  total: z.number().int().nonnegative(),
  page: z.literal(1),
  pages: z.literal(1),
});
export type TenzaiCollectionReport = z.infer<typeof tenzaiCollectionSchema>;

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

function normalizedId(id: string) {
  return tenzaiUUID.test(id) ? id.toLowerCase() : id;
}

export function sameTenzaiId(a: unknown, b: unknown) {
  return (
    typeof a === "string" &&
    typeof b === "string" &&
    normalizedId(a) === normalizedId(b)
  );
}

export function tenzaiScope(
  rows: Record<string, unknown>[],
  initial?: { testId: string | null; appId: string | null },
) {
  let testId = initial?.testId ?? null;
  let appId = initial?.appId ?? null;
  for (const row of rows) {
    const test = requiredText(row["testId"], "Tenzai Test ID");
    const app =
      row["appId"] == null
        ? null
        : requiredText(row["appId"], "Tenzai application ID");
    testId ??= test;
    appId ??= app;
    if (!sameTenzaiId(test, testId) || (app && !sameTenzaiId(app, appId)))
      throw new CodexSecurityError(
        "Tenzai finding belongs to a different Test or application.",
      );
  }
  return { testId, appId };
}

/** Collect one Tenzai Test's findings through the Tenzai API without changing Tenzai. */
export async function collectTenzaiFindings(
  options: TenzaiCollectionOptions,
  dependencies: HostedScannerHttpOptions = {},
): Promise<TenzaiCollectionReport> {
  const { origin, call, signal } = tenzaiConnection(
    dependencies,
    options.token,
    options.signal,
  );
  const testId = tenzaiId(options.testId, "Tenzai Test ID");
  const wanted = [...new Set(options.findingIds)];
  const base = `/v1/tests/${testId}`;
  const test = tenzaiTest(await call(base), testId);
  let scope = tenzaiScope([{ testId, appId: test["applicationId"] }]);

  const collected: Record<string, unknown>[] = [];
  const seen = new Set<string>();
  let expected: number | undefined;
  for (let page = 1; ; page++) {
    const document = await call(
      `${base}/findings?page=${page}&size=${PAGE_SIZE}`,
    );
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
    const rows = array(document["items"], "Tenzai findings").map((row) =>
      record(row, "Tenzai finding"),
    );
    scope = tenzaiScope(rows, scope);
    for (const row of rows) {
      const id = requiredText(row["id"], "Tenzai finding ID").toLowerCase();
      if (seen.has(id))
        throw new CodexSecurityError(
          "Tenzai repeated findings across pages; retry the collection.",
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
  if (wanted.length) {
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
    ...(scope.appId ? { appId: normalizedId(scope.appId) } : {}),
    findingCount: items.length,
    items,
    total: items.length,
    page: 1,
    pages: 1,
  };
}
