import { CodexSecurityError } from "./errors.js";
import {
  hostedScannerHttp,
  hostedScannerToken,
  scannerEnvironmentValue,
  stringifyHostedEvidence,
  type HostedScannerHttpOptions,
} from "./hosted-scanner-http.js";
import { isRecord } from "./record.js";
import { array, requiredText, text } from "./scanner-import.js";

export const TENZAI_API_ORIGIN = "https://api.tenzai.io";
export const tenzaiCollectionFormat = "tenzai-test-findings-collection/v1";

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/iu;
const PAGE_SIZE = 100;

export interface TenzaiCollectionOptions {
  /** Tenzai Test UUID whose findings are collected. */
  testId: string;
  /** Collect only these findings, by native UUID or display ID such as FIND-123. */
  findingIds?: readonly string[];
  /** Tenzai API origin; defaults to TENZAI_API_URL, then the hosted service. */
  apiOrigin?: string;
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

function apiOrigin(
  environment: NodeJS.ProcessEnv,
  selected: string | undefined,
): string {
  const configured =
    selected ?? scannerEnvironmentValue(environment, "TENZAI_API_URL");
  if (!configured) return TENZAI_API_ORIGIN;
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
      "Tenzai API origin must be an https origin without a path, such as https://api.tenzai.io.",
    );
  return url.origin;
}

/** Collect one Tenzai Test's findings through the Tenzai API without changing Tenzai. */
export async function collectTenzaiFindings(
  options: TenzaiCollectionOptions,
  dependencies: HostedScannerHttpOptions = {},
): Promise<TenzaiCollectionReport> {
  const environment = dependencies.environment ?? process.env;
  const origin = apiOrigin(environment, options.apiOrigin);
  const token = requiredText(
    // The token is used only with the origin its environment names, if any.
    hostedScannerToken(
      environment,
      "TENZAI_SERVICE_ACCOUNT_TOKEN",
      options.token,
      origin,
      "TENZAI_API_URL",
    ),
    "Tenzai access token (TENZAI_SERVICE_ACCOUNT_TOKEN)",
  );
  const testId = requiredText(options.testId, "Tenzai Test ID");
  if (!UUID.test(testId))
    throw new CodexSecurityError(
      "Tenzai Test ID must be the Test's UUID, as shown by tenzai test list.",
    );
  const { getJson, signal } = hostedScannerHttp(dependencies, options.signal);
  const base = `${origin}/v1/tests/${encodeURIComponent(testId)}`;
  // Collectors keep vendor numbers exact on the wire; Tenzai findings carry
  // only small scores and line numbers, so plain JSON is what the reader takes.
  const get = async (url: URL) =>
    JSON.parse(
      stringifyHostedEvidence(await getJson(url, `Bearer ${token}`)),
    ) as unknown;

  const test = await get(new URL(base));
  if (!isRecord(test) || test["id"] !== testId)
    throw new CodexSecurityError(
      "Tenzai returned a different Test than requested.",
    );
  const appId = text(test["applicationId"]);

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
      const id = requiredText(row["id"], "Tenzai finding ID");
      if (seen.has(id))
        throw new CodexSecurityError(
          "Tenzai repeated findings across pages; retry the collection.",
        );
      if (row["testId"] !== testId)
        throw new CodexSecurityError(
          "Tenzai returned a finding from a different Test than requested.",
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
        (row) => row["id"] === selected || row["displayId"] === selected,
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
