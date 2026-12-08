import {
  hostedScannerHttp,
  scannerEnvironmentValue,
  type HostedScannerHttpOptions,
} from "./hosted-scanner-http.js";
import { CodexSecurityError } from "./errors.js";
import type {
  ExternalFindings,
  ExternalSourceRepository,
} from "./external-findings.js";
import {
  repositoryUrlKey,
  validateExternalEvidence,
} from "./external-import-contract.js";
import { asRecord } from "./record.js";
import {
  array,
  normalizeRecords,
  readScannerJson,
  record,
  requiredText,
  scannerSeverity,
  text,
} from "./scanner-import.js";
import { declaredScannerRepositoryUrl } from "./scanner-repository-url.js";

export const tenzaiReportFormat = "tenzai-test-findings/v1";

const tenzaiUUID =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/iu;
const BASE62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
const PAGE_SIZE = 100;

/**
 * The lowercase UUID an identifier names. Tenzai console links carry a UUID
 * as 22 base62 characters; the API takes the UUID itself.
 */
function testUuid(input: string): string {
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
    "Tenzai Test ID must be a UUID or the 22-character ID in the Tenzai console link.",
  );
}

export interface TenzaiCollectionOptions {
  /** Tenzai Test whose findings are collected, by UUID or console link ID. */
  testId: string;
  /** Collect only these findings, by native UUID or display ID such as FIND-123. */
  findingIds?: readonly string[] | undefined;
  token?: string;
  signal?: AbortSignal;
}

function tenzaiOrigin(configured: string): string {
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
      "TENZAI_API_URL must be an HTTPS origin without a path.",
    );
  return url.origin;
}

function normalizedId(id: string) {
  return tenzaiUUID.test(id) ? id.toLowerCase() : id;
}

function sameTenzaiId(a: unknown, b: unknown) {
  return (
    typeof a === "string" &&
    typeof b === "string" &&
    normalizedId(a) === normalizedId(b)
  );
}

function testScope(rows: Record<string, unknown>[]) {
  let testId: string | null = null;
  let appId: string | null = null;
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
        "Select Tenzai findings from one Test and application.",
      );
  }
  return { testId, appId };
}

/** Read all pages of one Test and return a native array accepted by readTenzaiFindings. */
export async function collectTenzaiFindings(
  options: TenzaiCollectionOptions,
  dependencies: HostedScannerHttpOptions = {},
): Promise<Record<string, unknown>[]> {
  const environment = dependencies.environment ?? process.env;
  const origin = tenzaiOrigin(
    scannerEnvironmentValue(environment, "TENZAI_API_URL") ??
      "https://api.tenzai.io",
  );
  const token = requiredText(
    options.token ??
      scannerEnvironmentValue(environment, "TENZAI_SERVICE_ACCOUNT_TOKEN"),
    "TENZAI_SERVICE_ACCOUNT_TOKEN",
  );
  const org = scannerEnvironmentValue(environment, "TENZAI_ORG_ID");
  const { signal, getJson } = hostedScannerHttp(dependencies, options.signal);
  const testId = testUuid(options.testId);
  const wanted = options.findingIds?.slice();
  async function get(path: string) {
    const url = new URL(`/v1/tests/${testId}${path}`, origin);
    if (org) url.searchParams.set("org_id", org);
    return record(
      await getJson(url, `Bearer ${token}`, JSON.parse),
      "Tenzai response",
    );
  }
  const test = await get("");
  if (requiredText(test["id"], "Tenzai Test ID").toLowerCase() !== testId)
    throw new CodexSecurityError("Tenzai returned a different Test.");

  const collected: Record<string, unknown>[] = [];
  const ids = new Set<string>();
  let expected: number | undefined;
  for (let page = 1; ; page++) {
    const document = await get(`/findings?page=${page}&size=${PAGE_SIZE}`);
    const total = document["total"];
    if (
      typeof total !== "number" ||
      (expected !== undefined && total !== expected)
    )
      throw new CodexSecurityError(
        "Tenzai findings changed across pages. Retry collection.",
      );
    expected = total;
    const items = array(document["items"], "Tenzai findings");
    for (const value of items) {
      const row = record(value, "Tenzai finding");
      const id = requiredText(row["id"], "Tenzai finding ID").toLowerCase();
      if (ids.has(id))
        throw new CodexSecurityError(
          "Tenzai repeated findings. Retry collection.",
        );
      ids.add(id);
      collected.push(row);
    }
    if (collected.length === total) break;
    if (collected.length > total || !items.length)
      throw new CodexSecurityError(
        "Tenzai returned an incomplete findings list. Retry collection.",
      );
  }
  signal?.throwIfAborted();
  testScope([{ testId, appId: test["applicationId"] }, ...collected]);
  if (!wanted) return collected;
  const selection = wanted.map((selected) => {
    const matches = collected.filter(
      (row) =>
        sameTenzaiId(row["id"], selected) || row["displayId"] === selected,
    );
    if (matches.length !== 1)
      throw new CodexSecurityError(
        `Tenzai Test ${testId} has ${matches.length} findings matching ${selected}.`,
      );
    return matches[0]!;
  });
  return [...new Set(selection)];
}

function reportRows(input: unknown) {
  if (Array.isArray(input)) return input;
  const document = record(input, "Tenzai report");
  if (document["items"] !== undefined) {
    const items = array(document["items"], "Tenzai findings");
    if (
      document["page"] !== 1 ||
      (document["pages"] !== 0 && document["pages"] !== 1) ||
      document["total"] !== items.length
    )
      throw new CodexSecurityError(
        "Export every Tenzai findings page with tenzai finding list --test-id UUID --paginate --output json.",
      );
    return items;
  }
  if (document["id"] !== undefined) return [document];
  throw new CodexSecurityError(
    "Expected Tenzai Test findings JSON: an array, a complete items page, or one finding.",
  );
}

/** Read the public CLI's per-Test JSON export, retaining the complete native evidence. */
export async function readTenzaiFindings(
  path: string,
  sourceRepositoryUrl: string,
): Promise<ExternalFindings> {
  const repositoryUrl = declaredScannerRepositoryUrl(
    sourceRepositoryUrl,
    "Tenzai",
    "local",
  );
  const rows = reportRows(await readScannerJson(path)).map((row) =>
    record(row, "Tenzai finding"),
  );
  const scope = testScope(rows);
  return normalizeRecords(
    rows,
    (finding) => {
      const remediation = asRecord(finding["remediation"]);
      const fixes = array(remediation?.["codeFixes"] ?? [], "Tenzai code fixes")
        .map((fix) => {
          const item = record(fix, "Tenzai code fix");
          return [text(item["title"]), text(item["description"])]
            .filter(Boolean)
            .join(": ");
        })
        .filter(Boolean);
      const description = [
        text(finding["description"]),
        text(finding["impact"]) && `Impact: ${finding["impact"]}`,
        fixes.length ? `Remediation:\n${fixes.join("\n\n")}` : null,
      ]
        .filter(Boolean)
        .join("\n\n");
      const cve = text(finding["cve"]);
      return validateExternalEvidence(
        {
          title: requiredText(finding["name"], "Tenzai finding name"),
          severity: scannerSeverity(text(finding["severity"])?.toLowerCase()),
          description: description || null,
          url: text(finding["ui_link"]),
          advisory_ids: cve ? [cve] : [],
          packages: [],
          // Tenzai paths are relative to its source bundle, which may span repositories.
          locations: [],
          source_scan_id: scope.testId,
          source_data: {
            format: tenzaiReportFormat,
            finding: structuredClone(finding),
          },
        },
        "local",
      );
    },
    (finding) => requiredText(finding["id"], "Tenzai finding ID"),
    "local",
    { report: { format: tenzaiReportFormat, repositoryUrl, ...scope } },
  );
}

/** Keep normalized reimports bound to their native finding and declared repository. */
export function tenzaiSourceRepository(
  input: ExternalFindings,
  declared: string | undefined,
  references: readonly ExternalSourceRepository[],
): ExternalSourceRepository {
  const url = declaredScannerRepositoryUrl(declared, "Tenzai", "local");
  if (input.report?.["format"] !== tenzaiReportFormat)
    throw new CodexSecurityError(
      "Tenzai imports require a report from the tenzai reader.",
    );
  for (const claim of [
    input.report["repositoryUrl"],
    ...references.map((ref) => ref.url),
  ]) {
    if (
      repositoryUrlKey(
        declaredScannerRepositoryUrl(claim, "Tenzai", "local"),
      ) !== repositoryUrlKey(url)
    )
      throw new CodexSecurityError(
        "Tenzai repository URL does not match --source-repository-url.",
      );
  }
  const rows = input.findings.map(({ source_finding_id, evidence }) => {
    validateExternalEvidence(evidence, "local");
    const data = evidence.source_data;
    const finding = record(data?.["finding"], "Tenzai retained finding");
    if (
      data?.["format"] !== tenzaiReportFormat ||
      finding["id"] !== source_finding_id ||
      !sameTenzaiId(finding["testId"], input.report!["testId"]) ||
      (finding["appId"] != null &&
        !sameTenzaiId(finding["appId"], input.report!["appId"]))
    )
      throw new CodexSecurityError(
        "Tenzai findings must retain their native identity, Test and application.",
      );
    return finding;
  });
  testScope(rows);
  return { url };
}
