import { z } from "zod";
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
import { validateExternalEvidence } from "./external-import-contract.js";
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
import {
  declaredScannerRepositoryUrl,
  localScannerRepository,
} from "./scanner-repository-url.js";

export const tenzaiReportFormat = "tenzai-test-findings/v1";

const findingUuid = z.guid().toLowerCase();

function findingId(finding: Record<string, unknown>) {
  const result = findingUuid.safeParse(finding["id"]);
  if (!result.success) throw new Error("Tenzai finding ID must be a UUID.");
  return result.data;
}

export const tenzaiUUID =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/iu;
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

export interface TenzaiCollectionOptions {
  /** Tenzai Test whose findings are collected, by UUID or console link ID. */
  testId: string;
  /** Collect only these findings, by native UUID or display ID such as FIND-123. */
  findingIds?: readonly string[] | undefined;
  token?: string;
  signal?: AbortSignal;
}

export function sameTenzaiId(a: unknown, b: unknown) {
  return (
    typeof a === "string" &&
    typeof b === "string" &&
    (a === b || (tenzaiUUID.test(a) && a.toLowerCase() === b.toLowerCase()))
  );
}

export function testScope(
  rows: Iterable<Record<string, unknown>>,
  testId: string | null = null,
  appId: string | null = null,
) {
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
  const origin = URL.parse(
    scannerEnvironmentValue(environment, "TENZAI_API_URL") ??
      "https://api.tenzai.io",
  );
  if (origin?.protocol !== "https:" || origin.href !== `${origin.origin}/`)
    throw new CodexSecurityError("TENZAI_API_URL must be an HTTPS origin.");
  const token = requiredText(
    options.token ??
      scannerEnvironmentValue(environment, "TENZAI_SERVICE_ACCOUNT_TOKEN"),
    "TENZAI_SERVICE_ACCOUNT_TOKEN",
  );
  const org = scannerEnvironmentValue(environment, "TENZAI_ORG_ID");
  const { signal, getJson } = hostedScannerHttp(
    dependencies,
    options.signal,
    JSON.parse,
  );
  const testId = tenzaiId(options.testId);
  const wanted = options.findingIds?.slice();
  const get = async (path: string) => {
    const url = new URL(`/v1/tests/${testId}${path}`, origin);
    if (org) url.searchParams.set("org_id", org);
    return record(await getJson(url, `Bearer ${token}`), "Tenzai response");
  };
  const test = await get("");
  if (requiredText(test["id"], "Tenzai Test ID").toLowerCase() !== testId)
    throw new CodexSecurityError("Tenzai returned a different Test.");

  const byId = new Map<string, Record<string, unknown>>();
  let first: Record<string, unknown> | undefined;
  for (let page = 1; ; page++) {
    const response = await get(`/findings?page=${page}&size=100`);
    first ??= response;
    const { total, pages } = first;
    if (
      typeof total !== "number" ||
      !Number.isSafeInteger(total) ||
      response["total"] !== total ||
      response["pages"] !== pages ||
      (response["page"] !== undefined && response["page"] !== page)
    )
      throw new CodexSecurityError(
        "Tenzai pagination changed. Retry collection.",
      );
    const items = array(response["items"], "Tenzai findings");
    for (const value of items) {
      const row = record(value, "Tenzai finding");
      const id = requiredText(row["id"], "Tenzai finding ID").toLowerCase();
      if (byId.has(id))
        throw new CodexSecurityError("Tenzai repeated a finding ID.");
      byId.set(id, row);
    }
    const last = page === pages || (pages === 0 && total === 0);
    if (byId.size === total && (pages === undefined || last)) break;
    if (last || !items.length || byId.size >= total)
      throw new CodexSecurityError(
        "Tenzai returned an incomplete findings list.",
      );
  }
  signal?.throwIfAborted();
  const app = test["applicationId"];
  testScope(
    byId.values(),
    testId,
    app == null ? null : requiredText(app, "Tenzai application ID"),
  );
  if (!wanted) return [...byId.values()];
  const byDisplayId = Map.groupBy(byId.values(), (row) => row["displayId"]);
  const selection = new Set<Record<string, unknown>>();
  for (const id of wanted) {
    const matches = new Set(byDisplayId.get(id));
    const native = byId.get(id.toLowerCase());
    if (native && sameTenzaiId(native["id"], id)) matches.add(native);
    const [match] = matches;
    if (!match || matches.size > 1)
      throw new CodexSecurityError(
        `Tenzai Test ${testId} has ${matches.size} findings matching ${id}.`,
      );
    selection.add(match);
  }
  return [...selection];
}

function reportRows(input: unknown) {
  if (Array.isArray(input)) return input;
  const document = record(input, "Tenzai report");
  if (document["items"] !== undefined) {
    const items = array(document["items"], "Tenzai findings");
    const empty = !items.length && document["pages"] === 0;
    if (
      document["page"] !== 1 ||
      (!empty && document["pages"] !== 1) ||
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
    findingId,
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
  if (input.report?.["format"] !== tenzaiReportFormat)
    throw new CodexSecurityError(
      "Tenzai imports require a report from the tenzai reader.",
    );
  const { source, check } = localScannerRepository(
    declared,
    references,
    "Tenzai",
  );
  check(input.report["repositoryUrl"]);
  const rows = input.findings.map(({ source_finding_id, evidence }) => {
    validateExternalEvidence(evidence, "local");
    if (evidence.details?.repository?.url !== undefined)
      check(evidence.details.repository.url);
    const data = evidence.source_data;
    const finding = record(data?.["finding"], "Tenzai retained finding");
    if (
      data?.["format"] !== tenzaiReportFormat ||
      findingId(finding) !== source_finding_id.toLowerCase() ||
      !sameTenzaiId(finding["testId"], input.report!["testId"]) ||
      (evidence.source_scan_id != null &&
        !sameTenzaiId(evidence.source_scan_id, finding["testId"])) ||
      (finding["appId"] != null &&
        !sameTenzaiId(finding["appId"], input.report!["appId"]))
    )
      throw new CodexSecurityError(
        "Tenzai findings must retain their native identity, Test and application.",
      );
    return finding;
  });
  testScope(rows);
  return source;
}
