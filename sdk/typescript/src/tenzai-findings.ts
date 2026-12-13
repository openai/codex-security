import { z } from "zod";
import {
  hostedScannerHttp,
  parseHostedScannerJson,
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

function uuid(value: unknown, kind: string) {
  if (typeof value !== "string" || !z.regexes.guid.test(value))
    throw new CodexSecurityError(`Tenzai ${kind} ID must be a UUID.`);
  return value.toLowerCase();
}

function findingId(finding: Record<string, unknown>) {
  return uuid(finding["id"], "finding");
}

const BASE62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

// Tenzai console links encode the API UUID as 22 base62 characters.
function testUuid(input: string): string {
  const value = input.trim();
  if (z.regexes.guid.test(value)) return value.toLowerCase();
  if (/^[0-9A-Za-z]{22}$/u.test(value)) {
    let number = 0n;
    for (const character of value)
      number = number * 62n + BigInt(BASE62.indexOf(character));
    if (number >> 128n === 0n)
      return number
        .toString(16)
        .padStart(32, "0")
        .replace(/^(.{8})(.{4})(.{4})(.{4})(.{12})$/u, "$1-$2-$3-$4-$5");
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

function sameTenzaiId(a: unknown, b: unknown) {
  return (
    typeof a === "string" &&
    a.trim() !== "" &&
    typeof b === "string" &&
    (a === b || (z.regexes.guid.test(a) && a.toLowerCase() === b.toLowerCase()))
  );
}

function testScope(
  rows: Iterable<Record<string, unknown>>,
  testId: string | null = null,
  appId: string | null = null,
) {
  for (const { testId: test, appId: app } of rows) {
    testId ??= requiredText(test, "Tenzai Test ID");
    if (app != null) appId ??= requiredText(app, "Tenzai application ID");
    if (
      !sameTenzaiId(test, testId) ||
      (app != null && !sameTenzaiId(app, appId))
    )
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
    (source) => parseHostedScannerJson(source, "native"),
  );
  const testId = testUuid(options.testId);
  const wanted = options.findingIds?.slice();
  const get = async (path: string) => {
    const url = new URL(`/v1/tests/${testId}${path}`, origin);
    if (org) url.searchParams.set("org_id", org);
    return record(await getJson(url, `Bearer ${token}`), "Tenzai response");
  };
  const test = await get("");
  if (!sameTenzaiId(test["id"], testId))
    throw new CodexSecurityError("Tenzai returned a different Test.");

  const appId = uuid(test["applicationId"], "application");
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
      const id = findingId(row);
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
  testScope(byId.values(), testId, appId);
  if (!wanted) return [...byId.values()];
  const byDisplayId = Map.groupBy(byId.values(), (row) => row["displayId"]);
  const selection = new Set<Record<string, unknown>>();
  for (const id of wanted) {
    const matches = new Set(byDisplayId.get(id));
    const native = byId.get(id.toLowerCase());
    if (native) matches.add(native);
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
  for (const { source_finding_id, evidence } of input.findings) {
    validateExternalEvidence(evidence, "local");
    if (evidence.details?.repository?.url !== undefined)
      check(evidence.details.repository.url);
    const data = evidence.source_data;
    const finding = record(data?.["finding"], "Tenzai retained finding");
    if (
      data?.["format"] !== tenzaiReportFormat ||
      findingId(finding) !== source_finding_id.toLowerCase() ||
      !sameTenzaiId(finding["testId"], input.report["testId"]) ||
      (evidence.source_scan_id != null &&
        !sameTenzaiId(evidence.source_scan_id, finding["testId"])) ||
      (finding["appId"] != null &&
        !sameTenzaiId(finding["appId"], input.report["appId"]))
    )
      throw new CodexSecurityError(
        "Tenzai findings must retain their native identity, Test and application.",
      );
  }
  return source;
}
