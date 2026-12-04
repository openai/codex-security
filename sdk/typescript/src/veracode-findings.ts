import { z } from "zod";
import { CodexSecurityError } from "./errors.js";
import type { Provider } from "./external-import-models.js";
import {
  type ExternalImportTarget,
  validateExternalEvidence,
} from "./external-import-contract.js";
import type { ExternalFinding, ExternalFindings } from "./external-findings.js";
import { isRecord } from "./record.js";
import {
  array,
  normalizeRecords,
  scannerJsonReader,
  record,
  requiredText,
  stableId,
  text,
} from "./scanner-import.js";
import {
  declaredScannerRepositoryUrl,
  repositoryScopeValidator,
} from "./scanner-repository-url.js";
import { isSafeNonNegativeInteger } from "./value.js";

const flag = z
  .string()
  .regex(/^(true|false)$/iu)
  .toLowerCase();
const severityScore = z
  .string()
  .regex(/^[0-5]$/u)
  .transform(Number);
const cvssScore = z
  .union([z.string().trim().min(1), z.number()])
  .pipe(z.coerce.number<string | number>().min(0).max(10));
const severityByScore = [
  "informational",
  "low",
  "low",
  "medium",
  "high",
  "critical",
] as const;
const applicationGuid = z.guid().toLowerCase();
const applicationPath = /^\/appsec\/v1\/applications\/([^/]+)$/u;

function integer(value: unknown, label: string, minimum = 0): number {
  if (!isSafeNonNegativeInteger(value) || value < minimum)
    throw new Error(
      `Veracode ${label} must be an integer of at least ${minimum}.`,
    );
  return value;
}

function guid(value: unknown): string {
  const result = applicationGuid.safeParse(value);
  if (!result.success)
    throw new Error("Expected a Veracode application context GUID.");
  return result.data;
}

function halUrl(value: unknown, label: string): URL {
  const link = record(value, `Veracode ${label} link`);
  const href = requiredText(link["href"], `Veracode ${label} href`);
  const template =
    link["templated"] === true && /\{([?&])[\w]+(?:,[\w]+)*\}$/u.exec(href);
  const concrete = template ? href.slice(0, template.index) : href;
  const parts = /^https?:\/\/([^/?#\\]+)(\/[^?#]*)(?:\?[^#]*)?$/iu.exec(
    concrete,
  );
  const url = URL.parse(concrete);
  if (
    !url ||
    !parts ||
    (template && (template[1] === "&") !== concrete.includes("?")) ||
    parts[1]!.includes("@") ||
    /[{}\\\s\p{Cc}]/u.test(concrete) ||
    parts[2] !== url.pathname
  )
    throw new Error(`Invalid Veracode ${label} HAL URL.`);
  return url;
}

function applicationScope(url: URL) {
  const match = applicationPath.exec(url.pathname);
  if (!match || url.href.includes("?"))
    throw new Error(
      "Expected a Veracode application HAL URL without query parameters.",
    );
  const application = guid(match[1]);
  return {
    origin: url.origin,
    application,
    applicationUrl: `${url.origin}/appsec/v1/applications/${application}`,
  };
}

type Scope = ReturnType<typeof applicationScope>;

function requireApplication(row: Record<string, unknown>, scope: Scope) {
  if (
    row["context_type"] !== "APPLICATION" ||
    guid(row["context_guid"]) !== scope.application
  )
    throw new Error(
      "Veracode findings must belong to the same APPLICATION policy context; sandbox and mixed applications are unsupported.",
    );
}

function occurrenceId(row: Record<string, unknown>, scope: Scope): string {
  if (row["scan_type"] !== "STATIC")
    throw new Error("Only Veracode STATIC findings are supported.");
  return stableId("veracode-static-policy", [
    scope.origin,
    scope.application,
    row["context_type"],
    scope.application,
    integer(row["issue_id"], "issue_id", 1),
  ]);
}

const nativeId = /^veracode-static-policy:[a-f0-9]{64}$/u;

function hasVeracodeRow(row: unknown): boolean {
  return (
    isRecord(row) &&
    "context_guid" in row &&
    "context_type" in row &&
    "scan_type" in row &&
    "issue_id" in row
  );
}

function hasVeracodeEvidence(data: unknown, id: string): boolean {
  if (!isRecord(data)) return false;
  const application =
    typeof data["applicationUrl"] === "string" &&
    applicationPath.test(URL.parse(data["applicationUrl"])?.pathname ?? "");
  const repository = "sourceRepositoryUrl" in data;
  const row = hasVeracodeRow(data["row"]);
  // Other providers can retain a raw vendor row or choose any occurrence ID.
  // Corroborate the native row or ID with its repository and application envelope.
  return (
    (row && (application || repository)) ||
    (nativeId.test(id) && application && repository)
  );
}

function retainedRepository(
  provider: Provider,
  finding: ExternalFinding,
  target: ExternalImportTarget,
): { url: string; scope?: string } | undefined {
  const {
    source_finding_id: id,
    evidence: { source_data: sourceData },
  } = finding;
  if (provider !== "veracode") {
    if (hasVeracodeEvidence(sourceData, id))
      throw new CodexSecurityError(
        "Retained Veracode evidence requires the veracode provider.",
      );
    return;
  }
  const data = isRecord(sourceData) ? sourceData : {};
  const native =
    nativeId.test(id) ||
    hasVeracodeRow(isRecord(data["row"]) ? data["row"] : data);
  if (!native && !("sourceRepositoryUrl" in data)) return;
  const url = declaredScannerRepositoryUrl(
    data["sourceRepositoryUrl"],
    "Veracode",
    target,
  );
  if (!native) return { url };
  const scope = applicationScope(
    halUrl({ href: data["applicationUrl"] }, "retained application"),
  );
  const row = record(data["row"], "Veracode retained finding");
  requireApplication(row, scope);
  if (id !== occurrenceId(row, scope))
    throw new Error(
      "Veracode source finding ID contradicts the retained native occurrence.",
    );
  return { url, scope: scope.applicationUrl };
}

export const veracodeReportRepositories = repositoryScopeValidator(
  { provider: "veracode", label: "Veracode", scope: "application" },
  retainedRepository,
);

function readSelection(
  url: URL,
  scope: Scope,
  number: number,
  size: number,
  rel: string,
) {
  const match = /^\/appsec\/v2\/applications\/([^/]+)\/findings$/u.exec(
    url.pathname,
  );
  if (
    url.origin !== scope.origin ||
    !match ||
    guid(match[1]) !== scope.application
  )
    throw new Error(
      "Veracode HAL links must identify the same origin and findings application.",
    );
  const query = url.searchParams;
  const check = compileRowSelection(query);
  // Collection self links may omit pagination. Navigation uses the API defaults.
  for (const [key, expected, defaultValue] of [
    ["page", number, 0],
    ["size", size, 50],
  ] as const) {
    const values = query.getAll(key);
    if (
      values.length
        ? values.length !== 1 || values[0] !== String(expected)
        : rel !== "self" && expected !== defaultValue
    )
      throw new Error(`Veracode HAL ${key} does not match the declared page.`);
    query.delete(key);
  }
  query.sort();
  return { filter: query.toString(), check };
}

function readPage(input: unknown) {
  const document = record(input, "Veracode HAL findings page");
  const {
    total_elements,
    number: pageNumber,
    size: pageSize,
    total_pages,
  } = record(document["page"], "Veracode page metadata");
  const total = integer(total_elements, "page.total_elements");
  const number = integer(pageNumber, "page.number");
  const size = integer(pageSize, "page.size", 1);
  const pages = integer(total_pages, "page.total_pages");
  const embedded =
    document["_embedded"] === undefined && total === 0
      ? { findings: [] }
      : record(document["_embedded"], "Veracode HAL _embedded");
  if (
    document["error"] != null ||
    (document["status"] != null && document["status"] !== 200) ||
    [document["errors"], embedded["errors"]].some(
      (errors) =>
        errors != null && !(Array.isArray(errors) && errors.length === 0),
    )
  )
    throw new Error(
      "Veracode returned an error, not a complete findings page.",
    );
  const rows = array(embedded["findings"], "Veracode _embedded.findings");
  if (
    !(pages === Math.ceil(total / size) || (total === 0 && pages === 1)) ||
    number >= Math.max(1, pages) ||
    rows.length !== Math.min(size, total - number * size)
  )
    throw new Error("Incomplete or inconsistent Veracode HAL page counts.");
  const links = record(document["_links"], "Veracode HAL _links");
  const scope = applicationScope(halUrl(links["application"], "application"));
  const { filter, check } = readSelection(
    halUrl(links["self"], "self"),
    scope,
    number,
    size,
    "self",
  );

  const positions: Record<string, number> = {
    first: 0,
    last: Math.max(0, pages - 1),
    next: number + 1,
    prev: number - 1,
    previous: number - 1,
  };
  for (const [rel, link] of Object.entries(links)) {
    if (rel === "application" || rel === "self") continue;
    if (Object.hasOwn(positions, rel)) {
      const position = positions[rel]!;
      if (
        position < 0 ||
        position >= Math.max(1, pages) ||
        readSelection(halUrl(link, rel), scope, position, size, rel).filter !==
          filter
      )
        throw new Error(
          `Contradictory Veracode ${rel} page link or selection.`,
        );
    } else {
      for (const reference of Array.isArray(link) ? link : [link]) {
        const url = halUrl(reference, rel);
        const app = /^\/appsec\/v[12]\/applications\/([^/]+)/u.exec(
          url.pathname,
        );
        if (
          url.origin !== scope.origin ||
          (app && guid(app[1]) !== scope.application)
        )
          throw new Error(
            `Veracode ${rel} link contradicts the origin or application.`,
          );
      }
    }
  }
  return { rows, scope, check, filter, number, size, total, pages };
}

// The Findings API schema uses a numeric CWE and a category name. HAL exports
// can expand either field to a descriptor containing its ID and name.
function findingDetails(row: Record<string, unknown>): Record<string, unknown> {
  const details = record(row["finding_details"], "Veracode finding_details");
  const { cwe, finding_category: category } = details;
  if (typeof cwe !== "number" && typeof category !== "string") return details;
  return {
    ...details,
    cwe: typeof cwe === "number" ? { id: cwe } : cwe,
    finding_category:
      typeof category === "string" ? { name: category } : category,
  };
}

function contradiction(field: string): never {
  throw new Error(`Veracode finding contradicts the ${field} selection.`);
}

function compileRowSelection(query: URLSearchParams) {
  const scans = query.getAll("scan_type");
  if (
    query.has("context") ||
    query.has("sca_dep_mode") ||
    query.has("sca_scan_mode") ||
    scans.length > 1 ||
    scans.some((type) => type !== "STATIC")
  )
    throw new Error(
      "Only the Veracode STATIC APPLICATION policy selection is supported, not sandbox, DAST or SCA.",
    );
  function scalar<T extends string | number>(
    key: string,
    schema: z.ZodType<T>,
  ) {
    const values = query.getAll(key);
    if (!values.length) return;
    const value = schema.safeParse(values[0]).data;
    if (values.length !== 1 || value === undefined)
      throw new Error(`Invalid Veracode ${key} selection.`);
    query.set(key, String(value));
    return value;
  }
  const violates = scalar("violates_policy", flag);
  const newOnly = scalar("new", flag) === "true";
  const excludeAnnotations = scalar("include_annot", flag) === "false";
  scalar("include_exp_date", flag);
  const idFilters = new Map<string, Set<string>>();
  for (const field of ["cwe", "finding_category"]) {
    const ids = new Set<string>();
    for (const list of query.getAll(field)) {
      for (const id of list.split(",")) ids.add(id.replace(/^0+(?=\d)/u, ""));
    }
    if (!ids.size) continue;
    query.set(field, [...ids].sort().join(","));
    idFilters.set(field, ids);
  }
  const scoreFilters = ["severity", "cvss"].flatMap((field) => {
    const parse = field === "severity" ? severityScore : cvssScore;
    const exact = scalar(field, parse);
    const minimum = scalar(`${field}_gte`, parse);
    return exact !== undefined || minimum !== undefined
      ? [{ field, exact, minimum }]
      : [];
  });
  return (row: Record<string, unknown>) => {
    if (
      newOnly &&
      record(row["finding_status"], "Veracode finding_status")["new"] !== true
    )
      contradiction("new");
    if (
      excludeAnnotations &&
      Array.isArray(row["annotations"]) &&
      row["annotations"].length
    )
      contradiction("include_annot");
    if (idFilters.size || scoreFilters.length) {
      const details = findingDetails(row);
      for (const [field, ids] of idFilters) {
        if (row["scan_type"] !== "STATIC") continue;
        const entry = record(details[field], `Veracode ${field}`);
        const id = integer(entry["id"], `${field} ID`);
        if (!ids.has(String(id))) contradiction(field);
      }
      for (const { field, exact, minimum } of scoreFilters) {
        const score =
          field === "severity"
            ? integer(details[field], field)
            : cvssScore.safeParse(details[field]).data;
        if (
          score === undefined ||
          (exact !== undefined && score !== exact) ||
          (minimum !== undefined && score < minimum)
        )
          contradiction(field);
      }
    }
    if (scans.length && row["scan_type"] !== "STATIC")
      throw new Error(
        "Veracode finding contradicts the requested STATIC scan type.",
      );
    if (
      violates !== undefined &&
      row["violates_policy"] !== (violates === "true")
    )
      contradiction("violates_policy");
  };
}

function readReport(input: unknown) {
  let selection: ReturnType<typeof readPage> | undefined;
  const pages = (Array.isArray(input) ? input : [input])
    .map((value) => {
      const page = readPage(value);
      // Equal canonical filters and application URLs imply the same row checks.
      selection ??= page;
      const matchesSelection =
        page.total === selection.total &&
        page.size === selection.size &&
        page.scope.applicationUrl === selection.scope.applicationUrl &&
        page.filter === selection.filter;
      return { number: page.number, rows: page.rows, matchesSelection };
    })
    .sort((left, right) => left.number - right.number);
  if (
    !selection ||
    pages.length !== Math.max(1, selection.pages) ||
    pages.some((page, index) => page.number !== index || !page.matchesSelection)
  )
    throw new Error(
      "Supply every Veracode page exactly once with stable totals, selection, origin and application context.",
    );
  const { scope, check } = selection;
  const seen = new Set<string>();
  const rows: Record<string, unknown>[] = [];
  for (const page of pages) {
    for (const value of page.rows) {
      const row = record(value, "Veracode finding");
      requireApplication(row, scope);
      check(row);
      const issue = row["issue_id"];
      if (
        typeof row["scan_type"] === "string" &&
        isSafeNonNegativeInteger(issue) &&
        issue > 0
      ) {
        const key = `${row["scan_type"]}:${issue}`;
        if (seen.has(key))
          throw new Error(
            "Overlapping Veracode findings repeat a native issue; recollect the complete selection.",
          );
        seen.add(key);
      }
      rows.push(row);
    }
  }
  return { scope, rows };
}

export function normalizeVeracodeFindings(
  input: unknown,
  sourceRepositoryUrl: string,
  target: ExternalImportTarget = "cloud",
): ExternalFindings {
  const repository = declaredScannerRepositoryUrl(
    sourceRepositoryUrl,
    "Veracode",
    target,
  );
  const { scope, rows } = readReport(input);
  return normalizeRecords(
    rows,
    (row) => {
      const details = findingDetails(row);
      const status = record(row["finding_status"], "Veracode finding_status");
      const cwe = record(details["cwe"], "Veracode CWE");
      const weakness = `CWE-${integer(cwe["id"], "CWE ID", 1)}`;
      const category =
        details["finding_category"] == null
          ? null
          : record(details["finding_category"], "Veracode finding category");
      const severity =
        severityByScore[integer(details["severity"], "severity")];
      if (!severity)
        throw new Error("Veracode severity must be on the native 0–5 scale.");
      return validateExternalEvidence(
        {
          title: text(category?.["name"]) ?? text(cwe["name"]) ?? weakness,
          severity,
          description: text(row["description"]),
          details: {
            kind: "sast",
            repository: { url: repository },
            source_status: requiredText(
              status["status"],
              "Veracode finding status",
            ),
            weakness_ids: [weakness],
          },
          source_data: structuredClone({
            sourceRepositoryUrl: repository,
            applicationUrl: scope.applicationUrl,
            row,
          }),
        },
        target,
      );
    },
    (row) => occurrenceId(row, scope),
    target,
  );
}

export const readVeracodeFindings = scannerJsonReader(
  normalizeVeracodeFindings,
);
