import { isDeepStrictEqual } from "node:util";
import { CodexSecurityError } from "./errors.js";
import type {
  ExternalFindings,
  ExternalSourceRepository,
} from "./external-findings.js";
import {
  repositoryUrlKey,
  validateExternalEvidence,
} from "./external-import-contract.js";
import { asRecord, isRecord } from "./record.js";
import {
  array,
  normalizeRecords,
  readScannerJson,
  record,
  relativePath,
  requiredText,
  scannerPrimaryUrl,
  scannerSeverity,
  strings,
  text,
} from "./scanner-import.js";
import { declaredScannerRepositoryUrl } from "./scanner-repository-url.js";

export const apiiroReportFormat = "apiiro-risks/v1";

type Risk = Record<string, unknown>;

function reportRisks(input: unknown) {
  const pages = Array.isArray(input) ? input : [input];
  if (
    Array.isArray(input) &&
    !pages.some((row) => isRecord(row) && "items" in row)
  )
    return { risks: input as unknown[], hasNext: false };
  let hasNext = false;
  const risks = pages.flatMap((entry) => {
    const page = record(entry, "Apiiro page");
    const next = page["next"];
    if (next != null && typeof next !== "string")
      throw new CodexSecurityError("Invalid Apiiro page cursor.");
    hasNext = !!next;
    return array(page["items"], "Apiiro risks page");
  });
  return { risks, hasNext };
}

function riskRepository(risk: Risk) {
  return asRecord(asRecord(risk["entity"])?.["details"]);
}

function isSecret(risk: Risk) {
  return (
    "secretType" in risk ||
    text(risk["riskCategory"])?.trim().toLowerCase() === "secrets"
  );
}

function retainedRisk(risk: Risk): Risk {
  if (isSecret(risk)) return keptFields(risk, secretFields) as Risk;
  // Copy only the objects that lose a field; the rest of the risk is shared.
  const copy = { ...risk };
  delete copy["previewLines"];
  delete copy["secretDigest"];
  delete copy["secretValue"];
  for (const field of ["appearances", "changeLog"])
    if (Array.isArray(copy[field]))
      copy[field] = copy[field].map((entry: unknown) => {
        if (!isRecord(entry) || !("censoredLines" in entry)) return entry;
        const rest = { ...entry };
        delete rest["censoredLines"];
        return rest;
      });
  return copy;
}

type Fields = { [name: string]: true | Fields };

const entityFields: Fields = {
  id: true,
  name: true,
  apiiroUrl: true,
  businessImpact: true,
};
const occurrenceFields: Fields = {
  branchName: true,
  commitSha: true,
  commitTime: true,
};

/**
 * The only fields retained from a secrets risk: identifiers, links, names,
 * statuses, levels, dates and code positions. Free text, tags, people and any
 * field that Apiiro adds later are dropped, at every depth, so a field that
 * can hold a secret value, a preview or a digest is never stored.
 */
const secretFields: Fields = {
  id: true,
  apiiroRiskUrl: true,
  riskLevel: true,
  riskStatus: true,
  riskCategory: true,
  riskScore: true,
  ruleName: true,
  findingName: true,
  findingCategory: true,
  secretType: true,
  secretTypeDescription: true,
  validity: true,
  detectionMethod: true,
  exposure: true,
  fileType: true,
  discoveredOn: true,
  dueDate: true,
  firstValidatedOn: true,
  lastValidatedOn: true,
  commitSha: true,
  appearancesTotal: true,
  changeLogTotal: true,
  appearances: {
    ...occurrenceFields,
    inDefaultBranch: true,
    inLatestCommit: true,
    inMonitoredBranch: true,
  },
  changeLog: { ...occurrenceFields, occurrenceType: true },
  entity: {
    type: true,
    details: {
      key: true,
      name: true,
      branchName: true,
      url: true,
      serverUrl: true,
      profileUrl: true,
      isArchived: true,
      riskLevel: true,
      businessImpact: true,
    },
  },
  source: { name: true, url: true },
  sourceCode: { filePath: true, lineNumber: true, url: true },
  riskLevelOverride: { riskLevel: true, changedOn: true },
  statusOverride: { status: true, changedOn: true, expirationDate: true },
  actionsTaken: {
    actionType: true,
    dateTaken: true,
    ticketStatus: true,
    url: true,
  },
  applications: entityFields,
  applicationGroups: entityFields,
  orgTeams: entityFields,
  insights: { name: true, sentiment: true },
};

/** A listed field holds a plain value, an object or a list of objects. */
function keptFields(value: unknown, fields: Fields): unknown {
  if (Array.isArray(value))
    return value.filter(isRecord).map((entry) => keptFields(entry, fields));
  if (!isRecord(value)) return null;
  const kept: Risk = {};
  for (const [name, field] of Object.entries(fields)) {
    if (!(name in value)) continue;
    const entry = value[name];
    if (field !== true) kept[name] = keptFields(entry, field);
    else if (entry === null || typeof entry !== "object") kept[name] = entry;
  }
  return kept;
}

// A malformed vulnerability list must reach the reader for exclusion.
function skipReason(risk: Risk) {
  if (isSecret(risk) || risk["dependencyName"] === undefined) return null;
  if (risk["riskCategory"] === "OSS licenses") return "license_risks";
  const vulnerabilities = risk["vulnerabilities"];
  if (
    vulnerabilities != null &&
    (!Array.isArray(vulnerabilities) || vulnerabilities.length)
  )
    return null;
  return Array.isArray(risk["malware"]) && risk["malware"].length
    ? "malicious_packages"
    : "without_vulnerabilities";
}

function unique(values: string[]) {
  return [...new Set(values)];
}

/** `CWE-79: Improper Neutralization...` and `cwe-79` both name CWE-79. */
function weaknessId(value: string, exact = false) {
  return (exact ? /^CWE-\d+$/iu : /^CWE-\d+/iu)
    .exec(value.trim())?.[0]
    .toUpperCase();
}

function sastEvidence(risk: Risk) {
  return {
    // The issue title is nullable; ruleName is the policy that raised the risk.
    title:
      text(risk["issueTitle"]) ??
      text(risk["findingName"]) ??
      requiredText(risk["ruleName"], "Apiiro SAST issue title"),
    description: text(risk["description"]),
    details: {
      kind: "sast",
      scanner_verdict: text(risk["triageResult"]),
      weakness_ids: unique(
        strings(risk["cweIdentifiers"]).flatMap(
          (value) => weaknessId(value) ?? [],
        ),
      ),
      remediation_instructions: text(risk["remediationInfo"]),
    },
  };
}

function ossEvidence(risk: Risk, manifestPath: string | null) {
  const vulnerabilities = array(
    risk["vulnerabilities"] ?? [],
    "Apiiro OSS vulnerabilities",
  ).map((entry) => record(entry, "Apiiro OSS vulnerability"));
  // The dependency is reported as "name: version"; Maven names contain colons.
  const dependency = requiredText(
    risk["dependencyName"],
    "Apiiro dependency name",
  );
  const split = dependency.lastIndexOf(": ");
  const name = split < 0 ? dependency : dependency.slice(0, split);
  const version = split < 0 ? null : text(dependency.slice(split + 2));
  // Identifiers mix CVE, GHSA and CWE; a vulnerability's `id` is its title.
  const advisoryIds: string[] = [];
  const weaknessIds: string[] = [];
  const fixes: string[] = [];
  const summary = vulnerabilities
    .map((row) => {
      const ids: string[] = [];
      for (const id of strings(row["identifiers"])) {
        const cwe = weaknessId(id, true);
        if (cwe) weaknessIds.push(cwe);
        else ids.push(id);
      }
      for (const id of strings(row["cweIdentifiers"])) {
        const cwe = weaknessId(id);
        if (cwe) weaknessIds.push(cwe);
      }
      for (const id of ids) advisoryIds.push(id);
      const fix = text(row["nearestFixedVersion"]);
      if (fix) fixes.push(fix);
      return `- ${text(row["id"]) ?? "Vulnerability"}${ids.length ? ` (${ids.join(", ")})` : ""}`;
    })
    .join("\n");
  const count = vulnerabilities.length;
  const onlyTitle = count === 1 ? text(vulnerabilities[0]!["id"]) : null;
  return {
    title: `${[name, version].filter(Boolean).join(" ")}: ${
      onlyTitle ??
      `${count} ${count === 1 ? "vulnerability" : "vulnerabilities"}`
    }`,
    description: [text(risk["description"]), summary]
      .filter(Boolean)
      .join("\n\n"),
    advisory_ids: unique(advisoryIds),
    packages: [
      {
        name,
        installed_version: version,
        manifest_path: manifestPath,
        fixed_versions: unique(fixes),
      },
    ],
    details: {
      kind: "advisory",
      advisory: { source: "repository" },
      weakness_ids: unique(weaknessIds),
    },
  };
}

function secretEvidence(risk: Risk) {
  return {
    title:
      text(risk["findingName"]) ??
      requiredText(risk["secretTypeDescription"], "Apiiro secret type"),
    code_revision: text(risk["commitSha"]),
    details: {
      kind: "secret",
      secret: {
        type: text(risk["secretType"]),
        validation_status: text(risk["validity"]),
      },
    },
  };
}

function categoryEvidence(risk: Risk, path: string | null) {
  if (isSecret(risk)) return secretEvidence(risk);
  if ("dependencyName" in risk) return ossEvidence(risk, path);
  if (
    "issueTitle" in risk ||
    (risk["riskCategory"] === "SAST findings" && "triageResult" in risk)
  )
    return sastEvidence(risk);
  throw new Error(
    "Unsupported Apiiro risk. Export SAST, OSS or secrets risks.",
  );
}

function riskEvidence(input: Risk) {
  const risk = retainedRisk(input);
  const repository = riskRepository(risk);
  const repositoryUrl = text(repository?.["url"]);
  if (!repositoryUrl) throw new Error("Apiiro risk has no repository URL.");
  // The key names the monitored branch that the source key is bound to.
  if (!text(repository?.["key"]))
    throw new Error("Apiiro risk has no repository key.");
  const sourceCode = asRecord(risk["sourceCode"]);
  // Third-party scanner paths can start with a slash and still be repository-relative.
  const path = relativePath(
    text(sourceCode?.["filePath"])?.replace(/^\//u, ""),
  );
  const line = sourceCode?.["lineNumber"];
  const category = categoryEvidence(risk, path);
  const sources = Array.isArray(risk["source"]) ? risk["source"] : [];
  const scanners = sources.flatMap(
    (source) => text(asRecord(source)?.["name"]) ?? [],
  );
  return validateExternalEvidence(
    {
      severity: scannerSeverity(text(risk["riskLevel"])?.toLowerCase()),
      url: scannerPrimaryUrl(risk["apiiroRiskUrl"], "Apiiro"),
      // Apiiro reports line 0 when it has no line for the risk.
      locations: path
        ? [
            {
              path,
              line: Number.isInteger(line) && Number(line) > 0 ? line : null,
            },
          ]
        : [],
      branch: text(repository?.["branchName"]),
      ...category,
      source_data: { format: apiiroReportFormat, risk },
      details: {
        repository: {
          url: repositoryUrl,
          id: text(repository?.["key"]),
          name: text(repository?.["name"]),
        },
        source_status: text(risk["riskStatus"]),
        // A risk can be reported by several scanners, such as Apiiro and a third party.
        scanner_origin: unique(scanners).join(", ") || null,
        rule: { name: text(risk["ruleName"]) },
        ...category.details,
      },
    },
    "local",
  );
}

/** Read saved Apiiro SAST, OSS or secrets risk pages for one repository. */
export async function readApiiroFindings(
  path: string,
  sourceRepositoryUrl: string,
): Promise<ExternalFindings> {
  const repositoryUrl = declaredScannerRepositoryUrl(
    sourceRepositoryUrl,
    "Apiiro",
    "local",
  );
  const skipped = {
    license_risks: 0,
    malicious_packages: 0,
    without_vulnerabilities: 0,
  };
  const { risks: rows, hasNext } = reportRisks(await readScannerJson(path));
  const expected = repositoryUrlKey(repositoryUrl);
  let repositoryKey: string | null = null;
  const risks: Risk[] = [];
  // Check every row, including skipped risks. A key names one monitored branch.
  for (const row of rows) {
    const risk = record(row, "Apiiro risk");
    const repository = riskRepository(risk);
    const url = text(repository?.["url"]);
    const key = text(repository?.["key"]);
    repositoryKey ??= key;
    if (
      (url && repositoryUrlKey(url) !== expected) ||
      (key && key !== repositoryKey)
    )
      throw new CodexSecurityError(
        "Apiiro risks must belong to --source-repository-url and one monitored repository. Export one repository per file with filters[RepositoryID].",
      );
    const reason = skipReason(risk);
    if (reason) skipped[reason]++;
    else risks.push(risk);
  }
  return normalizeRecords(
    risks,
    riskEvidence,
    (risk) => requiredText(risk["id"], "Apiiro risk ID"),
    "local",
    {
      report: {
        format: apiiroReportFormat,
        repositoryUrl,
        repositoryKey,
        skipped,
        lastPageHasNext: hasNext,
      },
    },
  );
}

const skippedLabels = {
  license_risks: ["OSS license risk", "OSS license risks"],
  malicious_packages: [
    "malicious package with no vulnerability",
    "malicious packages with no vulnerability",
  ],
  without_vulnerabilities: [
    "OSS risk with no vulnerability",
    "OSS risks with no vulnerability",
  ],
};

/** What the terminal summary says about risks left out and pages not supplied. */
export function apiiroReportNotes(report: ExternalFindings["report"]) {
  if (report?.["format"] !== apiiroReportFormat) return [];
  const skipped = asRecord(report["skipped"]);
  const counts = Object.entries(skippedLabels).flatMap(
    ([reason, [one, many]]) => {
      const count = Number(skipped?.[reason] ?? 0);
      return count ? `${count} ${count === 1 ? one : many}` : [];
    },
  );
  return [
    ...(counts.length ? [`Left out: ${counts.join(", ")}`] : []),
    ...(report["lastPageHasNext"] === true
      ? [
          "Warning: the last Apiiro page names a next page, so this file is not the whole export. Import the remaining pages with the same source key.",
        ]
      : []),
  ];
}

/** Keep normalized reimports bound to their native risk and declared repository. */
export function apiiroSourceRepository(
  input: ExternalFindings,
  declared: string | undefined,
  references: readonly ExternalSourceRepository[],
  sourceKey: string,
): ExternalSourceRepository {
  const url = declaredScannerRepositoryUrl(declared, "Apiiro", "local");
  if (input.report?.["format"] !== apiiroReportFormat)
    throw new CodexSecurityError(
      "Apiiro imports require a report from the apiiro reader.",
    );
  // Saved findings are keyed by source key and risk ID, so a source key shared
  // by two monitored branches of one clone URL would mix their risks.
  const repositoryKey = text(input.report["repositoryKey"]);
  if (
    repositoryKey &&
    sourceKey !== repositoryKey &&
    !sourceKey.endsWith(`/${repositoryKey}`)
  )
    throw new CodexSecurityError(
      "The Apiiro source key must end with the exported repository key, such as apiiro/REPOSITORY_KEY.",
    );
  const expected = repositoryUrlKey(url);
  const sameRepository = (claim: unknown) =>
    repositoryUrlKey(declaredScannerRepositoryUrl(claim, "Apiiro", "local")) ===
    expected;
  if (
    !sameRepository(input.report["repositoryUrl"]) ||
    references.some((ref) => !sameRepository(ref.url))
  )
    throw new CodexSecurityError(
      "Apiiro repository URL does not match --source-repository-url.",
    );
  for (const { source_finding_id, evidence } of input.findings) {
    const risk = record(evidence.source_data?.["risk"], "Apiiro retained risk");
    const repository = riskRepository(risk);
    if (
      risk["id"] !== source_finding_id ||
      !repositoryKey ||
      repository?.["key"] !== repositoryKey ||
      !sameRepository(repository["url"])
    )
      throw new CodexSecurityError(
        "Apiiro findings must retain their native identity and repository.",
      );
    // Reuse the reader's projection for both identity and secret-field checks.
    if (skipReason(risk) || !isDeepStrictEqual(evidence, riskEvidence(risk)))
      throw new CodexSecurityError(
        "Apiiro evidence must match its retained risk, including repository, triage result and permitted secret fields.",
      );
  }
  return { url };
}
