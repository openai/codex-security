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

/**
 * A saved page, the pages of one export, or the risks themselves. A last page
 * that names a next page means the file does not hold the whole export.
 */
function reportRisks(input: unknown): { risks: unknown[]; hasNext: boolean } {
  const pages = Array.isArray(input) ? input : [input];
  const isPage = (entry: unknown): entry is Risk =>
    isRecord(entry) && entry["items"] !== undefined;
  if (!Array.isArray(input) && !isPage(record(input, "Apiiro report")))
    throw new CodexSecurityError(
      "Expected Apiiro risks JSON: a page with items, an array of pages, or an array of risks.",
    );
  const last = pages.at(-1);
  return {
    risks: pages.flatMap((entry) =>
      isPage(entry) ? array(entry["items"], "Apiiro risks page") : [entry],
    ),
    hasNext: isPage(last) && text(last["next"]) !== null,
  };
}

function riskRepository(risk: Risk) {
  return asRecord(asRecord(risk["entity"])?.["details"]);
}

// Exports can omit secretType and include fields from other risk categories.
function isSecretRisk(risk: Risk) {
  return (
    text(risk["riskCategory"])?.toLowerCase() === "secrets" ||
    "secretType" in risk ||
    "secretTypeDescription" in risk
  );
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

function hasSecretPreview(risk: Risk) {
  return (
    "previewLines" in risk ||
    "secretDigest" in risk ||
    ["appearances", "changeLog"].some(
      (field) =>
        Array.isArray(risk[field]) &&
        risk[field].some(
          (entry: unknown) => isRecord(entry) && "censoredLines" in entry,
        ),
    )
  );
}

/**
 * OSS license risks and OSS risks without a vulnerability are left out of the
 * import instead of being reported as exclusions. The report counts them by
 * reason; malicious packages, which have a malware list and no vulnerability,
 * are counted apart. Vulnerabilities that are not a list are not an empty
 * list: that risk is read and excluded with the reason.
 */
function skipReason(risk: Risk) {
  if (
    risk["dependencyName"] === undefined ||
    isSecretRisk(risk) ||
    hasSecretPreview(risk)
  )
    return null;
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
  const identifiers = vulnerabilities.map((vulnerability) =>
    strings(vulnerability["identifiers"]),
  );
  const advisories = identifiers.map((ids) =>
    ids.filter((id) => !weaknessId(id, true)),
  );
  const count = vulnerabilities.length;
  const onlyTitle = count === 1 ? text(vulnerabilities[0]!["id"]) : null;
  const summary = vulnerabilities
    .map((vulnerability, index) => {
      const ids = advisories[index]!.join(", ");
      return `- ${text(vulnerability["id"]) ?? "Vulnerability"}${ids ? ` (${ids})` : ""}`;
    })
    .join("\n");
  return {
    title: `${[name, version].filter(Boolean).join(" ")}: ${
      onlyTitle ??
      `${count} ${count === 1 ? "vulnerability" : "vulnerabilities"}`
    }`,
    description: [text(risk["description"]), summary]
      .filter(Boolean)
      .join("\n\n"),
    advisory_ids: unique(advisories.flat()),
    packages: [
      {
        name,
        installed_version: version,
        manifest_path: manifestPath,
        fixed_versions: unique(
          vulnerabilities.flatMap(
            (vulnerability) => text(vulnerability["nearestFixedVersion"]) ?? [],
          ),
        ),
      },
    ],
    details: {
      kind: "advisory",
      advisory: { source: "repository" },
      weakness_ids: unique(
        vulnerabilities.flatMap((vulnerability, index) =>
          [
            ...identifiers[index]!,
            ...strings(vulnerability["cweIdentifiers"]),
          ].flatMap((id) => weaknessId(id, true) ?? []),
        ),
      ),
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

function riskEvidence(input: Risk) {
  const secret = isSecretRisk(input);
  if (!secret && hasSecretPreview(input))
    throw new Error(
      "Apiiro risk has secret previews without a secret category or type.",
    );
  // Build the entire finding from the same fields that survive replay.
  const risk = secret ? (keptFields(input, secretFields) as Risk) : input;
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
  const category = secret
    ? secretEvidence(risk)
    : risk["dependencyName"] !== undefined
      ? ossEvidence(risk, path)
      : // Other risks share the SAST category; the triage result is SAST-only.
        risk["issueTitle"] !== undefined ||
          (risk["riskCategory"] === "SAST findings" &&
            risk["triageResult"] !== undefined)
        ? sastEvidence(risk)
        : null;
  if (!category)
    throw new Error(
      "Unsupported Apiiro risk; export SAST, OSS or secrets risks.",
    );
  const scanners = (
    Array.isArray(risk["source"]) ? risk["source"] : []
  ).flatMap((source) => text(asRecord(source)?.["name"]) ?? []);
  return validateExternalEvidence(
    {
      severity: scannerSeverity(text(risk["riskLevel"])?.toLowerCase()),
      url: scannerPrimaryUrl(risk["apiiroRiskUrl"], "Apiiro"),
      // Apiiro reports line 0 when it has no line for the risk.
      locations: path
        ? [
            {
              path,
              ...(Number.isInteger(line) && Number(line) > 0 && { line }),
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
  const exported = rows.map((risk) => record(risk, "Apiiro risk"));
  // Apiiro keeps one repository key per monitored branch of a clone URL.
  const keys = new Set<string>();
  for (const risk of exported) {
    const repository = riskRepository(risk);
    const url = text(repository?.["url"]);
    const key = text(repository?.["key"]);
    if (key) keys.add(key);
    if (
      (url && repositoryUrlKey(url) !== repositoryUrlKey(repositoryUrl)) ||
      keys.size > 1
    )
      throw new CodexSecurityError(
        "Apiiro risks must belong to --source-repository-url and one monitored repository. Export one repository per file with filters[RepositoryID].",
      );
  }
  const [repositoryKey = null] = keys;
  const risks = exported.filter((risk) => {
    const reason = skipReason(risk);
    if (reason) skipped[reason] += 1;
    return !reason;
  });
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
  const sameRepository = (claim: unknown) =>
    repositoryUrlKey(declaredScannerRepositoryUrl(claim, "Apiiro", "local")) ===
    repositoryUrlKey(url);
  if (
    ![input.report["repositoryUrl"], ...references.map((ref) => ref.url)].every(
      sameRepository,
    )
  )
    throw new CodexSecurityError(
      "Apiiro repository URL does not match --source-repository-url.",
    );
  for (const { source_finding_id, evidence } of input.findings) {
    validateExternalEvidence(evidence, "local");
    const data = evidence.source_data;
    const risk = record(data?.["risk"], "Apiiro retained risk");
    if (
      data?.["format"] !== apiiroReportFormat ||
      risk["id"] !== source_finding_id ||
      !sameRepository(evidence.details?.repository?.url) ||
      !sameRepository(riskRepository(risk)?.["url"]) ||
      !repositoryKey ||
      text(riskRepository(risk)?.["key"]) !== repositoryKey
    )
      throw new CodexSecurityError(
        "Apiiro findings must retain their native identity and repository.",
      );
    if (hasSecretPreview(risk))
      throw new CodexSecurityError(
        "Apiiro findings must not retain secret previews, censored lines or digests.",
      );
    // Verify both the native record and the fields beside it, including kind.
    if (!isDeepStrictEqual(evidence, riskEvidence(risk)))
      throw new CodexSecurityError(
        isSecretRisk(risk) || evidence.details?.kind === "secret"
          ? "Apiiro secrets findings must retain only the fields that the apiiro reader keeps."
          : "Apiiro findings must keep the projected fields and triage result of their retained risk.",
      );
  }
  return { url };
}
