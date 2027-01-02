import { isArmorCodeFinding } from "./armorcode-findings.js";
import { reportEncoding } from "./checkmarx-encoding.js";
import { continuumIssueFormat } from "./continuum-findings.js";
import { CodexSecurityError, errorMessage } from "./errors.js";
import type { ExternalFindingsReader } from "./external-findings-read.js";
import { isGitHubDependabotAlert } from "./github-dependabot-findings.js";
import { asRecord, isRecord } from "./record.js";
import { parseJsonOrJsonl, readScannerBytes, text } from "./scanner-import.js";
import { isSemgrepSarifDriver } from "./semgrep-findings.js";
import { guardianSelectionFormat } from "./semgrep-guardian-findings.js";
import { isSemgrepPlatformFormat } from "./semgrep-platform-findings.js";
import { isSnykRestFormat } from "./snyk-findings.js";
import { tenableReportFormat } from "./tenable-findings.js";
import { hasVeracodeApplicationPath } from "./veracode-findings.js";
import { readWizCsv } from "./wiz-csv.js";
import { isWizPackageFinding } from "./wiz-findings.js";

const wizCollections = [
  "vulnerabilityFindings",
  "sastFindings",
  "secretInstances",
  "iacFindings",
  "configurationFindings",
];

function detectJson(input: unknown): ExternalFindingsReader | undefined {
  const candidates = new Set<ExternalFindingsReader>();
  const documents = Array.isArray(input) ? input.flat(1) : [input];
  for (const doc of documents) {
    if (!isRecord(doc)) return;
    const format = doc["format"];
    if (isSemgrepPlatformFormat(format) || format === guardianSelectionFormat)
      candidates.add("semgrep");
    if (format === "snyk-findings-export/v1" || isSnykRestFormat(format))
      candidates.add("snyk");
    if (format === continuumIssueFormat) candidates.add("continuum");
    if (format === tenableReportFormat) candidates.add("tenable");
    if (
      text(asRecord(doc["summary"])?.["modelscan_version"]) &&
      Array.isArray(doc["issues"])
    )
      candidates.add("modelscan");
    if (
      format === "sonar-issues/v1" ||
      (Array.isArray(doc["issues"]) &&
        asRecord(doc["paging"])?.["pageIndex"] !== undefined)
    )
      candidates.add("sonar");

    if (doc["version"] === "2.1.0" && Array.isArray(doc["runs"])) {
      for (const run of doc["runs"]) {
        const tool = asRecord(asRecord(run)?.["tool"]);
        const name = text(asRecord(tool?.["driver"])?.["name"]);
        if (name === "endorctl") candidates.add("endor");
        else if (name === "Snyk Open Source") candidates.add("snyk");
        else if (name && isSemgrepSarifDriver(name)) candidates.add("semgrep");
        else return;
      }
    }
    // Native Semgrep and OpenGrep JSON use the same result schema. Even
    // identical matches use different IDs, so never guess based on version.
    if (
      text(doc["version"]) &&
      Array.isArray(doc["results"]) &&
      Array.isArray(doc["errors"])
    ) {
      candidates.add("semgrep");
      candidates.add("opengrep");
    }

    if (
      doc["SchemaVersion"] === 2 &&
      text(doc["ArtifactType"]) &&
      (isRecord(doc["Trivy"]) ||
        isRecord(doc["Metadata"]) ||
        Array.isArray(doc["Results"]))
    )
      candidates.add("trivy");
    if (
      asRecord(doc["descriptor"])?.["name"] === "grype" &&
      Array.isArray(doc["matches"])
    )
      candidates.add("grype");
    if (
      text(doc["scanID"]) &&
      typeof doc["totalCount"] === "number" &&
      "results" in doc
    )
      candidates.add("checkmarx");
    if (text(doc["fcs_version"]) && Array.isArray(doc["rule_detections"]))
      candidates.add("crowdstrike");
    const application = asRecord(asRecord(doc["_links"])?.["application"]);
    if (
      application &&
      isRecord(doc["page"]) &&
      (Array.isArray(asRecord(doc["_embedded"])?.["findings"]) ||
        (doc["_embedded"] === undefined &&
          doc["page"]["total_elements"] === 0 &&
          hasVeracodeApplicationPath(application["href"])))
    )
      candidates.add("veracode");
    if (
      typeof doc["ok"] === "boolean" &&
      text(doc["packageManager"]) &&
      Array.isArray(doc["vulnerabilities"])
    )
      candidates.add("snyk");
    if (
      doc["source"] === "github-code-scanning" ||
      doc["source"] === "github-security-advisory" ||
      isGitHubDependabotAlert(doc)
    )
      candidates.add("github");
    const data = asRecord(doc["data"]) ?? doc;
    if (
      isWizPackageFinding(doc) ||
      wizCollections.some((key) =>
        Array.isArray(asRecord(data[key])?.["nodes"]),
      )
    )
      candidates.add("wiz");
    if (Array.isArray(doc["items"])) {
      const href = text(asRecord(doc["_meta"])?.["href"]);
      const path = href && URL.parse(href)?.pathname;
      if (path && /\/vulnerable-bom-components\/?$/u.test(path))
        candidates.add("blackduck");
    }

    // Inspect known collection boundaries only. Nested evidence can contain
    // entire reports from another scanner.
    const rows =
      doc["items"] ??
      doc["findings"] ??
      data["findings"] ??
      doc["issues"] ??
      asRecord(doc["list"])?.["objects"];
    for (const row of Array.isArray(rows) ? rows : [doc]) {
      if (!isRecord(row)) continue;
      const arn = text(
        row["findingArn"] ?? asRecord(row["finding"])?.["findingArn"],
      );
      if (arn && /^arn:[^:]+:continuum:/u.test(arn))
        candidates.add("continuum");
      if (arn && /^arn:[^:]+:inspector2:/u.test(arn))
        candidates.add("inspector");
      if (text(row["uuid"]) && text(asRecord(row["spec"])?.["project_uuid"]))
        candidates.add("endor");
      if (
        text(row["componentName"]) &&
        isRecord(row["vulnerabilityWithRemediation"])
      )
        candidates.add("blackduck");
      if (
        text(row["testId"]) &&
        text(row["id"]) &&
        (text(row["appId"]) || text(row["leadId"]) || text(row["displayId"]))
      )
        candidates.add("tenzai");
      if (
        text(row["id"]) &&
        text(row["riskCategory"]) &&
        text(row["apiiroRiskUrl"])
      )
        candidates.add("apiiro");
      if (isArmorCodeFinding(row)) candidates.add("armorcode");
    }
  }
  if (candidates.size > 1)
    throw new CodexSecurityError(
      `Ambiguous scanner report (${[...candidates].join(", ")}). Specify --provider for a single scanner.`,
    );
  return candidates.values().next().value;
}

/** Select a reader by report structure. The selected reader validates the original file. */
export async function detectScannerProvider(
  file: string,
  signal?: AbortSignal,
): Promise<ExternalFindingsReader> {
  signal?.throwIfAborted();
  const bytes = await readScannerBytes(file);
  signal?.throwIfAborted();
  const contents = new TextDecoder(reportEncoding(bytes), { fatal: true })
    .decode(bytes)
    .trimStart();
  // Skip one declaration, processing instruction or comment at a time so
  // only the document element identifies the report.
  const prolog = /(?:<\?.*?\?>|<!--.*?-->)\s*/suy;
  let root = 0;
  while (prolog.test(contents)) root = prolog.lastIndex;
  if (/^<CxXMLResults(?:\s|>)/u.test(contents.slice(root))) return "checkmarx";
  if (contents.startsWith("{") || contents.startsWith("[")) {
    let input: unknown;
    try {
      input = parseJsonOrJsonl(contents);
    } catch (cause) {
      throw new CodexSecurityError(
        `Could not parse the scanner report as JSON or JSONL. Check the file or specify --provider. ${errorMessage(cause)}`,
        { cause },
      );
    }
    const provider = detectJson(input);
    if (provider) return provider;
  } else if (readWizCsv(contents)) return "wiz";
  throw new CodexSecurityError(
    "Could not identify the scanner from this report. Specify --provider.",
  );
}
