import type { ExternalImportTarget } from "./external-import-contract.js";
import type {
  ExternalFindings,
  ExternalSourceRepository,
} from "./external-findings.js";
import type { ImportedPackage } from "./external-import-models.js";
import type { SnykIssuesFindings } from "./snyk-rest-findings.js";
import { normalizeHostedGitRepositoryUrl } from "./hosted-git-repository.js";
import { isRecord } from "./record.js";
import {
  normalizeScannerFindings,
  array,
  optionalArray,
  readScannerJson,
  record,
  reportableScannerSeverity,
  requiredText,
  sarifRunRepositories,
  stableId,
  strings,
  directSarifLocation,
  readSarifResults,
  resolveSarifResult,
  text,
} from "./scanner-import.js";

function advisoryIds(id: string, cves: unknown, ghsas?: unknown) {
  return [...new Set([id, ...strings(cves), ...strings(ghsas)])];
}

function snykIdentity(value: unknown, project: string | null): string {
  const result = record(value, "SARIF result");
  const id = requiredText(result["ruleId"], "Snyk advisory ruleId");
  const paths = array(result["locations"] ?? [], "Result locations")
    .map((value) => {
      const location = directSarifLocation(value, "Location");
      if (!location)
        throw new Error(
          "Snyk SARIF artifact references are unsupported; use direct manifest URIs from the Snyk Open Source formatter.",
        );
      return location.uri;
    })
    .filter((path): path is string => path !== null);
  const fields: unknown[] = [id, [...new Set(paths)].sort()];
  if (project !== null) fields.push(project);
  return stableId("snyk-sarif", fields);
}

function snykRunId(run: Record<string, unknown>): string {
  const details = run["automationDetails"];
  return (isRecord(details) && text(details["id"])) || "";
}

function snykSarifProject(run: Record<string, unknown>): string | null {
  // The formatter appends a run index and export timestamp after the project name.
  return (
    /^Snyk\/Open Source\/(.+)\/\d+\/[^/]+$/su.exec(snykRunId(run))?.[1] ?? null
  );
}

// Some Snyk versions omit the run index. A lone number is an unnamed run's index.
function unindexedSnykProject(run: Record<string, unknown>): string | null {
  const name = /^Snyk\/Open Source\/(.+)\/[^/]+$/su.exec(snykRunId(run))?.[1];
  return name && !/^\d+$/u.test(name) ? name : null;
}

function pluginIdentity(value: unknown): string {
  const finding = record(value, "Snyk plugin finding");
  const id = record(finding["id"], "Snyk plugin identity");
  return stableId("snyk-plugin", [
    requiredText(id["kind"], "Identity kind"),
    requiredText(id["value"], "Finding identity"),
  ]);
}

function requireEmptyIssueCount(value: unknown, label: string): void {
  if (value === undefined || value === 0) return;
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0)
    throw new Error(`${label} must be a nonnegative integer.`);
  throw new Error(`${label} reported issues but the findings array is empty.`);
}

/** Import the official Snyk Codex plugin's documented local SCA bundle. */
export function normalizeSnykFindingsExport(
  input: unknown,
  target: ExternalImportTarget = "cloud",
): ExternalFindings {
  const document = record(input, "Snyk plugin export");
  if (
    document["format"] !== "snyk-findings-export/v1" ||
    document["provider"] !== "snyk"
  )
    throw new Error("Expected a snyk-findings-export/v1 bundle from Snyk.");
  const collection = record(document["collection"], "Snyk collection");
  const sourceTarget = record(collection["target"], "Snyk target");
  const { findings, ...context } = document;
  const parsed = normalizeScannerFindings(
    array(findings, "Snyk findings"),
    (value) => {
      const finding = record(value, "Snyk plugin finding");
      const observation = record(finding["observation"], "Snyk observation");
      if (
        finding["originatingScanner"] !== "snyk-open-source" ||
        finding["category"] !== "dependency_vulnerability" ||
        observation["scan"] !== "sca"
      )
        throw new Error(
          "Only Snyk Open Source SCA vulnerability findings are supported from plugin bundles.",
        );
      record(finding["nativeRecord"], "Snyk native MCP record");
      const asset = record(finding["asset"], "Snyk asset");
      const pkg = record(asset["package"], "Snyk package");
      const rule = record(finding["rule"], "Snyk rule");
      const aliases = record(rule["aliases"] ?? {}, "Snyk rule aliases");
      const remediation = record(
        finding["remediation"] ?? {},
        "Snyk remediation",
      );
      const revision = text(sourceTarget["revision"]);
      return {
        title: requiredText(finding["title"], "Snyk title"),
        description: text(
          record(finding["description"] ?? {}, "Snyk description")["text"],
        ),
        severity: reportableScannerSeverity(
          record(finding["severity"], "Snyk severity")["value"],
        ),
        advisory_ids: advisoryIds(
          requiredText(rule["id"], "Snyk advisory ID"),
          aliases["cve"],
        ),
        packages: [
          {
            name: requiredText(pkg["name"], "Snyk package name"),
            ecosystem: text(pkg["ecosystem"]),
            installed_version: text(pkg["version"]),
            // Plugin v1 manifests are target-relative, without a Git-root offset.
            manifest_path: null,
            fixed_versions: strings(remediation["fixedIn"]),
          },
        ],
        locations: [],
        code_revision:
          sourceTarget["workingTreeDirty"] === false && revision !== "unknown"
            ? revision
            : null,
        source_data: structuredClone({ ...context, finding }),
      };
    },
    pluginIdentity,
    target,
  );
  let successfulSca = false;
  for (const entry of optionalArray(
    collection["scans"],
    "Snyk collection scans",
  )) {
    const scan = record(entry, "Snyk collection scan");
    if (!parsed.read && scan["outcome"] === "succeeded")
      requireEmptyIssueCount(scan["issueCount"], "Snyk plugin issueCount");
    if (scan["category"] !== "sca") continue;
    if (scan["outcome"] !== "succeeded") {
      const failure = `Snyk plugin SCA scan did not succeed (outcome: ${String(scan["outcome"])}).${scan["error"] ? " " + JSON.stringify(scan["error"]) : ""}`;
      if (parsed.read && !parsed.findings.length)
        return {
          ...parsed,
          report: {
            collection: structuredClone(collection),
            errors: [failure],
          },
        };
      throw new Error(failure);
    }
    successfulSca = true;
  }
  if (parsed.read) return parsed;
  if (!successfulSca)
    throw new Error(
      "An empty Snyk plugin bundle must identify a successful SCA scan.",
    );
  return { ...parsed, report: { collection: structuredClone(collection) } };
}

function normalizeGitRepositoryUrl(
  repository: string,
  cloudRepositoryUrl?: string,
): string {
  // Without a selected Cloud repository, only the public GitHub host is established.
  return normalizeHostedGitRepositoryUrl(
    repository,
    cloudRepositoryUrl ?? "https://github.com",
    cloudRepositoryUrl !== undefined,
  );
}

function snykJsonProjectRepository(
  project: Record<string, unknown>,
): string | undefined {
  // A remote Snyk test puts its GitHub URL and optional ref in the same
  // path field that local scans use for a directory or npm package name.
  const repository = text(project["path"])?.split("#", 1)[0];
  if (
    repository &&
    /^https?:\/\/github\.com(?::\d+)?\/[^/?#\\\s]+\/[^/?#\\\s]+\/?$/iu.test(
      repository,
    )
  )
    return repository;
}

/** Empty plugin and CLI JSON exports have no rows to carry their repository. */
export function emptySnykReportRepositories(input: unknown): { url: string }[] {
  if (isRecord(input) && input["format"] === "snyk-findings-export/v1")
    return snykRepositoryUrls(input, { normalizeGitRemote: false }).map(
      (url) => ({ url }),
    );
  return (Array.isArray(input) ? input : [input]).flatMap((project) => {
    const url = isRecord(project) && snykJsonProjectRepository(project);
    return url ? [{ url }] : [];
  });
}

/** @internal Repository claims retained in original Snyk evidence. */
export function snykRepositoryUrls(
  source: unknown,
  {
    normalizeGitRemote = true,
    cloudRepositoryUrl,
  }: {
    normalizeGitRemote?: boolean;
    /** The selected destination from the authenticated Cloud repository catalog. */
    cloudRepositoryUrl?: string;
  } = {},
): string[] {
  if (!isRecord(source)) return [];
  if (source["format"] === "snyk-findings-export/v1") {
    const collection = record(source["collection"], "Snyk collection");
    const target = record(collection["target"], "Snyk target");
    const repository = text(target["repository"]);
    if (repository === null || repository === "unknown") return [];
    return [
      normalizeGitRemote
        ? normalizeGitRepositoryUrl(repository, cloudRepositoryUrl)
        : repository,
    ];
  }
  const project = source["project"];
  if (
    isRecord(project) &&
    typeof project["ok"] === "boolean" &&
    text(project["packageManager"]) &&
    isRecord(source["vulnerability"])
  ) {
    const repository = snykJsonProjectRepository(project);
    if (repository) return [repository];
  }
  // Generic normalized evidence may use these field names for opaque metadata.
  const document = source["document"];
  const driver = source["driver"];
  if (
    !isRecord(document) ||
    document["version"] !== "2.1.0" ||
    !isRecord(driver) ||
    driver["name"] !== "Snyk Open Source"
  )
    return [];
  const urls = sarifRunRepositories(source["run"], "Snyk").map(
    (ref) => ref.url,
  );
  return normalizeGitRemote
    ? urls.map((url) => normalizeGitRepositoryUrl(url, cloudRepositoryUrl))
    : urls;
}

/** Snyk Open Source's formatter groups all dependency paths for an advisory in a project. */
export function normalizeSnykSarif(
  input: unknown,
  target: ExternalImportTarget = "cloud",
): ExternalFindings {
  const entries = readSarifResults(
    input,
    "Snyk",
    (driver) => {
      if (driver["name"] !== "Snyk Open Source")
        throw new Error(
          "Only Snyk Open Source SARIF is supported; Code, Container, and IaC need separate mappings.",
        );
    },
    snykSarifProject,
  );
  // IDs from runs without an index omit the project. Keep them stable, and add
  // the project only when two projects in this report would share an ID.
  const indexed = new Set<string>();
  const projects = new Map<string, Set<string | null>>();
  for (const { result, context } of entries) {
    try {
      const id = snykIdentity(result, context.project);
      if (context.project !== null) {
        indexed.add(id);
        continue;
      }
      const names = projects.get(id) ?? new Set();
      projects.set(id, names.add(unindexedSnykProject(context.runContext)));
    } catch {
      // The projection below reports results that have no valid identity.
    }
  }
  return normalizeScannerFindings(
    entries,
    ({ result: value, context }) => {
      const result = record(value, "SARIF result");
      const { ruleId, rule, sourceData } = resolveSarifResult(context, result);
      const help = requiredText(
        record(rule?.["help"], "Rule help")["markdown"],
        "Rule help markdown",
      );
      const manager = /^\* Package Manager: (.+)$/mu.exec(help)?.[1] ?? null;
      if (!manager || !/^\* Vulnerable module: .+$/mu.test(help))
        throw new Error(
          "Expected the Snyk Open Source vulnerability profile; license findings are unsupported.",
        );
      const title = requiredText(
        record(rule?.["shortDescription"], "Rule shortDescription")["text"],
        "Rule title",
      );
      const severity = reportableScannerSeverity(
        /^(Critical|High|Medium|Low) severity - /u.exec(title)?.[1],
      );
      const message = requiredText(
        record(result["message"], "Result message")["text"],
        "Result message text",
      );
      const locations = array(
        result["locations"] ?? [],
        "Result locations",
      ).map((v) => record(v, "Location"));
      const packages: ImportedPackage[] = [];
      for (const location of locations) {
        for (const logical of array(
          location["logicalLocations"] ?? [],
          "Logical locations",
        )) {
          const coordinate = text(
            record(logical, "Logical location")["fullyQualifiedName"],
          );
          if (!coordinate) continue;
          const split = coordinate.lastIndexOf("@");
          if (split <= 0) continue;
          packages.push({
            name: coordinate.slice(0, split),
            ecosystem: manager,
            installed_version: coordinate.slice(split + 1) || null,
            manifest_path: null,
            fixed_versions: [],
          });
        }
      }
      const description = [message, help].join("\n\n");
      // Use the project, advisory group, and literal manifest set within the caller's namespace.
      return {
        title,
        description,
        severity,
        advisory_ids: advisoryIds(
          ruleId,
          text(
            record(rule?.["fullDescription"] ?? {}, "Full description")["text"],
          )?.match(/\bCVE-\d{4}-\d+\b/gu),
        ),
        packages,
        // Snyk emits target-relative paths without a Git-root offset and may
        // synthesize startLine=1. Keep both only in the original evidence.
        locations: [],
        source_data: sourceData(),
      };
    },
    ({ result, context }) => {
      const id = snykIdentity(result, context.project);
      if (context.project !== null || projects.get(id)!.size === 1) return id;
      const named = snykIdentity(
        result,
        unindexedSnykProject(context.runContext),
      );
      // Never displace a finding from a run that has an index.
      return indexed.has(named) ? id : named;
    },
    target,
  );
}

/** Import native `snyk test --json` Open Source vulnerability occurrences. */
export function normalizeSnykJson(
  input: unknown,
  target: ExternalImportTarget = "cloud",
): ExternalFindings {
  const projects = Array.isArray(input) ? input : [input];
  if (!projects.length)
    throw new Error("The Snyk report contains no scanned projects.");
  const entries = projects.flatMap((value) => {
    const project = record(value, "Snyk Open Source project");
    const error = project["error"];
    if (error) {
      const message = text(isRecord(error) ? error["message"] : error);
      throw new Error(
        message
          ? `Snyk scan failed: ${message}`
          : "Snyk scan failed without an error message.",
      );
    }
    if (project["docker"] || project["applications"])
      throw new Error(
        "Snyk Container JSON is unsupported; use Open Source SCA results.",
      );
    if (typeof project["ok"] !== "boolean")
      throw new Error("Expected a completed Snyk Open Source test result.");
    const manager = requiredText(
      project["packageManager"],
      "Snyk package manager",
    );
    const manifest =
      text(project["displayTargetFile"]) ?? text(project["targetFile"]);
    const { vulnerabilities, ...context } = project;
    const records = array(vulnerabilities, "Snyk vulnerabilities");
    if (!records.length) {
      if (!project["ok"])
        throw new Error(
          "Snyk reported issues but the findings array is empty.",
        );
      requireEmptyIssueCount(project["uniqueCount"], "Snyk native uniqueCount");
    }
    return records.map((value) => ({
      value,
      context,
      manager,
      manifest,
    }));
  });
  return normalizeScannerFindings(
    entries,
    ({ value, context, manager }) => {
      const vulnerability = record(value, "Snyk vulnerability");
      if (vulnerability["type"] === "license")
        throw new Error(
          "Snyk license findings are unsupported; only Open Source SCA vulnerabilities are imported.",
        );
      const identifiers = record(
        vulnerability["identifiers"] ?? {},
        "Snyk identifiers",
      );
      return {
        title: requiredText(vulnerability["title"], "Snyk vulnerability title"),
        description: text(vulnerability["description"]),
        severity: reportableScannerSeverity(vulnerability["severity"]),
        advisory_ids: advisoryIds(
          requiredText(vulnerability["id"], "Snyk advisory ID"),
          identifiers["CVE"],
          identifiers["GHSA"],
        ),
        packages: [
          {
            name: requiredText(
              vulnerability["name"] ?? vulnerability["packageName"],
              "Snyk package name",
            ),
            ecosystem: manager,
            installed_version: text(vulnerability["version"]),
            // Native test paths are scan-target-relative, without a Git-root offset.
            manifest_path: null,
            fixed_versions: strings(vulnerability["fixedIn"]),
          },
        ],
        locations: [],
        source_data: structuredClone({ project: context, vulnerability }),
      };
    },
    ({ value, manager, manifest }) => {
      const vulnerability = record(value, "Snyk vulnerability");
      return stableId("snyk-json", [
        manager,
        manifest,
        requiredText(vulnerability["id"], "Snyk advisory ID"),
        requiredText(
          vulnerability["name"] ?? vulnerability["packageName"],
          "Snyk package name",
        ),
        text(vulnerability["version"]),
        array(vulnerability["from"] ?? [], "Snyk dependency path").map((item) =>
          requiredText(item, "Snyk dependency"),
        ),
      ]);
    },
    target,
  );
}

export const SNYK_REST_ISSUES_FORMAT = "snyk-rest-issues/v2";
export function isSnykRestFormat(format: unknown): boolean {
  return typeof format === "string" && format.startsWith("snyk-rest-issues/");
}

export async function readSnykFindings(
  path: string,
  target: ExternalImportTarget = "cloud",
  references: readonly ExternalSourceRepository[] = [],
): Promise<ExternalFindings & Partial<SnykIssuesFindings>> {
  return normalizeSnykFile(await readScannerJson(path), target, references);
}

/** @internal Dispatch a parsed Snyk file using the same rules as readSnykFindings. */
export async function normalizeSnykFile(
  input: unknown,
  target: ExternalImportTarget,
  references: readonly ExternalSourceRepository[],
): Promise<ExternalFindings & Partial<SnykIssuesFindings>> {
  if (Array.isArray(input)) return normalizeSnykJson(input, target);
  const document = record(input, "Snyk findings");
  if (isSnykRestFormat(document["format"])) {
    const { normalizeSnykIssues } = await import("./snyk-rest-findings.js");
    return normalizeSnykIssues(document, target, references);
  }
  if (document["format"] === "snyk-findings-export/v1")
    return normalizeSnykFindingsExport(document, target);
  if (document["version"] === "2.1.0")
    return normalizeSnykSarif(document, target);
  return normalizeSnykJson(document, target);
}
