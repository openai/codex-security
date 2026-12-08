import { posix } from "node:path";
import { CodexSecurityError, errorMessage } from "./errors.js";
import type { ExternalFindings } from "./external-findings.js";
import { validateExternalEvidence } from "./external-import-contract.js";
import type { ExternalFindingEvidence } from "./external-import-models.js";
import { asRecord, canonicalJson } from "./record.js";
import { SCAN_SEVERITIES } from "./scan-settings.js";
import {
  array,
  manifestPath,
  parsePackageUrl,
  record,
  repositoryFilePath,
  requiredText,
  scannerJsonReader,
  scannerSeverity,
  stableId,
  strings,
  text,
} from "./scanner-import.js";

export const grypeReportFormat = "grype-scan/v1";

type NativeRecord = Record<string, unknown>;

function parseMatch(
  value: unknown,
  directory: boolean,
  sourceData: NativeRecord,
) {
  const match = record(value, "Grype match");
  const vulnerability = record(match["vulnerability"], "Grype vulnerability");
  const artifact = record(match["artifact"], "Grype artifact");
  const advisory = requiredText(vulnerability["id"], "Grype vulnerability id");
  const artifactName = requiredText(artifact["name"], "Grype artifact name");
  const purl = text(artifact["purl"]);
  const metadata = asRecord(artifact["metadata"]);
  const group = text(metadata?.["pomGroupID"]);
  const artifactId = text(metadata?.["pomArtifactID"]);
  const coordinate = group && artifactId ? group + ":" + artifactId : null;
  const pkg = parsePackageUrl(purl);
  const name = pkg?.name ?? coordinate ?? artifactName;
  const ecosystem =
    pkg?.ecosystem ??
    purl?.match(/^pkg:([a-z][a-z\d.+-]*)\//iu)?.[1]?.toLowerCase() ??
    (coordinate ? "maven" : null) ??
    text(artifact["language"]) ??
    text(artifact["type"]);
  const { paths, coordinates } = artifactLocations(
    artifact,
    directory,
    coordinate,
  );
  const architecture =
    text(artifact["architecture"]) ??
    URL.parse(purl ?? "")?.searchParams.get("arch") ??
    text(metadata?.["architecture"]);
  const id = stableId("grype", [
    ecosystem,
    advisory,
    name,
    coordinates,
    ...(architecture ? [architecture] : []),
  ]);
  const manifests = paths.filter(manifestPath);
  const related = array(
    match["relatedVulnerabilities"] ?? [],
    "Grype relatedVulnerabilities",
  ).map((value) => record(value, "Grype related vulnerability")["id"]);
  const severity = text(vulnerability["severity"])?.toLowerCase();
  return {
    id,
    evidence: {
      title: `${advisory} in ${name}`,
      severity: scannerSeverity(
        severity === "negligible" ? "informational" : severity,
      ),
      description: text(vulnerability["description"]),
      url: advisoryUrl(vulnerability),
      locations: paths.map((path) => ({ path, line: null })),
      advisory_ids: [...new Set([advisory, ...strings(related)])],
      packages: [
        {
          name,
          ecosystem,
          installed_version: text(artifact["version"]),
          fixed_versions: strings(asRecord(vulnerability["fix"])?.["versions"]),
          manifest_path: manifests.length === 1 ? manifests[0]! : null,
        },
      ],
      source_data: structuredClone({ ...sourceData, match }),
    } satisfies ExternalFindingEvidence,
  };
}

// Older Syft Java catalogers appended ":entry" to the access path of the
// outer archive. Its directory prefix can differ from the resolved path.
function archiveSuffix(
  path: string | null,
  nested: string | null,
  java: boolean,
): string {
  if (!path || !nested || posix.join("/", nested) === posix.join("/", path))
    return "";
  const basename = posix.basename(path);
  for (const separator of java ? ["!/", ":"] : ["!/"]) {
    if (nested.startsWith(path + separator)) return nested.slice(path.length);
    const index = ("/" + nested).indexOf("/" + basename + separator);
    if (index >= 0) return nested.slice(index + basename.length);
  }
  return "";
}

function artifactLocations(
  artifact: NativeRecord,
  directory: boolean,
  coordinate: string | null,
) {
  const paths = new Set<string>();
  const coordinates = new Set<string>();
  // Older reports keep Java members in metadata.virtualPath. Syft appended
  // :artifactId for shaded packages before switching to :groupId:artifactId.
  const metadata = asRecord(artifact["metadata"]);
  const nativePath = (value: unknown) => {
    const path = text(value);
    return directory && path ? path.replaceAll("\\", "/") : path;
  };
  let virtualPath = nativePath(metadata?.["virtualPath"]);
  for (const suffix of [coordinate, text(metadata?.["pomArtifactID"])]) {
    if (suffix && virtualPath?.endsWith(":" + suffix)) {
      virtualPath = virtualPath.slice(0, -suffix.length - 1);
      break;
    }
  }
  const java = artifact["type"] === "java-archive" || !!virtualPath;
  for (const value of array(
    artifact["locations"] ?? [],
    "Grype artifact locations",
  )) {
    const location = record(value, "Grype location");
    const raw = nativePath(location["path"]);
    let access = nativePath(location["accessPath"]);
    const full = nativePath(location["fullPath"]);
    const accessSuffix = archiveSuffix(raw, access, java);
    const suffix =
      archiveSuffix(raw, full, java) ||
      accessSuffix ||
      archiveSuffix(raw, virtualPath, java);
    if (accessSuffix && access) access = access.slice(0, -accessSuffix.length);
    const member = suffix.startsWith(":")
      ? suffix.replaceAll(":", "!/")
      : suffix;
    const path = directory
      ? (repositoryFilePath(raw) ??
        repositoryFilePath(access?.replace(/^\//u, "")))
      : null;
    if (path) paths.add(path);
    const outer = path ?? raw;
    if (outer) coordinates.add(member ? outer + "\0" + member : outer);
  }
  return { paths: [...paths].sort(), coordinates: [...coordinates].sort() };
}

function advisoryUrl(vulnerability: NativeRecord): string | null {
  return (
    [text(vulnerability["dataSource"]), ...strings(vulnerability["urls"])].find(
      (url) => url && /^https?:\/\//iu.test(url),
    ) ?? null
  );
}

type Evidence = ReturnType<typeof parseMatch>["evidence"];
const severityOrder = [...SCAN_SEVERITIES, "unknown"];

function combine(matches: Evidence[]) {
  if (matches.length === 1) return matches[0]!;
  // Grype can emit several installations in one lockfile. Keep the highest
  // severity in the summary and preserve native evidence in a stable order.
  const rows = matches
    .map((row) => ({
      row,
      severity: severityOrder.indexOf(row.severity),
      key: canonicalJson([
        row.packages[0]!.installed_version,
        row.source_data.match,
      ]),
    }))
    .sort(
      (a, b) =>
        a.severity - b.severity || (a.key < b.key ? -1 : a.key > b.key ? 1 : 0),
    )
    .map(({ row }) => row);
  const packages = new Map(
    rows
      .flatMap((row) => row.packages)
      .map((pkg) => [JSON.stringify(pkg), pkg]),
  );
  const first = rows[0]!;
  return {
    ...first,
    advisory_ids: [...new Set(rows.flatMap((row) => row.advisory_ids))],
    packages: [...packages.values()],
    source_data: {
      ...first.source_data,
      additional_matches: rows.slice(1).map((row) => row.source_data.match),
    },
  };
}

/** Import native `grype -o json` SCA matches as dependency findings. Grype
 * records no source-control URL, so findings bind to the selected local checkout. */
export function normalizeGrypeFindings(input: unknown): ExternalFindings {
  const document = record(input, "Grype report");
  if (!Array.isArray(document["matches"]))
    throw new CodexSecurityError(
      "Expected a native `grype -o json` report with matches.",
    );
  const version = text(asRecord(document["descriptor"])?.["version"]);
  const report = {
    format: grypeReportFormat,
    ...(version && { grype_version: version }),
  };
  const source = asRecord(document["source"]);
  const directory = source?.["type"] === "directory";
  // Grype embeds whole image manifests, configs and layer lists in the target.
  // Keep those once in the report and copy only source identifiers to each finding.
  const target = asRecord(source?.["target"]);
  const { config, manifest, layers, ...identifiers } = target ?? {};
  const findingSource = target ? { ...source, target: identifiers } : source;
  const sourceData = {
    ...report,
    ...(findingSource && { source: findingSource }),
  };
  const result: ExternalFindings = {
    read: 0,
    findings: [],
    excluded: [],
    report: {
      ...report,
      native_match_count: document["matches"].length,
      ...(source && { source: structuredClone(source) }),
    },
  };
  const groups = new Map<string, Evidence[]>();
  for (const [index, match] of document["matches"].entries()) {
    let id: string | null = null;
    try {
      const row = parseMatch(match, directory, sourceData);
      id = row.id;
      validateExternalEvidence(row.evidence, "local");
      const group = groups.get(id);
      if (group) group.push(row.evidence);
      else {
        groups.set(id, [row.evidence]);
        result.read++;
      }
    } catch (error) {
      result.excluded.push({
        position: ++result.read,
        source_finding_id: id,
        reason: `matches[${index}]: ${errorMessage(error)}`,
      });
    }
  }
  for (const [id, matches] of groups)
    result.findings.push({ source_finding_id: id, evidence: combine(matches) });
  return result;
}

export const readGrypeFindings = scannerJsonReader(normalizeGrypeFindings);
