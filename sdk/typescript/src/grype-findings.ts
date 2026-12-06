import { CodexSecurityError } from "./errors.js";
import type { ExternalFindings } from "./external-findings.js";
import { validateExternalEvidence } from "./external-import-contract.js";
import { asRecord } from "./record.js";
import { SCAN_SEVERITIES } from "./scan-settings.js";
import {
  array,
  manifestPath,
  normalizeRecords,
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

function parseMatch(value: unknown, directory: boolean) {
  const match = record(value, "Grype match");
  const vulnerability = record(match["vulnerability"], "Grype vulnerability");
  const artifact = record(match["artifact"], "Grype artifact");
  const advisory = requiredText(vulnerability["id"], "Grype vulnerability id");
  const artifactName = requiredText(artifact["name"], "Grype artifact name");
  const purl = text(artifact["purl"]);
  const name = parsePackageUrl(purl)?.name ?? artifactName;
  const ecosystem =
    purl?.match(/^pkg:([a-z][a-z\d.+-]*)\//iu)?.[1]?.toLowerCase() ??
    text(artifact["language"]) ??
    text(artifact["type"]);
  const { paths, coordinates } = artifactLocations(artifact, directory);
  const architecture =
    text(artifact["architecture"]) ??
    URL.parse(purl ?? "")?.searchParams.get("arch");
  const id = stableId("grype", [
    ecosystem,
    advisory,
    name,
    coordinates,
    ...(architecture ? [architecture] : []),
  ]);
  const manifests = paths.filter(manifestPath);
  const severity = text(vulnerability["severity"])?.toLowerCase();
  return {
    id,
    match,
    paths,
    advisoryIds: advisoryIds(match, advisory),
    title: `${advisory} in ${name}`,
    severity: scannerSeverity(
      severity === "negligible" ? "informational" : severity,
    ),
    description: text(vulnerability["description"]),
    url: advisoryUrl(vulnerability),
    package: {
      name,
      ecosystem,
      installed_version: text(artifact["version"]),
      fixed_versions: strings(asRecord(vulnerability["fix"])?.["versions"]),
      manifest_path: manifests.length === 1 ? manifests[0] : null,
    },
  };
}

function artifactLocations(artifact: NativeRecord, directory: boolean) {
  const paths = new Set<string>();
  const coordinates = new Set<string>();
  for (const value of array(
    artifact["locations"] ?? [],
    "Grype artifact locations",
  )) {
    const location = record(value, "Grype location");
    const raw = text(location["path"]);
    let access = text(location["accessPath"]);
    // Syft's path names the outer file. fullPath and accessPath can extend
    // it with !/member segments. Preserve literal !/ in the outer name.
    const full = text(location["fullPath"]) ?? access;
    const member =
      raw && full?.startsWith(raw + "!/") ? full.slice(raw.length) : "";
    if (member && access?.endsWith(member))
      access = access.slice(0, -member.length);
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

function advisoryIds(match: NativeRecord, primary: string): string[] {
  const related = array(
    match["relatedVulnerabilities"] ?? [],
    "Grype relatedVulnerabilities",
  ).map((value) => record(value, "Grype related vulnerability")["id"]);
  return [...new Set([primary, ...strings(related)])];
}

function advisoryUrl(vulnerability: NativeRecord): string | null {
  return (
    [text(vulnerability["dataSource"]), ...strings(vulnerability["urls"])].find(
      (url) => url && /^https?:\/\//iu.test(url),
    ) ?? null
  );
}

type Match = ReturnType<typeof parseMatch>;
const severityOrder = [...SCAN_SEVERITIES, "unknown"];

// A lockfile can contain multiple installations of one dependency. Keep their
// versions on the same occurrence so partial upgrades update its evidence.
function groupMatches(values: unknown[], directory: boolean) {
  const groups = new Map<string, Map<string, Match> | null>();
  const rows: (Match | { error: unknown })[] = [];
  for (const value of values) {
    try {
      const match = parseMatch(value, directory);
      rows.push(match);
      const version = match.package.installed_version;
      const group = groups.get(match.id);
      // One missing or repeated version prevents grouping this entire identity.
      if (!version || group === null || group?.has(version))
        groups.set(match.id, null);
      else if (group) group.set(version, match);
      else groups.set(match.id, new Map([[version, match]]));
    } catch (error) {
      rows.push({ error });
    }
  }
  return rows.flatMap<Match[] | { error: unknown }>((row) => {
    if ("error" in row) return [row];
    const group = groups.get(row.id);
    if (group === null) return [[row]];
    if (!group) return [];
    // Emit a valid group at its first input position.
    groups.delete(row.id);
    const matches = [...group.keys()]
      .sort()
      .map((version) => group.get(version)!)
      .sort(
        (a, b) =>
          severityOrder.indexOf(a.severity) - severityOrder.indexOf(b.severity),
      );
    return [matches];
  });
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
  return normalizeRecords(
    groupMatches(document["matches"], directory),
    (rows) => {
      if ("error" in rows) throw rows.error;
      const first = rows[0]!;
      return validateExternalEvidence(
        {
          title: first.title,
          severity: first.severity,
          description: first.description,
          url: first.url,
          advisory_ids: [...new Set(rows.flatMap((row) => row.advisoryIds))],
          packages: rows.map((row) => row.package),
          locations: first.paths.map((path) => ({ path, line: null })),
          source_data: structuredClone({
            ...report,
            ...(findingSource && { source: findingSource }),
            match: first.match,
            ...(rows.length > 1
              ? { additional_matches: rows.slice(1).map((row) => row.match) }
              : {}),
          }),
        },
        "local",
      );
    },
    (rows) => {
      if ("error" in rows) throw rows.error;
      return rows[0]!.id;
    },
    "local",
    {
      report: {
        ...report,
        native_match_count: document["matches"].length,
        ...(source && { source: structuredClone(source) }),
      },
    },
  );
}

export const readGrypeFindings = scannerJsonReader(normalizeGrypeFindings);
