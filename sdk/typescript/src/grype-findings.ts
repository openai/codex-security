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

function parseMatch(value: unknown, sourceData: Record<string, unknown>) {
  const match = record(value, "Grype match");
  const vulnerability = record(match["vulnerability"], "Grype vulnerability");
  const artifact = record(match["artifact"], "Grype artifact");
  const advisory = requiredText(vulnerability["id"], "Grype vulnerability id");
  const artifactName = requiredText(artifact["name"], "Grype artifact name");
  const purl = text(artifact["purl"]);
  const { paths, members, maven } = artifactPaths(
    artifact,
    asRecord(sourceData["source"]),
  );
  const pkg = parsePackageUrl(purl);
  const name = pkg?.name ?? maven ?? artifactName;
  const ecosystem =
    pkg?.ecosystem ??
    (maven ? "maven" : null) ??
    text(artifact["language"]) ??
    text(artifact["type"]);
  const architecture =
    text(artifact["architecture"]) ??
    URL.parse(purl ?? "")?.searchParams.get("arch") ??
    text(asRecord(artifact["metadata"])?.["architecture"]);
  const identity = [ecosystem, advisory, name, members];
  if (architecture) identity.push(architecture);
  const manifests = paths.filter(manifestPath);
  const related = array(
    match["relatedVulnerabilities"] ?? [],
    "Grype advisories",
  ).map((row) => record(row, "Grype advisory")["id"]);
  const severity = text(vulnerability["severity"])?.toLowerCase();
  const url = [
    text(vulnerability["dataSource"]),
    ...strings(vulnerability["urls"]),
  ].find((url) => url && /^https?:\/\/[^/\\]/iu.test(url) && URL.canParse(url));
  return {
    id: stableId("grype", identity),
    evidence: {
      title: `${advisory} in ${name}`,
      severity: scannerSeverity(
        severity === "negligible" ? "informational" : severity,
      ),
      description: text(vulnerability["description"]),
      url: url ?? null,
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

// A resolved filename can itself contain ":" or "!/". Search after that
// filename when available, but allow a symlink to name a different archive.
function archivePath(path: string, raw: string, java: boolean) {
  const outer = raw.replace(/^\.?\//u, "");
  const name = path.replace(/^\.?\//u, "");
  if (name === outer || raw.endsWith("/" + name))
    return { file: path, member: "" };
  const start = name.startsWith(outer)
    ? path.length - name.length + outer.length
    : 0;
  const nested = path.slice(start);
  const [file, ...members] = nested.split(
    java && !nested.includes("!/") ? /:(?![\\/])/u : "!/",
  );
  return {
    file: path.slice(0, start) + file,
    member: members.length ? "!/" + members.join("!/") : "",
  };
}

function artifactPaths(
  artifact: Record<string, unknown>,
  source?: Record<string, unknown>,
) {
  const paths = new Set<string>();
  const members = new Set<string>();
  const metadata = asRecord(artifact["metadata"]);
  const group = text(metadata?.["pomGroupID"]);
  const artifactId = text(metadata?.["pomArtifactID"]);
  const maven = group && artifactId ? group + ":" + artifactId : null;
  // Syft appended Maven coordinates for shaded packages.
  const virtualPath = text(metadata?.["virtualPath"]);
  const suffix = [maven, artifactId].find(
    (id) => id && virtualPath?.endsWith(":" + id),
  );
  const virtual = suffix
    ? virtualPath?.slice(0, -suffix.length - 1)
    : virtualPath;
  const java = artifact["type"] === "java-archive" || !!virtual;
  const directory = source?.["type"] === "directory";
  const relative = (path: string) =>
    path.includes("\\") ? null : repositoryFilePath(path);
  for (const value of array(artifact["locations"] ?? [], "Grype locations")) {
    const location = record(value, "Grype location");
    // Backslashes can be literal POSIX filename characters. Only translate
    // them when the scan or resolved path identifies a Windows source.
    const windows =
      directory &&
      [source["target"], location["path"]].some(
        (value) =>
          typeof value === "string" && /^(?:[a-z]:[\\/]|\\\\)/iu.test(value),
      );
    const native = (value: unknown) => {
      const path = text(value) ?? "";
      return windows ? path.replaceAll("\\", "/") : path;
    };
    const raw = native(location["path"]);
    const access = archivePath(native(location["accessPath"]), raw, java);
    const member =
      archivePath(native(location["fullPath"]), raw, java).member ||
      access.member ||
      archivePath(native(virtual), raw, java).member;
    const path = directory
      ? (relative(access.file.replace(/^\//u, "")) ?? relative(raw))
      : null;
    if (path) paths.add(path);
    const outer = path || raw || access.file;
    if (outer) members.add(member ? outer + "\0" + member : outer);
  }
  return { maven, paths: [...paths].sort(), members: [...members].sort() };
}

type Evidence = ReturnType<typeof parseMatch>["evidence"];
const severityOrder = [...SCAN_SEVERITIES, "unknown"];

function combine(matches: Evidence[]) {
  if (matches.length === 1) return matches[0]!;
  // Rank by severity then break ties deterministically across reordered exports.
  const byRank = Map.groupBy(matches, ({ severity, packages, source_data }) =>
    canonicalJson([
      severityOrder.indexOf(severity),
      packages[0]!.installed_version,
      source_data.match,
    ]),
  );
  const rows = [...byRank.keys()].sort().flatMap((key) => byRank.get(key)!);
  const packages = rows.flatMap((row) => row.packages);
  const unique = new Map(packages.map((pkg) => [JSON.stringify(pkg), pkg]));
  const first = rows[0]!;
  return {
    ...first,
    advisory_ids: [...new Set(rows.flatMap((row) => row.advisory_ids))],
    packages: [...unique.values()],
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
  const matches = array(document["matches"], "Grype matches");
  const version = text(asRecord(document["descriptor"])?.["version"]);
  const report = {
    format: grypeReportFormat,
    ...(version && { grype_version: version }),
  };
  const source = asRecord(document["source"]);
  // Grype embeds whole image manifests, configs and layer lists in the target.
  // Keep those once in the report and copy only source identifiers to each finding.
  const target = asRecord(source?.["target"]);
  const { config, manifest, layers, ...identifiers } = target ?? {};
  const sourceData = target ? { ...source, target: identifiers } : source;
  const context = sourceData ? { ...report, source: sourceData } : report;
  const excluded: ExternalFindings["excluded"] = [];
  const groups = new Map<string, Evidence[]>();
  for (const [index, match] of matches.entries()) {
    let id: string | null = null;
    try {
      const row = parseMatch(match, context);
      id = row.id;
      validateExternalEvidence(row.evidence, "local");
      const group = groups.get(id);
      if (group) group.push(row.evidence);
      else groups.set(id, [row.evidence]);
    } catch (error) {
      excluded.push({
        position: index + 1,
        source_finding_id: id,
        reason: errorMessage(error),
      });
    }
  }
  return {
    read: matches.length,
    findings: Array.from(groups, ([id, rows]) => ({
      source_finding_id: id,
      evidence: combine(rows),
    })),
    excluded,
    report: {
      ...report,
      native_match_count: matches.length,
      ...(source && { source: structuredClone(source) }),
    },
  };
}

// A custom parser may use the Grype provider name. Only credit grouped
// records on replay if the native matches reproduce the claimed identity.
export function groupedGrypeMatches({
  read,
  report,
  findings,
}: ExternalFindings) {
  if (report?.["format"] !== grypeReportFormat) return 0;
  if (report["native_match_count"] !== read)
    throw new CodexSecurityError(
      "Grype's native match count must agree with the reported record count.",
    );
  let count = 0;
  for (const { source_finding_id, evidence } of findings) {
    const data = evidence.source_data;
    const additional = data?.["additional_matches"];
    if (data?.["format"] !== grypeReportFormat || !Array.isArray(additional))
      continue;
    const replay = normalizeGrypeFindings({
      source: data["source"],
      matches: [data["match"], ...additional],
    });
    if (
      replay.excluded.length ||
      replay.findings.length !== 1 ||
      replay.findings[0]!.source_finding_id !== source_finding_id
    )
      throw new CodexSecurityError(
        "Grouped Grype matches must identify the same finding.",
      );
    count += additional.length;
  }
  return count;
}

export const readGrypeFindings = scannerJsonReader(normalizeGrypeFindings);
