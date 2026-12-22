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

function parseMatch(value: unknown, source?: Record<string, unknown>) {
  const match = record(value, "Grype match");
  const vulnerability = record(match["vulnerability"], "Grype vulnerability");
  const artifact = record(match["artifact"], "Grype artifact");
  const advisory = requiredText(vulnerability["id"], "Grype vulnerability id");
  const artifactName = requiredText(artifact["name"], "Grype artifact name");
  const purl = text(artifact["purl"]);
  const { paths, members, maven } = artifactPaths(artifact, source);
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
  const links = strings(vulnerability["urls"]);
  const primary = text(vulnerability["dataSource"]);
  if (primary) links.unshift(primary);
  const authority = /^https?:\/\/[^/\\@?#]+(?:[/?#]|$)/iu;
  const url = links.find((url) => authority.test(url) && URL.canParse(url));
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
      source_data: {
        format: grypeReportFormat,
        ...imageIdentifier(source),
        match: structuredClone(match),
      },
    } satisfies ExternalFindingEvidence,
  };
}

// Share source metadata at report level. Only the image ID (at most a
// sha256: digest) is needed to identify an image in a stored finding.
function imageIdentifier(source?: Record<string, unknown>) {
  if (source?.["type"] !== "image") return {};
  const imageID = asRecord(source["target"])?.["imageID"];
  return typeof imageID === "string" && imageID.length <= "sha256:".length + 64
    ? { source: { type: "image", target: { imageID } } }
    : {};
}

// A Syft path can be checkout-relative or resolved. Skip literal delimiters
// in the outer filename, and the drive prefix in Windows paths such as C:lib.
function archiveSuffix(
  path: string,
  raw: string,
  java: boolean,
  { access, member }: { access?: string; member?: string } = {},
) {
  if (!path || path === raw) return "";
  const prefix = /^(?:\.?\/)?(?:[a-z]:\/?)?/iu;
  const name = "/" + path.replace(prefix, "");
  // Syft may access the same member through a symlink with a different name.
  if (member && name.endsWith(member)) return member;
  const resolved = "/" + raw.replace(prefix, "");
  let nested = name;
  const separator = java ? /!\/|:/gu : /!\//gu;
  if (
    resolved.search(separator) >= 0 ||
    (raw && access?.startsWith(resolved))
  ) {
    // Either path can include the checkout root. Match the whole outer
    // pathname, since its basename can also be a directory or a member.
    const index = name.indexOf(resolved);
    if (index >= 0) nested = name.slice(index + resolved.length);
    else if (resolved.endsWith(name)) return "";
    else {
      // If the first separator is literal, the outer pathname contains
      // at least the first two segments. Verify its entire resolved suffix.
      const [, next] = name.matchAll(separator);
      const head = name.slice(0, next?.index);
      const start = resolved.indexOf(head);
      if (start >= 0 && name.startsWith(resolved.slice(start)))
        nested = name.slice(resolved.length - start);
    }
  }
  const start =
    java && !nested.includes("!/")
      ? nested.search(/:(?![\\/])/u)
      : nested.indexOf("!/");
  return start < 0 ? "" : nested.slice(start);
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
  let virtual = text(metadata?.["virtualPath"]) ?? "";
  for (const id of [maven, artifactId]) {
    if (!id || !virtual.endsWith(":" + id)) continue;
    virtual = virtual.slice(0, -id.length - 1);
    break;
  }
  const java = artifact["type"] === "java-archive" || !!virtual;
  const name = packageKey(text(artifact["name"]) ?? "");
  const components = name.split("-").length;
  const version = text(artifact["version"]);
  const directory = source?.["type"] === "directory";
  const windowsPath = (path: unknown) =>
    typeof path === "string" && /^(?:[a-z]:[\\/]|\\\\)/iu.test(path);
  const target = directory ? text(source["target"]) : null;
  const root =
    target && windowsPath(target)
      ? target.replaceAll("\\", "/")
      : target?.startsWith("/")
        ? target
        : "";
  const checkout = root && !root.endsWith("/") ? root + "/" : root;
  const unroot = (path: string) =>
    checkout && path.startsWith(checkout) ? path.slice(checkout.length) : path;
  const relative = (path: string) =>
    path.includes("\\") ? null : repositoryFilePath(path);
  for (const value of array(artifact["locations"] ?? [], "Grype locations")) {
    const location = record(value, "Grype location");
    // Backslashes can be literal POSIX filename characters. Only translate
    // them when the scan or resolved path identifies a Windows source.
    const windows =
      directory &&
      [target, location["path"], location["fullPath"]].some(windowsPath);
    const native = (value: unknown) => {
      const path = text(value) ?? "";
      return windows ? path.replaceAll("\\", "/") : path;
    };
    const raw = native(location["path"]);
    const full = native(location["fullPath"]);
    const access = native(location["accessPath"]);
    const outerPath = unroot(raw);
    const member = archiveSuffix(unroot(full), outerPath, java, { access });
    const tail = archiveSuffix(access, outerPath, java, { member });
    const file = access.slice(0, access.length - tail.length);
    const path = directory
      ? (relative(file.replace(/^\//u, "")) ?? relative(raw))
      : null;
    if (path) paths.add(path);
    const outer =
      path || raw || file || full.slice(0, full.length - member.length);
    const suffix =
      member || tail || archiveSuffix(unroot(native(virtual)), outerPath, java);
    const entry = suffix.startsWith(":")
      ? suffix.replaceAll(":", "!/")
      : suffix;
    if (!outer) continue;
    const id = entry ? outer + "\0" + entry : outer;
    members.add(
      name && version ? unversioned(id, name, components, version) : id,
    );
  }
  return { maven, paths: [...paths].sort(), members: [...members].sort() };
}

function packageKey(value: string) {
  return value.toLowerCase().replace(/[-_.]+/gu, "-");
}

// Ignore version changes in the package's own filename or Python metadata directory.
function unversioned(
  path: string,
  name: string,
  components: number,
  version: string,
) {
  const parts = path.split("/");
  for (const [index, tail] of [
    [parts.length - 1, /^(?:-|\.\D)/u],
    [parts.length - 2, /^(?:-py\d[\d.]*)?\.(?:dist|egg)-info$/u],
  ] as const) {
    const part = parts[index] ?? "";
    if (part.includes("\0")) continue;
    // Skip separators inside the package name and check just one version boundary.
    const [boundary] = part.matchAll(/[-_.]+/gu).drop(components - 1);
    if (!boundary?.[0].startsWith("-")) continue;
    const at = boundary.index;
    if (
      !part.startsWith(version, at + 1) ||
      packageKey(part.slice(0, at)) !== name
    )
      continue;
    const end = part.slice(at + 1 + version.length);
    if (!tail.test(end)) continue;
    // A versioned installation remains distinct from a literal x.jar.
    parts[index] = name + "\0" + end;
    return parts.slice(0, index + 1).join("/");
  }
  return path;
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
  const paths = rows.flatMap((row) => row.locations.map(({ path }) => path));
  return {
    ...first,
    locations: [...new Set(paths)].sort().map((path) => ({ path, line: null })),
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
  const source = asRecord(document["source"]);
  const excluded: ExternalFindings["excluded"] = [];
  const groups = new Map<string, Evidence[]>();
  for (const [index, match] of matches.entries()) {
    let id: string | null = null;
    try {
      const row = parseMatch(match, source);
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
      format: grypeReportFormat,
      ...(version && { grype_version: version }),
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
    for (const match of [data["match"], ...additional]) {
      const row = parseMatch(match, asRecord(report["source"]));
      if (row.id !== source_finding_id)
        throw new CodexSecurityError(
          "Grouped Grype matches must identify the same finding.",
        );
      validateExternalEvidence(row.evidence, "local");
    }
    count += additional.length;
  }
  return count;
}

export const readGrypeFindings = scannerJsonReader(normalizeGrypeFindings);
