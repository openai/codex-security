import { CodexSecurityError } from "./errors.js";
import type { ExternalFindings } from "./external-findings.js";
import { validateExternalEvidence } from "./external-import-contract.js";
import type { ExternalFindingEvidence } from "./external-import-models.js";
import { asRecord, canonicalJson } from "./record.js";
import { SCAN_SEVERITIES } from "./scan-settings.js";
import {
  array,
  exclusionReason,
  manifestPath,
  optionalArray,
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
import { pythonName, pythonNameSeparator } from "./validation/package.js";

export const grypeReportFormat = "grype-scan/v1";

const windowsPath = /^(?:[a-z]:[\\/]|\\\\)/iu;

function parseSource(source: unknown) {
  const { type, target } = asRecord(source) ?? {};
  const directory = type === "directory";
  const local = directory || type === "file";
  let root = local ? (text(target) ?? "") : "";
  const windows = windowsPath.test(root) || /^\/\/[^/]+\/[^/]/u.test(root);
  if (windows) root = root.replaceAll("\\", "/");
  const checkout =
    directory && (windows || root.startsWith("/"))
      ? root.replace(/\/?$/u, "/")
      : "";
  const id = type === "image" && asRecord(target)?.["imageID"];
  const imageID =
    typeof id === "string" && id.length <= "sha256:".length + 64 ? id : null;
  // Windows roots are case-insensitive. Preserve filename and member spelling.
  const fold = (s: string) => (windows ? s.toLowerCase() : s);
  const prefix = fold(checkout);
  function native(value: unknown, windowsNames: boolean, stripRoot = true) {
    let name = text(value) ?? "";
    if (windowsNames) name = name.replaceAll("\\", "/");
    return stripRoot && fold(name.slice(0, checkout.length)) === prefix
      ? name.slice(checkout.length)
      : name;
  }
  function location(value: unknown, java: boolean) {
    const { path, accessPath, fullPath } = record(value, "Grype location");
    // Backslashes can be literal POSIX characters.
    const windowsNames =
      windows ||
      (local && [path, fullPath].some((p) => windowsPath.test(text(p) ?? "")));
    const raw = native(path, windowsNames);
    const full = native(fullPath, windowsNames);
    const access = native(accessPath, windowsNames, false);
    const suffixOf = archivePaths(raw, access, java);
    const member = suffixOf(full);
    const tail = suffixOf(access, member, full);
    const file = access.slice(0, access.length - tail.length);
    const relative = (p: string) =>
      p.includes("\\") ? null : repositoryFilePath(p);
    // A colon at the root can introduce a URI or SCP address instead of a Java member.
    const candidate = file.replace(/^\//u, "");
    const ambiguous =
      tail.startsWith(":") &&
      !candidate.includes("/") &&
      !/^[^@]+\.(?:jar|war|ear|zip)$/iu.test(candidate);
    const checkoutPath =
      directory && ((!ambiguous && relative(candidate)) || relative(raw));
    const outer =
      checkoutPath || raw || file || full.slice(0, full.length - member.length);
    if (!outer) return;
    const entry = extendMember(modernMember(member), tail, java);
    return { path: checkoutPath, outer, raw, file, windowsNames, entry };
  }
  function locations(values: unknown[], virtual: string, java: boolean) {
    const rows = values
      .map((value) => location(value, java))
      .filter((v) => v !== undefined);
    if (!virtual) return rows;
    const name = (s: string) => s.replace(/^\.?\//u, "");
    const windowsNames = rows.some((row) => row.windowsNames);
    const path = name(native(virtual, windowsNames));
    // Java metadata names one archive. Resolve the longest complete outer
    // name (which may itself contain !/) before expanding the member once.
    const unique = new Map<string, (typeof rows)[number]>();
    const owners = new Set<string>();
    let boundary = 0;
    for (const row of rows) {
      const key = JSON.stringify([row.outer, row.entry]);
      if (row.path || !unique.has(key)) unique.set(key, row);
      for (const alias of [row.outer, row.raw, row.file]) {
        const parent = name(alias);
        const end = parent.length;
        if (!end || end < boundary || !path.startsWith(parent)) continue;
        if (
          end !== path.length &&
          path[end] !== ":" &&
          !path.startsWith("!/", end)
        )
          continue;
        if (end > boundary) owners.clear();
        boundary = end;
        owners.add(key);
      }
    }
    if (owners.size === 1) {
      const [key] = owners;
      const owner = unique.get(key!)!;
      owner.entry = extendMember(owner.entry, path.slice(boundary), java);
    }
    return unique.values();
  }
  return { imageID, locations };
}

// Syft can identify a deeper member in accessPath or Java metadata.
function extendMember(entry: string, tail: string, java: boolean) {
  const suffix = modernMember(tail);
  if (suffix.startsWith(entry + "!/")) return suffix;
  if (java && suffix.startsWith(entry + ":"))
    return entry + modernMember(suffix.slice(entry.length));
  return entry;
}

type Source = ReturnType<typeof parseSource>;

function parseMatch(value: unknown, source: Source) {
  const match = record(value, "Grype match");
  const vulnerability = record(match["vulnerability"], "Grype vulnerability");
  const advisory = requiredText(vulnerability["id"], "Grype vulnerability id");

  const artifact = record(match["artifact"], "Grype artifact");
  const { pkg, members, locations, arch } = parseArtifact(artifact, source);
  const fixed_versions = strings(asRecord(vulnerability["fix"])?.["versions"]);
  const name = pkg.ecosystem === "pypi" ? pythonName(pkg.name) : pkg.name;
  const identity = [pkg.ecosystem, advisory, name, members];
  if (arch) identity.push(arch);
  const aliases = new Set([advisory]);
  const related = match["relatedVulnerabilities"] ?? [];
  for (const row of array(related, "Grype advisories")) {
    const id = text(record(row, "Grype advisory")["id"]);
    if (id) aliases.add(id);
  }
  let severity = text(vulnerability["severity"])?.toLowerCase();
  if (severity === "negligible") severity = "informational";
  const links = strings(vulnerability["urls"]);
  links.unshift(text(vulnerability["dataSource"]) ?? "");
  const authority = /^https?:\/\/[^/\\@?#]+(?:[/?#]|$)/iu;
  const url = links.find((url) => authority.test(url) && URL.canParse(url));
  const { imageID } = source;
  const image = imageID !== null && { type: "image", target: { imageID } };
  return {
    id: stableId("grype", identity),
    evidence: {
      title: `${advisory} in ${pkg.name}`,
      severity: scannerSeverity(severity),
      description: text(vulnerability["description"]),
      url: url ?? null,
      locations,
      advisory_ids: [...aliases],
      packages: [{ ...pkg, fixed_versions }],
      source_data: {
        format: grypeReportFormat,
        match,
        ...(image && { source: image }),
      },
    } satisfies ExternalFindingEvidence,
  };
}

// A Syft name can include the checkout, a drive, or a symlink alias.
function archivePaths(raw: string, access: string, java: boolean) {
  const nameOf = (path: string) =>
    "/" + path.replace(/^(?:\.?\/)?(?:[a-z]:\/?)?/iu, "");
  const resolved = nameOf(raw);
  const literal = raw && (!access || nameOf(access).startsWith(resolved));
  const separator = java ? /!\/|:(?![\\/])/gu : /!\//gu;
  return (path: string, member = "", full = "") => {
    if (!path) return "";
    let name = nameOf(path);
    // The literal outer filename may end in the same bytes as the member.
    if (resolved.endsWith(name)) return "";
    if (!literal && member) {
      // Anchor the full member chain, even when access uses a directory alias.
      const sameTail = name.endsWith(member);
      if (sameTail && resolved.endsWith(name.slice(0, -member.length)))
        return member;
      const parent = sameTail ? member : member + "!/";
      const outer = nameOf(full).slice(0, -member.length);
      for (const prefix of [outer, outer.slice(outer.lastIndexOf("/"))]) {
        const start = name.indexOf(prefix + parent);
        if (start >= 0) return name.slice(start + prefix.length);
      }
      if (sameTail) return member;
    }
    if (literal || resolved.search(separator) >= 0) {
      const start = name.indexOf(resolved);
      if (start >= 0) name = name.slice(start + resolved.length);
      else {
        // With a checkout-relative name, match the full resolved suffix after
        // the root. The first separator can itself belong to the filename.
        const [, next] = name.matchAll(separator);
        const offset = resolved.indexOf(name.slice(0, next?.index));
        if (offset >= 0 && name.startsWith(resolved.slice(offset)))
          name = name.slice(resolved.length - offset);
      }
    }
    const first = name.search(separator);
    if (first < 0) return "";
    // A colon before !/ is a member boundary only after a known outer name.
    const outer = name.slice(0, first);
    const known = resolved.endsWith(outer) || outer.endsWith(resolved);
    const modern = name.indexOf("!/");
    return name.slice(modern > first && !known ? modern : first);
  };
}

// A modern member can contain a literal colon. Convert only the legacy prefix.
function modernMember(suffix: string) {
  return suffix.replace(/^:.*?(?=!\/|$)/su, (legacy) =>
    legacy.replaceAll(":", "!/"),
  );
}

function parseArtifact(artifact: Record<string, unknown>, source: Source) {
  const paths = new Set<string>();
  const members = new Set<string>();
  const metadata = asRecord(artifact["metadata"]);
  const group = text(metadata?.["pomGroupID"]);
  const artifactId = text(metadata?.["pomArtifactID"]);
  const maven = group && artifactId ? group + ":" + artifactId : null;
  // Syft appended Maven coordinates for shaded packages.
  let virtual = text(metadata?.["virtualPath"]) ?? "";
  const shaded = [maven, artifactId].find(
    (id) => id && virtual.endsWith(":" + id),
  );
  if (shaded) virtual = virtual.slice(0, -shaded.length - 1);
  const java = artifact["type"] === "java-archive" || !!virtual;
  const artifactName = requiredText(artifact["name"], "Grype artifact name");
  // Binary metadata can include bytes past a NUL terminator.
  const installed = text(artifact["version"]);
  const version = installed?.includes("\0") ? null : installed;
  const locationId = installationKey(artifactName, version);
  const all = array(artifact["locations"] ?? [], "Grype locations");
  for (const { path, outer, entry } of source.locations(all, virtual, java)) {
    if (path) paths.add(path);
    const archive = locationId(outer);
    const chain = entry && entry.split("!/").map(locationId).join("!/");
    members.add(chain ? archive + "\0" + chain : archive);
  }
  const manifests = [...paths].filter(manifestPath);
  const purl = text(artifact["purl"]);
  const coordinate = parsePackageUrl(purl);
  const type = text(artifact["language"]) ?? text(artifact["type"]);
  return {
    pkg: {
      name: coordinate?.name ?? maven ?? artifactName,
      ecosystem: coordinate?.ecosystem ?? (maven ? "maven" : type),
      installed_version: version,
      manifest_path: manifests.length === 1 ? manifests[0]! : null,
    },
    arch:
      text(artifact["architecture"]) ??
      URL.parse(purl ?? "")?.searchParams.get("arch") ??
      text(metadata?.["architecture"]),
    locations: [...paths].sort().map((path) => ({ path, line: null })),
    members: [...members].sort(),
  };
}

// Ignore version changes in the package's own filename or Python metadata directory.
function installationKey(artifactName: string, version: string | null) {
  const name = pythonName(artifactName);
  const separators = name.split("-").length - 1;
  const marker = "-" + version;
  return (path: string) => {
    if (path.includes("\0")) throw new Error("Grype paths cannot contain NUL.");
    if (!version) return path;
    const parts = path.split("/");
    const file = parts.length - 1;
    // A metadata directory owns its descendants, even versioned filenames.
    const metadata = parts.findLastIndex(
      (part, index) => index < file && /\.(?:dist|egg)-info$/u.test(part),
    );
    for (const [index, tail] of [
      [metadata, /^(?:-py\d[\d.]*)?\.(?:dist|egg)-info$/u],
      [file, /^(?:$|-|\.\D)/u],
    ] as const) {
      if (index < 0) continue;
      const part = parts[index]!;
      // Skip separators inside the package name and check just one version boundary.
      const [boundary] = part.matchAll(pythonNameSeparator).drop(separators);
      if (!boundary || !part.startsWith(marker, boundary.index)) continue;
      const prefix = part.slice(0, boundary.index);
      if (pythonName(prefix) !== name) continue;
      const end = part.slice(boundary.index + marker.length);
      if (!tail.test(end)) continue;
      // A versioned installation remains distinct from a literal x.jar.
      parts[index] = (index === file ? prefix : name) + "\0" + end;
      return parts.slice(0, index + 1).join("/");
    }
    // NuGet archives use <id>.<version> with a case-insensitive package ID.
    const nuget = /\.(?:symbols\.nupkg|s?nupkg)$/iu.exec(path);
    if (nuget) {
      const stem = path.slice(path.lastIndexOf("/") + 1, nuget.index);
      if (stem.toLowerCase() === (artifactName + "." + version).toLowerCase())
        return path.slice(0, nuget.index - version.length) + "\0" + nuget[0];
    }
    return path;
  };
}

type Evidence = ReturnType<typeof parseMatch>["evidence"];
const severityOrder = [...SCAN_SEVERITIES, "unknown"];

function combine(matches: Evidence[]) {
  if (matches.length === 1) return matches[0]!;
  // Rank by severity then break ties deterministically across reordered exports.
  const byRank = Map.groupBy(matches, (row) => {
    const rank = severityOrder.indexOf(row.severity);
    const version = row.packages[0]!.installed_version;
    return canonicalJson([rank, version, row.source_data.match]);
  });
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
  const source = structuredClone(asRecord(document["source"]));
  const context = parseSource(source);
  const excluded: ExternalFindings["excluded"] = [];
  const groups = new Map<string, Evidence[]>();
  for (const [index, match] of matches.entries()) {
    let id: string | null = null;
    try {
      const row = parseMatch(structuredClone(match), context);
      id = row.id;
      validateExternalEvidence(row.evidence, "local");
      const group = groups.get(id);
      if (group) group.push(row.evidence);
      else groups.set(id, [row.evidence]);
    } catch (error) {
      excluded.push({
        position: index + 1,
        source_finding_id: id,
        reason: exclusionReason(error),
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
      ...(source && { source }),
    },
  };
}

// Custom parsers can use the Grype provider name. A native preview must
// retain every occurrence ID, even when a finding has just one match.
export function groupedGrypeMatches(input: ExternalFindings) {
  const { read, report, findings } = input;
  if (report?.["format"] !== grypeReportFormat) {
    for (const { evidence } of findings)
      if (evidence.source_data?.["format"] === grypeReportFormat)
        throw new CodexSecurityError("Missing original Grype report header.");
    return 0;
  }
  if (report["native_match_count"] !== read)
    throw new CodexSecurityError("Inconsistent Grype native match count.");
  const source = parseSource(report["source"]);
  let count = 0;
  for (const { source_finding_id, evidence } of findings) {
    const data = evidence.source_data;
    if (data?.["format"] !== grypeReportFormat)
      throw new CodexSecurityError("Missing retained Grype evidence.");
    const extra = optionalArray(
      data["additional_matches"],
      "Grype additional matches",
    );
    for (const native of [data["match"], ...extra]) {
      const row = parseMatch(native, source);
      if (row.id !== source_finding_id)
        throw new CodexSecurityError(
          "Retained Grype matches must identify the same finding.",
        );
      validateExternalEvidence(row.evidence, "local");
    }
    count += extra.length;
  }
  return count;
}

export const readGrypeFindings = scannerJsonReader(normalizeGrypeFindings);
