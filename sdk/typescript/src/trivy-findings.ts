import { posix, sep } from "node:path";
import {
  validateExternalEvidence,
  validateExternalEvidenceJson,
  type ExternalImportTarget,
} from "./external-import-contract.js";
import type {
  ExternalFindingEvidence,
  Locations,
} from "./external-import-models.js";
import type { ExternalFindings } from "./external-findings.js";
import { isGitHubCloudHost, isGitSsh, parseGitRemote } from "./git-remote.js";
import {
  hostedRepositoryUrlKey,
  normalizeHostedGitRepositoryUrl,
} from "./hosted-git-repository.js";
import { canonicalDigest, canonicalJson, isRecord } from "./record.js";
import {
  locationLine,
  exclusionReason,
  array,
  scannerJsonReader,
  record,
  relativePath,
  reportableScannerSeverity,
  requiredText,
  scannerPrimaryUrl,
  stableId,
  strings,
  text,
} from "./scanner-import.js";
import { REPORTABLE_SEVERITIES } from "./scan-settings.js";

type NativeRecord = Record<string, unknown>;

const urlScheme = /^[a-z][a-z\d+.-]*:\/\//iu;
const javaArchiveAncestor = /\.(?:jar|war|ear|par)\//iu;
const cloudLocationLimit = 100;

const curlUrlPrefix = /^(?:(?:https?|ftps?)::)?(?:https?|ftps?):\/{1,3}/iu;
const unsafeRepositoryUrl =
  "Use a Trivy repository URL without credentials, a query, or a fragment.";

function hasHttpUserinfo(
  value: string | null,
  allowImplicitHttps: boolean,
): boolean {
  if (!value) return false;
  const prefix = curlUrlPrefix.exec(value)?.[0];
  if (!prefix && (!allowImplicitHttps || /^[a-z]:[\\/]/iu.test(value)))
    return false;
  // Git's HTTP transport treats backslashes before @ as part of userinfo.
  const authority = value.slice(prefix?.length ?? 0).split(/[/?#]/u, 1)[0]!;
  const at = authority.lastIndexOf("@");
  const colon = authority.indexOf(":");
  const scp = colon > authority.indexOf("@");
  // A bare user@host:path is Git's SSH form. Trivy reads user@host/path as HTTPS.
  return at > 0 && (!!prefix || (!scp && !authority.includes("\\", at + 1)));
}

function networkRepository(value: unknown): string | null {
  const source = text(value);
  if (!source || /^(?:[a-z]:|[./\\])/iu.test(source)) return null;
  const remote = parseGitRemote(source);
  if (!remote) return null;
  const { url } = remote;
  const ssh = isGitSsh(url.protocol);
  if (url.password || (!ssh && url.username) || /[?#\t\r\n]/u.test(source))
    throw new Error(unsafeRepositoryUrl);
  if (url.protocol === "file:") return null;
  if (
    !url.hostname ||
    !remote.path ||
    (!ssh &&
      !["http:", "https:", "git:", "ftp:", "ftps:"].includes(url.protocol))
  )
    throw new Error("Unsupported Trivy repository URL.");
  return source;
}

function comparableGitHubRemote(
  remote: string,
  cloudRepositoryUrl?: string,
): string | undefined {
  if (/[?#\t\r\n]/u.test(remote)) return undefined;
  let parsed;
  try {
    parsed = parseGitRemote(remote);
  } catch {
    // A checkout can have unrelated remotes with no comparable URL.
    return undefined;
  }
  if (!parsed) return undefined;
  const prefix = `${parsed.url.protocol}//`;
  // Git dispatches mixed-case schemes to distinct remote helpers.
  if (!parsed.scpStyle && !remote.startsWith(prefix)) return undefined;
  const host = parsed.url.hostname.toLowerCase();
  const githubUrl =
    cloudRepositoryUrl ??
    (isGitHubCloudHost(host) ? `https://${host}` : undefined);
  const normalized = normalizeHostedGitRepositoryUrl(
    remote,
    githubUrl,
    githubUrl !== undefined,
  );
  if (!/^https?:\/\//iu.test(normalized)) return undefined;
  if (
    !isGitHubCloudHost(new URL(normalized).hostname) &&
    (!cloudRepositoryUrl || new URL(cloudRepositoryUrl).hostname !== host)
  )
    return undefined;
  return normalized;
}

export function trivyRemoteKey(
  remote: string,
  cloudRepositoryUrl?: string,
  checkout = false,
): string {
  const normalized = comparableGitHubRemote(remote, cloudRepositoryUrl);
  if (!normalized) return remote;
  // GitHub identifies an HTTPS repository by host and path. Other Git servers
  // may use the HTTP username to select the repository.
  const url = checkout
    ? normalized.replace(/^(https?:\/\/)[^/\\?#]*@/iu, "$1")
    : normalized;
  return hostedRepositoryUrlKey(
    url,
    true,
    false,
    cloudRepositoryUrl ? "cloud" : "local",
  );
}

const sshScheme = /^(?:ssh|git\+ssh|ssh\+git):\/\//u;

export function trivyRemoteOmitsSshUser(url: string): boolean {
  return sshScheme.test(url) && !new URL(url).username;
}

export const trivyHeaderFields = [
  "SchemaVersion",
  "ArtifactType",
  "ArtifactID",
  "ReportID",
  "CreatedAt",
];

// Go may rewrite escaped separators or unreserved bytes in mixed Unicode paths.
// Only escape spaces and non-ASCII bytes when existing escapes are unambiguous.
function escapedHttpTarget(target: string): string {
  return target.replace(
    /^(https?:\/\/[^/]+)(\/(?:[^%]|%(?:2[05]|[89A-F][\dA-F]))*)$/u,
    (_, authority: string, path: string) =>
      authority + path.replace(/[ \P{ASCII}]+/gu, encodeURIComponent),
  );
}

export function trivyReportRemotes(report: unknown) {
  if (!isRecord(report)) return { urls: [] };
  const metadata = report["Metadata"];
  const repoUrl = text(isRecord(metadata) && metadata["RepoURL"]);
  const name = text(report["ArtifactName"]);
  if (
    hasHttpUserinfo(repoUrl, true) ||
    hasHttpUserinfo(name, report["ArtifactType"] !== "filesystem")
  )
    throw new Error(unsafeRepositoryUrl);
  const repository = networkRepository(repoUrl);
  let artifact = name && urlScheme.test(name) ? networkRepository(name) : null;
  if (report["SchemaVersion"] !== 2) return { urls: [] };
  // A filesystem display label is validated but never identifies the repository.
  if (report["ArtifactType"] === "filesystem")
    return { urls: repository ? [repository] : [] };
  // Trivy accepts scheme-less HTTPS targets and relative checkout paths.
  // A scheme-less name identifies a remote only when Git metadata corroborates it.
  const target =
    artifact ??
    (name && /^[^./:\\][^/:\\]*\//u.test(name) ? `https://${name}` : null);
  if (
    target &&
    repository &&
    report["ArtifactType"] === "repository" &&
    (target === repository || escapedHttpTarget(target) === repository)
  )
    artifact = repository;
  // A checkout-supplied label cannot restore an omitted SSH user. Keep any
  // other difference visible when validating the report's repository claims.
  if (
    repository &&
    trivyRemoteOmitsSshUser(repository) &&
    artifact?.replace(/^([^:]+:\/\/)[^/@]+@/u, "$1") === repository
  )
    return { urls: [repository] };
  return {
    urls: [repository, artifact].filter((url) => url !== null),
    uncorroboratedTarget: repository ? null : artifact,
  };
}

function matchingTrivyRemotes(
  [repository, artifact]: readonly string[],
  githubUrl?: string,
): boolean {
  return (
    !!repository &&
    !!artifact &&
    trivyRemoteKey(repository, githubUrl) ===
      trivyRemoteKey(artifact, githubUrl)
  );
}

/** Compare the report's claims using the authenticated host when available. */
export function trivyRepositoryUrl(
  report: unknown,
  cloudRepositoryUrl?: string,
): string | null {
  const { urls } = trivyReportRemotes(report);
  if (urls.length > 1 && !matchingTrivyRemotes(urls, cloudRepositoryUrl))
    throw new Error("Trivy source URLs identify different repositories.");
  const remote = urls[0];
  return remote && cloudRepositoryUrl
    ? (comparableGitHubRemote(remote, cloudRepositoryUrl) ?? remote)
    : (remote ?? null);
}

function repositoryPath(value: unknown, directory = false): string | null {
  const raw = text(value);
  if (!raw || !relativePath(raw)) return null;
  // Check the emitted spelling across platforms while retaining literal POSIX backslashes.
  const path = posix.normalize(raw);
  const portable = posix.normalize(path.replaceAll("\\", "/"));
  const firstComponent = portable.split("/", 1)[0]!;
  const at = firstComponent.indexOf("@", 1);
  const scpStyle = at !== -1 && firstComponent.indexOf(":", at + 2) !== -1;
  return relativePath(portable) &&
    (directory || (portable !== "." && !portable.endsWith("/"))) &&
    !scpStyle &&
    !/^[a-z][a-z\d+.-]*:\//iu.test(portable)
    ? path
    : null;
}

const aggregateTargets = new Map([
  ["python-pkg", "Python"],
  ["conda-pkg", "Conda"],
  ["gemspec", "Ruby"],
  ["node-pkg", "Node.js"],
  ["jar", "Java"],
  ["kubernetes", "Kubernetes"],
]);
const nonManifestTypes = new Set([
  "gobinary",
  "rustbinary",
  "jar",
  "javascript",
]);

function resolveScanRoot(
  scanRoot: string | undefined,
  remoteRepository: boolean,
): string {
  if (scanRoot === undefined) {
    if (remoteRepository) return ".";
    throw new Error(
      "Specify --trivy-scan-root relative to the repository; use . for a whole-checkout scan.",
    );
  }
  const root = repositoryPath(scanRoot.split(sep).join("/"), true)?.replace(
    /\/$/u,
    "",
  );
  if (!root)
    throw new Error(
      "--trivy-scan-root must be a repository-relative directory without traversal.",
    );
  if (remoteRepository && root !== ".")
    throw new Error(
      "A remote Trivy repository scan starts at the checkout root; --trivy-scan-root must be .",
    );
  return root;
}

function scopedPath(root: string, value: unknown): string | null {
  const path = repositoryPath(value);
  return path === null ? null : posix.join(root, path);
}

function pick(source: NativeRecord, fields: string[]): NativeRecord {
  return Object.fromEntries(
    fields
      .filter((field) => Object.hasOwn(source, field))
      .map((field) => [field, source[field]]),
  );
}

function packageKeys(row: NativeRecord, inventory: boolean) {
  const path = row[inventory ? "FilePath" : "PkgPath"];
  const identifier = row[inventory ? "Identifier" : "PkgIdentifier"];
  const name = row[inventory ? "Name" : "PkgName"];
  const version = row[inventory ? "Version" : "InstalledVersion"];
  const file = repositoryPath(path) ?? text(path);
  const key = (kind: string, value: unknown) =>
    text(value) && JSON.stringify([kind, value, file]);
  const native = isRecord(identifier) ? identifier : {};
  return {
    id: key("id", row[inventory ? "ID" : "PkgID"]),
    uid: key("uid", native["UID"]),
    purl: key("purl", native["PURL"]),
    bomRef: key("bomRef", native["BOMRef"]),
    nameVersion:
      text(name) &&
      text(version) &&
      JSON.stringify(["name-version", name, version, file]),
  };
}

type PackageIndex = Map<
  string,
  { pkg: NativeRecord; keys: ReturnType<typeof packageKeys> } | null
>;

function indexPackages(packages: unknown): PackageIndex {
  const index: PackageIndex = new Map();
  for (const value of array(packages ?? [], "Trivy Packages")) {
    const pkg = record(value, "Trivy package");
    const keys = packageKeys(pkg, true);
    const match = { pkg, keys };
    for (const key of Object.values(keys))
      if (key) index.set(key, index.has(key) ? null : match);
  }
  return index;
}

function matchingPackage(vulnerability: NativeRecord, index: PackageIndex) {
  const keys = packageKeys(vulnerability, false);
  const supplied = (["uid", "id", "purl", "bomRef"] as const).filter(
    (field) => keys[field],
  );
  for (const field of supplied.length ? supplied : (["nameVersion"] as const)) {
    const key = keys[field];
    const match = key && index.get(key);
    if (
      match &&
      agreesWhenPresent(vulnerability["PkgName"], match.pkg["Name"]) &&
      agreesWhenPresent(
        vulnerability["InstalledVersion"],
        match.pkg["Version"],
      ) &&
      supplied.every((id) => !match.keys[id] || keys[id] === match.keys[id])
    )
      return match.pkg;
  }
  return null;
}

function agreesWhenPresent(detected: unknown, inventoried: unknown): boolean {
  return !text(detected) || !text(inventoried) || detected === inventoried;
}

interface Entry {
  result: { Target?: string; Type: string; Class: string };
  packages: PackageIndex;
  value: unknown;
}

function occurrence(entry: Entry | string, root: string) {
  if (typeof entry === "string") throw new Error(entry);
  const vulnerability = record(entry.value, "Trivy vulnerability");
  const { Target, Type } = entry.result;
  const advisory = requiredText(
    vulnerability["VulnerabilityID"],
    "Trivy VulnerabilityID",
  );
  const name = requiredText(vulnerability["PkgName"], "Trivy PkgName");
  const pkgPath = text(vulnerability["PkgPath"]);
  const targetPath =
    aggregateTargets.get(Type) === Target ? null : scopedPath(root, Target);
  const packagePath = scopedPath(root, vulnerability["PkgPath"]);
  const manifest = targetPath ?? text(Target);
  const concretePath = packagePath ?? pkgPath;
  return {
    ...entry,
    vulnerability,
    advisory,
    name,
    pkgPath,
    targetPath,
    packagePath,
    id: stableId("trivy", [
      Type,
      manifest,
      advisory,
      name,
      concretePath === manifest ? null : concretePath,
      ...(!targetPath && !packagePath && root !== "." ? [root] : []),
    ]),
  };
}

// Preserve original positions across JSON and stored imports. Keeping them in
// report metadata lets a reordered import reuse the exact same evidence.
export function trivySourcePositions(
  input: Pick<ExternalFindings, "read" | "report" | "excluded">,
  selectedIds: string[],
) {
  const ids = input.report?.["trivySourceIds"];
  if (ids === undefined) return;
  if (!Array.isArray(ids) || ids.length !== input.read)
    throw new Error("Expected one Trivy source ID per input row.");
  const skipped = new Set(input.excluded.map(({ position }) => position));
  const positions = new Map<string, number[]>();
  for (const [index, id] of ids.entries()) {
    if (skipped.has(index + 1)) continue;
    if (typeof id !== "string") throw new Error("Invalid Trivy source ID.");
    const rows = positions.get(id) ?? [];
    rows.push(index + 1);
    positions.set(id, rows);
  }
  if (selectedIds.some((id) => !positions.has(id)))
    throw new Error(
      "Missing Trivy source positions for the selected findings.",
    );
  return positions;
}

interface PackageProjection {
  native: NativeRecord;
  digest?: string;
  locations: Map<string, Locations>;
}

interface VersionGroup {
  rows: Map<string, ExternalFindingEvidence>;
  positions: number[];
  nativeBytes: number;
  error?: unknown;
}

const severityOrder: string[] = [...REPORTABLE_SEVERITIES, "unknown"];

function nativeMatch(row: ExternalFindingEvidence) {
  return pick(row.source_data!, ["result", "vulnerability", "package"]);
}

function retainMatch(
  group: VersionGroup,
  evidence: ExternalFindingEvidence,
  pkg: PackageProjection | undefined,
  target: ExternalImportTarget,
) {
  // Invalid rows always get their own exclusion, even after the group overflowed.
  validateExternalEvidence(evidence, "local");
  if (group.error) return;
  // Rank by severity, then content. Keep the shared inventory out of the sort keys.
  if (pkg) pkg.digest ??= canonicalDigest(pkg.native);
  const rank = canonicalJson([
    severityOrder.indexOf(evidence.severity),
    evidence.packages,
    pkg?.digest,
    evidence.source_data!["result"],
    evidence.source_data!["vulnerability"],
  ]);
  if (group.rows.has(rank)) return;
  // Every distinct native match survives location truncation. Once those bytes
  // alone exceed the Cloud limit we only need the remaining input positions.
  if (target === "cloud") {
    try {
      group.nativeBytes = validateExternalEvidenceJson(
        nativeMatch(evidence),
        target,
        group.nativeBytes,
      );
    } catch (error) {
      group.error = error;
      group.rows.clear();
      return;
    }
  }
  group.rows.set(rank, evidence);
}

function groupVersions(
  entries: (Entry | string)[],
  root: string,
  project: (
    row: ReturnType<typeof occurrence>,
    group: VersionGroup,
    inventory: Map<NativeRecord, PackageProjection>,
  ) => void,
  target: ExternalImportTarget,
  report: NativeRecord,
): ExternalFindings {
  const output: ExternalFindings = {
    read: entries.length,
    findings: [],
    excluded: [],
  };
  const groups = new Map<string, VersionGroup>();
  // A result's advisories all read the same inventory. Keep one projection
  // per package here so rejected groups retain only their input positions.
  const inventory = new Map<NativeRecord, PackageProjection>();
  const projected = new Set<string>();
  let result: Entry["result"] | undefined;
  for (const [index, entry] of entries.entries()) {
    let id: string | null = null;
    try {
      const row = occurrence(entry, root);
      id = row.id;
      if (result !== row.result) {
        result = row.result;
        inventory.clear();
        projected.clear();
      }
      const group: VersionGroup = groups.get(id) ?? {
        rows: new Map(),
        positions: [],
        nativeBytes: 0,
      };
      // Validate before comparing JSON so malformed values such as Infinity
      // cannot masquerade as a previously accepted null.
      const native = structuredClone(row.vulnerability);
      validateExternalEvidenceJson(native, "local");
      const key = canonicalDigest(native);
      if (!projected.has(key)) {
        project({ ...row, vulnerability: native }, group, inventory);
        projected.add(key);
        groups.set(id, group);
      }
      group.positions.push(index + 1);
    } catch (error) {
      output.excluded.push({
        position: index + 1,
        source_finding_id: id,
        reason: exclusionReason(error),
      });
    }
  }
  inventory.clear();
  const trivySourceIds = Array<string | null>(entries.length).fill(null);
  for (const [id, { rows, positions, error }] of groups) {
    try {
      if (error) throw error;
      const ordered = [...rows.keys()].sort().map((key) => rows.get(key)!);
      rows.clear();
      const evidence =
        ordered.length === 1
          ? ordered[0]!
          : combineVersions(
              ordered,
              target === "cloud" ? cloudLocationLimit : Infinity,
            );
      if (target === "cloud" || ordered.length > 1)
        validateExternalEvidence(evidence, target);
      // Give callers independently editable findings after checking limits.
      output.findings.push({
        source_finding_id: id,
        evidence: structuredClone(evidence),
      });
      for (const position of positions) trivySourceIds[position - 1] = id;
    } catch (error) {
      const reason = exclusionReason(error);
      for (const position of positions)
        output.excluded.push({ position, source_finding_id: id, reason });
    }
  }
  output.excluded.sort((left, right) => left.position - right.position);
  if (!output.findings.length) output.report = report;
  else if (output.findings.length + output.excluded.length < output.read) {
    output.report = { ...report, trivySourceIds };
  }
  return output;
}

function distinct<T>(values: T[]): T[] {
  return [
    ...new Map(values.map((value) => [canonicalJson(value), value])).values(),
  ];
}

// One lockfile can contain several affected versions of a package. Upgrades
// update one occurrence, so its versions share a finding and keep their evidence.
function combineVersions(
  ordered: ExternalFindingEvidence[],
  locationLimit: number,
): ExternalFindingEvidence {
  const first = ordered[0]!;
  const locations = new Set(ordered.map((row) => row.locations ?? []));
  return {
    ...first,
    advisory_ids: distinct(ordered.flatMap((row) => row.advisory_ids ?? [])),
    packages: distinct(ordered.flatMap((row) => row.packages ?? [])),
    locations: distinct([...locations].flat()).slice(0, locationLimit),
    source_data: {
      ...first.source_data,
      additional_matches: ordered.slice(1).map(nativeMatch),
    },
  };
}

/**
 * Normalize dependency vulnerabilities from a Trivy schema-v2 report. Supply
 * the checkout-relative scan root unless the report's remote target and Git
 * metadata establish a whole-checkout scan. Package ecosystems come from the
 * PURL type when present, or from the analyzer otherwise.
 */
export function normalizeTrivyFindings(
  input: unknown,
  target: ExternalImportTarget = "cloud",
  scanRoot?: string,
): ExternalFindings {
  const locationLimit = target === "cloud" ? cloudLocationLimit : Infinity;
  const document = record(input, "Trivy report");
  if (document["SchemaVersion"] !== 2)
    throw new Error(
      "Expected a native Trivy JSON report with SchemaVersion 2.",
    );
  if (
    document["ArtifactType"] !== "repository" &&
    document["ArtifactType"] !== "filesystem"
  )
    throw new Error(
      "Only Trivy repository and filesystem reports are supported.",
    );
  const metadata = record(document["Metadata"] ?? {}, "Trivy Metadata");
  const { urls } = trivyReportRemotes(document);
  const report = {
    ...pick(document, trivyHeaderFields),
    ...(isRecord(document["Trivy"])
      ? { Trivy: pick(document["Trivy"], ["Version"]) }
      : {}),
    ...(typeof document["ArtifactName"] === "string"
      ? { ArtifactName: document["ArtifactName"] }
      : {}),
    Metadata: pick(metadata, ["RepoURL", "Branch", "Commit"]),
  };
  // A scan root requires corroboration. Explicit-root readers can inspect a report
  // whose declarations still have to agree with the destination at import.
  const root = resolveScanRoot(scanRoot, matchingTrivyRemotes(urls));

  const entries: (Entry | string)[] = [];
  for (const group of array(document["Results"] ?? [], "Trivy Results")) {
    const result = record(group, "Trivy result");
    if (result["Class"] !== "lang-pkgs") {
      entries.push(
        `Unsupported Trivy result class: ${text(result["Class"]) ?? "(missing)"}. Only lang-pkgs vulnerabilities are imported.`,
      );
      continue;
    }
    for (const field of [
      "Misconfigurations",
      "Secrets",
      "Licenses",
      "CryptoAssets",
      "CustomResources",
      "ExperimentalModifiedFindings",
    ])
      if (array(result[field] ?? [], `Trivy ${field}`).length)
        entries.push(`Unsupported Trivy ${field} in lang-pkgs result.`);

    const vulnerabilities = array(
      result["Vulnerabilities"] ?? [],
      "Trivy Vulnerabilities",
    );
    if (!vulnerabilities.length) continue;
    const reportedTarget = result["Target"];
    if (reportedTarget != null && typeof reportedTarget !== "string")
      throw new Error("Trivy result Target must be text.");
    const context = {
      ...(reportedTarget == null ? {} : { Target: reportedTarget }),
      Type: requiredText(result["Type"], "Trivy result Type"),
      Class: result["Class"],
    };
    const packages = indexPackages(result["Packages"]);
    for (const value of vulnerabilities)
      entries.push({ result: context, packages, value });
  }

  return groupVersions(
    entries,
    root,
    (row, group, inventory) => {
      const { result, packages, vulnerability, advisory, name, targetPath } =
        row;
      const identifier = vulnerability["PkgIdentifier"];
      const purl = isRecord(identifier) ? text(identifier["PURL"]) : null;
      const ecosystem =
        purl?.match(/^pkg:([a-z][a-z\d.+-]*)\//iu)?.[1]?.toLowerCase() ??
        result.Type;
      const pkg = matchingPackage(vulnerability, packages);
      const manifest = nonManifestTypes.has(result.Type) ? null : targetPath;
      // Trivy uses the same spelling for archive members and files in exploded archives.
      let declaration = row.pkgPath ? row.packagePath : manifest;
      if (
        result.Type === "jar" &&
        row.pkgPath !== null &&
        javaArchiveAncestor.test(row.pkgPath) &&
        /\.(?:jar|ear|war)$/u.test(row.pkgPath)
      )
        declaration = null;
      let cached = pkg ? inventory.get(pkg) : undefined;
      // Archive paths can match the same inventory entry but omit a declaration.
      const paths = JSON.stringify([targetPath, declaration]);
      const shared = cached?.locations.get(paths);
      const locations = shared ?? [];
      if (!shared && targetPath && targetPath !== declaration)
        locations.push({ path: targetPath, line: null });
      if (!shared && declaration) {
        // The scan target already consumes a slot when it differs from this declaration.
        const lineLimit = locationLimit - locations.length;
        const lines = new Set<number>();
        for (const range of array(
          pkg?.["Locations"] ?? [],
          "Trivy package Locations",
        )) {
          const start = locationLine(isRecord(range) && range["StartLine"]);
          if (start !== null && lines.size < lineLimit) lines.add(start);
        }
        if (!lines.size) locations.push({ path: declaration, line: null });
        for (const line of lines) locations.push({ path: declaration, line });
      }
      if (pkg && !cached) {
        const native = structuredClone(
          pick(pkg, [
            "ID",
            "Name",
            "Version",
            "Identifier",
            "FilePath",
            "Relationship",
            "Locations",
          ]),
        );
        cached = { native, locations: new Map() };
        inventory.set(pkg, cached);
      }
      if (!shared) cached?.locations.set(paths, locations);
      const evidence: ExternalFindingEvidence = {
        title: text(vulnerability["Title"]) ?? `${advisory} in ${name}`,
        severity: reportableScannerSeverity(vulnerability["Severity"]),
        description: text(vulnerability["Description"]),
        url: scannerPrimaryUrl(vulnerability["PrimaryURL"], "Trivy"),
        advisory_ids: [
          ...new Set([advisory, ...strings(vulnerability["VendorIDs"])]),
        ],
        packages: [
          {
            name,
            ecosystem,
            manifest_path: manifest,
            installed_version: text(vulnerability["InstalledVersion"]),
            fixed_versions:
              text(vulnerability["FixedVersion"])
                ?.split(",")
                .map((version) => version.trim())
                .filter(Boolean) ?? [],
          },
        ],
        locations,
        branch: text(metadata["Branch"]),
        source_scan_id: text(document["ReportID"]),
        source_data: {
          scanRoot: root,
          report,
          result: { ...result },
          vulnerability,
          ...(cached && { package: cached.native }),
        },
      };
      retainMatch(group, evidence, cached, target);
    },
    target,
    report,
  );
}

/** Read a saved Trivy JSON or gzip report and normalize its dependency findings. */
export const readTrivyFindings = scannerJsonReader(normalizeTrivyFindings);
