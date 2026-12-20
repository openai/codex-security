import {
  normalizedScanRelativePath,
  portableRelativePath,
} from "./contract-values.js";
import type { FindingLocation } from "./models.js";
import { position } from "./native-json-findings.js";
import { asRecord } from "./record.js";
import {
  directSarifArtifactPath,
  physicalSarifLocation,
  record,
  strings,
  text,
} from "./scanner-import.js";

type Fields = Record<string, unknown>;
export interface SourceSite {
  path: string;
  startLine?: number;
  endLine?: number;
}
export type SarifLeadContext = {
  sites?: SourceSite[];
  aliasGroups?: string[][];
  citedRules?: string[];
  /** A Codex finding's rule names a vulnerability family. Only its leads identify advisories. */
  findingLeadId?: string | null;
};

// A reference to the whole finding doesn't select one of its attack paths.
function sharedLeadId(rows: (Fields | undefined)[]) {
  const ids = new Set(
    rows.map((row) => {
      const cves = row?.["cveIds"];
      const labels = Array.isArray(cves) ? cves : [row?.["ruleId"]];
      return labels.length === 1 ? text(labels[0])?.toUpperCase() : null;
    }),
  );
  return ids.size === 1 ? ([...ids][0] ?? null) : null;
}

function localPath({ uri, uriBaseId }: Fields, semgrepRun?: Fields) {
  if (uriBaseId === undefined && typeof uri === "string" && /[?#]/u.test(uri))
    return;
  const path = directSarifArtifactPath({ uri, uriBaseId }, semgrepRun);
  return path && portableRelativePath(path, "SARIF location");
}

function sourcePath(ref: Fields, run: Fields, semgrepRun?: Fields) {
  const { index = -1 } = ref;
  if (index === -1) return localPath(ref, semgrepRun);
  if (typeof index !== "number" || !Array.isArray(run["artifacts"])) return;
  const artifact = asRecord(run["artifacts"][index]);
  const location = asRecord(artifact?.["location"]);
  if (!location || (artifact?.["parentIndex"] ?? -1) !== -1) return;
  const target = location["index"] ?? -1;
  if (target !== -1 && target !== index) return;
  const path = localPath(location, semgrepRun);
  if ("uriBaseId" in ref && ref["uriBaseId"] !== location["uriBaseId"]) return;
  if ("uri" in ref && localPath(ref, semgrepRun) !== path) return;
  return path;
}

function sourceSite(
  location: unknown,
  run: Fields,
  semgrepRun?: Fields,
): SourceSite[] {
  try {
    const { artifact, physical } = physicalSarifLocation(location, "Location");
    const path = sourcePath(artifact, run, semgrepRun);
    if (!path) return [];
    const { startLine: first, endLine: last = first } = record(
      physical["region"] ?? {},
      "SARIF region",
    );
    if (last === undefined) return [{ path }];
    const startLine = position(first, "Start line");
    const endLine = position(last, "End line");
    return startLine <= endLine ? [{ path, startLine, endLine }] : [];
  } catch {
    // Keep unresolved locations in the staged SARIF for the investigator.
    return [];
  }
}

export function sarifLeadContext(
  result: Fields,
  run: Fields,
  tool: string,
  descriptor?: Fields,
): SarifLeadContext {
  const { leads, advisories } = asRecord(result["properties"]) ?? {};
  if (/^osv(?:-scanner)?$/iu.test(tool)) {
    // OSV locations describe the package inventory.
    const aliasGroups = [];
    // OSV-Scanner writes the advisory's aliases to the rule's deprecatedIds.
    const id = text(descriptor?.["id"]);
    const aliases = strings(descriptor?.["deprecatedIds"]);
    if (id && aliases.length) aliasGroups.push([id, ...aliases]);
    for (const advisory of Array.isArray(advisories) ? advisories : []) {
      const row = asRecord(advisory);
      const id = text(row?.["id"]);
      if (id) aliasGroups.push([id, ...strings(row?.["aliases"])]);
    }
    return { aliasGroups };
  }

  const semgrepRun = /^(?:semgrep|opengrep)(?: oss| pro)?$/iu.test(tool)
    ? run
    : undefined;
  const locations = result["locations"];
  const sites = Array.isArray(locations)
    ? locations.flatMap((location) => sourceSite(location, run, semgrepRun))
    : [];
  const context = sites.length ? { sites } : {};
  if (tool !== "Codex Security") return context;
  // Older finding exports stored the scan ID in automationDetails but
  // already declared the Codex Security schema version.
  const properties = asRecord(run["properties"]);
  const isExport =
    text(properties?.["codexSecurityScanId"]) !== null ||
    text(properties?.["codexSecuritySchemaVersion"]) !== null;
  if (!isExport && !Array.isArray(leads)) return context;
  const rows = Array.isArray(leads) ? leads.map(asRecord) : [];
  const ids = rows.flatMap((row) =>
    strings(row?.["cveIds"]).concat(strings(row?.["advisoryIds"])),
  );
  // Flat ID lists can include independent issues. Only explicit groups
  // establish that two other results are aliases of one another.
  const aliasGroups = Array.from(new Set(ids), (id) => [id]);
  for (const row of rows) {
    const groups = row?.["advisoryAliasGroups"];
    if (!Array.isArray(groups)) continue;
    const cited = new Set(strings(row?.["advisoryIds"]));
    for (const group of groups) {
      const members = strings(group);
      if (members.every((id) => cited.has(id))) aliasGroups.push(members);
    }
  }
  return {
    ...context,
    ...(isExport && { findingLeadId: sharedLeadId(rows) }),
    // Older citations may identify an advisory only by its rule.
    citedRules: strings(
      rows
        .filter((row) => !isExport || !Array.isArray(row?.["advisoryIds"]))
        .map((row) => row?.["ruleId"]),
    ),
    aliasGroups,
  };
}

function overlaps(site: SourceSite, row: FindingLocation) {
  if (site.path !== normalizedScanRelativePath(row.path)) return false;
  if (site.startLine === undefined) return true;
  return (
    site.startLine <= (row.endLine ?? row.startLine) &&
    row.startLine <= (site.endLine ?? site.startLine)
  );
}

export function checkLeadEvidence(
  sites: readonly SourceSite[] = [],
  codeEvidence: readonly FindingLocation[] = [],
) {
  const [first] = sites;
  if (
    !first ||
    sites.some((site) => codeEvidence.some((row) => overlaps(site, row)))
  )
    return;
  const example = first.startLine
    ? `${first.path}:${first.startLine}`
    : first.path;
  throw new Error(
    `Include codeEvidence at a source location of the cited SARIF result, such as ${example}.`,
  );
}
