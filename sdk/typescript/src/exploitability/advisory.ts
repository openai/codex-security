import { nonempty as text } from "./schemas.js";
import semverSatisfies from "semver/functions/satisfies.js";
import semverValidRange from "semver/ranges/valid.js";
import semverCompare from "semver/functions/compare.js";
import semverValid from "semver/functions/valid.js";
import { z } from "zod";
import {
  cveIdSchema,
  matchesPackage,
  type DependencyPackage,
} from "./package.js";
import {
  comparePythonVersions,
  pythonRangeMatches,
  pythonVersionMatches,
} from "./python-version.js";
import { dependencyRecordHash } from "./attempt-store.js";
import { evidenceJsonValue } from "./evidence.js";
import { CodexSecurityError, errorMessage } from "../errors.js";

const goImports = z.object({
  imports: z.array(
    z.object({
      path: z.string(),
      symbols: z.array(z.string()).optional(),
      goos: z.array(z.string()).optional(),
      goarch: z.array(z.string()).optional(),
    }),
  ),
});

const rustAffects = z.object({
  affects: z.object({
    functions: z.array(z.string()).optional(),
    arch: z.array(z.string()).optional(),
    os: z.array(z.string()).optional(),
  }),
});

// Keep OSV's ordered events and explicit versions. A single package may have
// several affected intervals, and a GIT range may have no package coordinates.
const affected = z.object({
  package: z.object({ ecosystem: z.string(), name: z.string() }).optional(),
  ranges: z
    .array(
      z.object({
        type: z.string(),
        repo: z.string().optional(),
        events: z.array(
          z.union([
            z.object({ introduced: z.string() }),
            z.object({ fixed: z.string() }),
            z.object({ last_affected: z.string() }),
            z.object({ limit: z.string() }),
          ]),
        ),
      }),
    )
    .optional(),
  versions: z.array(z.string()).optional(),
});
const osvAffected = affected
  .extend({ ecosystem_specific: z.unknown().optional() })
  .transform(({ ecosystem_specific, ...entry }) => {
    const schema =
      entry.package?.ecosystem === "crates.io"
        ? rustAffects
        : entry.package?.ecosystem === "Go"
          ? goImports
          : undefined;
    const metadata = schema?.safeParse(ecosystem_specific);
    if (metadata?.success)
      return { ...entry, ecosystem_specific: metadata.data };
    return entry;
  });

const advisoryReference = z.object({ type: z.string(), url: z.string() });
const githubVulnerability = z.object({
  package: z.object({ ecosystem: z.string(), name: z.string().nullable() }),
  vulnerable_version_range: z.string().nullish(),
  patched_versions: z.string().nullish(),
  first_patched_version: z.string().nullish(),
  vulnerable_functions: z.array(z.string()).nullish(),
});
const githubAdvisory = z.object({
  ghsa_id: z.string(),
  cve_id: z.string().nullish(),
  html_url: z.string(),
  summary: z.string(),
  description: z.string(),
  type: z.string().optional(),
  state: z.string().optional(),
  withdrawn_at: z.string().nullish(),
  identifiers: z.array(
    z.object({ type: z.string(), value: z.string().nullable() }),
  ),
  references: z.array(z.string()).default([]),
  vulnerabilities: z.array(githubVulnerability).default([]),
});
const advisoryLookupError = z.object({ url: z.string(), message: z.string() });

const osvRecord = z.object({
  id: z.string(),
  aliases: z
    .array(z.string())
    .nullish()
    .transform((ids) => ids ?? []),
  withdrawn: z.string().optional(),
  modified: z.string().optional(),
  summary: z.string().optional(),
  details: z.string().optional(),
  references: z
    .array(advisoryReference)
    .nullish()
    .transform((references) => references ?? []),
  affected: z
    .array(osvAffected)
    .nullish()
    .transform((entries) => entries ?? []),
});

// A publisher can override advisory severity for a particular affected package.
const publisher = z.object({
  database_specific: z
    .object({ severity: z.string() })
    .nullish()
    .catch(undefined),
});
export const osvLeadRecord = osvRecord.extend({
  ...publisher.shape,
  affected: z.array(osvAffected.and(publisher)).nullish(),
});

type OsvRecord = z.infer<typeof osvRecord>;
type Fetcher = (url: string, init: RequestInit) => Promise<Response>;
const advisoryFields = {
  aliases: z.array(z.string()).optional(),
  url: z.string(),
  references: z.array(advisoryReference).optional(),
  source: advisoryReference.optional(),
  type: z.string().optional(),
  summary: z.string().optional(),
  body: z.string().optional(),
  vulnerabilities: z.array(githubVulnerability).optional(),
  lookupErrors: z.array(advisoryLookupError).optional(),
  affected: z.array(
    affected.extend({
      ecosystem_specific: z.union([goImports, rustAffects]).optional(),
    }),
  ),
};

// The normalized records from OSV and GitHub can be replayed offline.
const advisoryRecord = z.strictObject({
  id: z.string().min(1),
  ...advisoryFields,
  modified: z.string().optional(),
});
type Advisory = z.infer<typeof advisoryRecord>;

export interface PackageAdvisory {
  id: string;
  advisories: FrozenDependencyAdvisory[];
}

export const advisoryTriggerInstructions = [
  "Describe what an attacker must control, how the affected operation must be used, and which downstream behavior is required for impact. Include only necessary conditions grounded in the vulnerability evidence. Make each condition concise and independently checkable.",
  "For a given affected operation, combine alternative ways to meet the same requirement into one condition joined by OR. Treat example payloads, optional configurations, and example impacts as illustrations unless the evidence establishes a requirement.",
] as const;

export const frozenDependencyAdvisorySchema = advisoryRecord;
export type FrozenDependencyAdvisory = Advisory;

export function affectedSymbols(entry: Advisory["affected"][number]): string[] {
  const specific = entry.ecosystem_specific;
  if (!specific) return [];
  return "imports" in specific
    ? specific.imports.flatMap((mod) => mod.symbols ?? [])
    : (specific.affects.functions ?? []);
}

function projectAdvisory(record: OsvRecord): Advisory {
  return {
    id: record.id,
    ...(record.aliases.length && { aliases: record.aliases }),
    url: `https://osv.dev/vulnerability/${encodeURIComponent(record.id)}`,
    ...(record.references.length && { references: record.references }),
    ...(record.summary && { summary: record.summary }),
    ...(record.details && { body: record.details }),
    ...(record.modified && { modified: record.modified }),
    affected: record.affected,
  };
}

async function requestOsv(
  url: string,
  subject: string,
  signal: AbortSignal | undefined,
  fetcher: Fetcher,
  init?: RequestInit,
) {
  signal?.throwIfAborted();
  try {
    return await fetcher(url, { ...init, redirect: "error", signal });
  } catch (error) {
    signal?.throwIfAborted();
    throw new CodexSecurityError(
      `OSV lookup failed for ${subject}: ${errorMessage(error)}`,
      { cause: error },
    );
  }
}

// GetVulnById returns gRPC NOT_FOUND with space-separated IDs when only an
// alias exists. Confirm the CVE on the fetched records before using them.
const aliasHint = "Vulnerability not found, but the following aliases were: ";
const ghsaPattern = /^GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}$/iu;

function repositoryAdvisory(url: string) {
  const match =
    /^https:\/\/github\.com\/([\w-]+)\/([\w.-]+)\/security\/advisories\/(GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4})\/?(?:[?#].*)?$/iu.exec(
      url,
    );
  if (!match || match[2] === "." || match[2] === "..") return;
  const [, owner, repository, id] = match;
  return {
    id: id!,
    url: `https://api.github.com/repos/${encodeURIComponent(owner!)}/${encodeURIComponent(repository!)}/security-advisories/${encodeURIComponent(id!)}`,
  };
}

function lookupSignal(signal?: AbortSignal) {
  signal?.throwIfAborted();
  const timeout = AbortSignal.timeout(15_000);
  return signal ? AbortSignal.any([signal, timeout]) : timeout;
}

async function lookupGithubAdvisories(
  requestedId: string,
  cve: string,
  advisories: Advisory[],
  signal: AbortSignal | undefined,
  fetcher: Fetcher,
) {
  const byCve = requestedId === cve;
  const primary = advisories
    .flatMap(({ references }) => references ?? [])
    .map(({ url }) => repositoryAdvisory(url))
    .find((reference) => reference?.id === requestedId);
  const url =
    primary?.url ??
    (byCve
      ? `https://api.github.com/advisories?cve_id=${encodeURIComponent(cve)}`
      : `https://api.github.com/advisories/${encodeURIComponent(requestedId)}`);
  try {
    const response = await fetcher(url, {
      redirect: "error",
      credentials: "omit",
      signal: lookupSignal(signal),
      headers: { Accept: "application/vnd.github+json" },
    });
    if (!response.ok)
      throw new Error(
        `GitHub returned HTTP ${response.status}: ${await response.text()}`,
      );
    const json = await response.json();
    const records = z.array(githubAdvisory).parse(byCve ? json : [json]);
    const matches: Advisory[] = [];
    for (const record of records) {
      const id = record.ghsa_id;
      if (
        !ghsaPattern.test(id) ||
        (!byCve && id !== requestedId) ||
        !(
          record.cve_id === cve ||
          record.identifiers.some(
            ({ type, value }) => type === "CVE" && value === cve,
          )
        ) ||
        record.withdrawn_at ||
        (record.state !== undefined && record.state !== "published")
      )
        continue;
      const aliases = new Set([cve]);
      for (const { value } of record.identifiers)
        if (value && value !== id) aliases.add(value);
      const result: Advisory = {
        id,
        aliases: [...aliases],
        url: record.html_url,
        source: {
          type: primary
            ? "github_repository_advisory"
            : "github_global_advisory",
          url,
        },
        ...(record.type && { type: record.type }),
        ...(record.summary && { summary: record.summary }),
        body: record.description,
        affected: [],
        vulnerabilities: record.vulnerabilities,
        references: [
          { type: "ADVISORY", url: record.html_url },
          ...record.references.map((url) => ({ type: "WEB", url })),
        ],
      };
      matches.push(result);
    }
    if (!matches.length)
      throw new Error("GitHub returned no matching active public advisory.");
    return { matches };
  } catch (error) {
    signal?.throwIfAborted();
    return { error: { url, message: errorMessage(error) } };
  }
}

export async function lookupDependencyAdvisory(
  input: string,
  signal?: AbortSignal,
  fetcher: Fetcher = fetch,
) {
  const cve = input.trim().toUpperCase();
  if (!cveIdSchema.safeParse(cve).success)
    throw new CodexSecurityError(
      "Expected a CVE ID, for example CVE-2023-4863.",
    );

  const advisories: Advisory[] = [];
  const lookupErrors: z.infer<typeof advisoryLookupError>[] = [];
  const githubIds = new Set<string>();
  const ids = new Set([cve]);
  for (const id of ids) {
    const key = encodeURIComponent(id);
    if (!key || key === "." || key === "..") continue;
    const url = `https://api.osv.dev/v1/vulns/${key}`;
    try {
      const response = await requestOsv(url, id, lookupSignal(signal), fetcher);
      if (response.status === 404) {
        if (id === cve) {
          const missing = await response.json();
          if (
            missing?.code === 5 &&
            typeof missing.message === "string" &&
            missing.message.startsWith(aliasHint)
          ) {
            const aliases = missing.message
              .slice(aliasHint.length)
              .split(/\s+/u);
            for (const alias of aliases) ids.add(alias);
          }
        } else if (ghsaPattern.test(id)) {
          githubIds.add(id);
        }
        continue;
      }
      if (!response.ok)
        throw new CodexSecurityError(
          `OSV returned HTTP ${response.status} for ${id}.`,
        );

      const record = osvRecord.parse(await response.json());
      if (record.id !== id) continue;
      if (id === cve) {
        for (const alias of record.aliases) ids.add(alias);
        for (const { url } of record.references) {
          const primary = repositoryAdvisory(url);
          if (primary) ids.add(primary.id);
        }
      }
      if (record.withdrawn || (id !== cve && !record.aliases.includes(cve)))
        continue;

      advisories.push(projectAdvisory(record));
    } catch (error) {
      signal?.throwIfAborted();
      lookupErrors.push({ url, message: errorMessage(error) });
      break;
    }
  }
  // GitHub can resolve the CVE directly even when OSV is unreachable.
  if (!advisories.length || lookupErrors.length) githubIds.add(cve);
  for (const id of githubIds) {
    const result = await lookupGithubAdvisories(
      id,
      cve,
      advisories,
      signal,
      fetcher,
    );
    if (result.error) lookupErrors.push(result.error);
    for (const match of result.matches ?? [])
      if (!advisories.some((a) => a.id === match.id)) advisories.push(match);
  }
  if (!advisories.length)
    throw new CodexSecurityError(
      `No active public advisory was found for ${cve}.${lookupErrors.length ? ` Public advisory lookups failed: ${JSON.stringify(lookupErrors)}` : ""}`,
    );
  if (lookupErrors.length)
    for (const advisory of advisories) advisory.lookupErrors = lookupErrors;
  return { cve, advisories };
}

// Only the CVE is passed to public lookup. A catalog summary or URL
// does not replace the frozen records and is never used as a lookup URL.
export async function resolveCveAdvisories(
  { cve, advisoryDetails }: Pick<SinkCatalog, "cve" | "advisoryDetails">,
  signal?: AbortSignal,
  lookup = lookupDependencyAdvisory,
) {
  if (advisoryDetails) return advisoryDetails;
  const issue = await lookup(cve, signal);
  if (issue.cve.toUpperCase() !== cve)
    throw new CodexSecurityError("Analyzer reported a different advisory.");
  return issue.advisories;
}

const queryPage = z.object({
  vulns: z.array(osvRecord).default([]),
  next_page_token: z.string().optional(),
});

// An OSV record can connect two previously disjoint alias groups.
export function groupOsvAliases<T extends { id: string; aliases?: string[] }>(
  records: T[],
) {
  const published = new Map<string, T>();
  const groups = new Map<string, Set<string>>();
  for (const record of records) {
    published.set(record.id, record);
    const ids = [record.id, ...(record.aliases ?? [])];
    const group = new Set(ids);
    for (const id of ids)
      for (const member of groups.get(id) ?? []) group.add(member);
    for (const member of group) groups.set(member, group);
  }
  return Array.from(new Set(groups.values()), (group) => {
    const ids = [...group].sort();
    const advisories = ids
      .filter((id) => published.has(id))
      .map((id) => published.get(id)!);
    return { ids, advisories };
  });
}

export async function lookupPackageAdvisories(
  { ecosystem, name }: DependencyPackage,
  signal?: AbortSignal,
  fetcher: Fetcher = fetch,
): Promise<PackageAdvisory[]> {
  const subject = `${ecosystem}:${name}`;
  const records: Advisory[] = [];
  const tokens = new Set<string>();
  let pageToken: string | undefined;
  do {
    const response = await requestOsv(
      "https://api.osv.dev/v1/query",
      subject,
      signal,
      fetcher,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          package: { ecosystem, name },
          page_token: pageToken,
        }),
      },
    );
    if (!response.ok)
      throw new CodexSecurityError(
        `OSV returned HTTP ${response.status} for ${subject}.`,
      );
    const page = queryPage.parse(await response.json());
    for (const record of page.vulns)
      if (!record.withdrawn) records.push(projectAdvisory(record));
    pageToken = page.next_page_token;
    if (pageToken && tokens.has(pageToken))
      throw new CodexSecurityError(`OSV repeated a page token for ${subject}.`);
    if (pageToken) tokens.add(pageToken);
  } while (pageToken);

  return groupOsvAliases(records)
    .map(({ ids, advisories }) => ({
      id:
        ids.find((id) => cveIdSchema.safeParse(id).success) ??
        advisories[0]!.id,
      advisories,
    }))
    .sort((left, right) => left.id.localeCompare(right.id));
}

const triggerText = z.string().regex(/\S/u);
export const triggerAnalysisSchema = z.array(
  z.strictObject({
    sinkId: triggerText,
    conditions: z.array(
      z.strictObject({
        label: triggerText
          .refine(
            (s) => s === s.trim(),
            "Use a label without surrounding whitespace.",
          )
          .describe("One necessary condition for this sink to be exploitable."),
        advisoryId: triggerText.describe(
          "ID of the frozen advisory supporting this condition.",
        ),
        quote: triggerText.describe(
          "Exact passage from that advisory's body or summary.",
        ),
      }),
    ),
  }),
);
export type TriggerAnalysis = z.infer<typeof triggerAnalysisSchema>;

const endpoint = z
  .object({ id: text, function: text })
  .catchall(evidenceJsonValue);
const sink = endpoint.extend({
  package: text,
  versionScheme: text,
  affectedVersions: z.array(text).min(1),
  preconditions: z.array(text),
});

const advisorySummarySchema = z.strictObject({
  url: text,
  summary: text,
  revision: text.optional(),
});

export const sourceCatalogSchema = z.strictObject({
  format: z.literal("codex-security.sources/v2"),
  sources: z.array(endpoint),
});

// Earlier v2 catalogs hashed the full frozen record, including any function hints.
// Verify those fields before projecting the current report representation.
const catalogAdvisory = z
  .union([
    advisoryRecord,
    advisoryRecord.extend({
      vulnerableFunctions: z.array(z.string()).optional(),
      sha256: z.string().regex(/^[a-f0-9]{64}$/u),
    }),
  ])
  .transform((input, context) => {
    if (!("sha256" in input)) return input;
    const { sha256, ...record } = input;
    if (dependencyRecordHash(record) !== sha256) {
      context.addIssue("Frozen advisory SHA-256 mismatch.");
      return z.NEVER;
    }
    const { vulnerableFunctions, ...advisory } = record;
    return advisory;
  });

export const sinkCatalogSchema = z.strictObject({
  format: z.literal("codex-security.sinks/v2"),
  cve: cveIdSchema,
  advisory: advisorySummarySchema.optional(),
  advisoryDetails: z.array(catalogAdvisory).min(1).optional(),
  triggerAnalysis: triggerAnalysisSchema.optional(),
  // Omission allows the advisory to identify candidate sinks. A supplied
  // catalog must name at least one affected operation.
  sinks: z
    .array(sink)
    .min(
      1,
      "Supply at least one sink or omit sinks to use the public advisory.",
    )
    .optional(),
});

export type SourceCatalog = z.infer<typeof sourceCatalogSchema>;
export type SinkCatalog = z.infer<typeof sinkCatalogSchema>;
export type Sink = z.infer<typeof sink>;
export interface AdvisoryTriggerInput {
  cve: string;
  sinks: readonly Sink[];
  advisoryDetails: readonly FrozenDependencyAdvisory[];
}

export function validateTriggerAnalysis(
  input: AdvisoryTriggerInput,
  analysis: TriggerAnalysis,
): TriggerAnalysis {
  const remaining = new Set(input.sinks.map((sink) => sink.id));
  const advisories = new Map(
    input.advisoryDetails.map((record) => [record.id, record]),
  );
  for (const { sinkId, conditions } of analysis) {
    if (!remaining.delete(sinkId))
      throw new CodexSecurityError(
        `Unknown or repeated sink ID in trigger analysis: ${sinkId}`,
      );
    const labels = new Set<string>();
    for (const { label, advisoryId, quote } of conditions) {
      if (labels.has(label))
        throw new CodexSecurityError(
          `Repeated trigger condition for ${sinkId}: ${label}`,
        );
      labels.add(label);
      const record = advisories.get(advisoryId);
      if (!record?.body?.includes(quote) && !record?.summary?.includes(quote))
        throw new CodexSecurityError(
          `Trigger condition "${label}" for ${sinkId} needs an exact quote from frozen advisory ${advisoryId}.`,
        );
    }
  }
  if (remaining.size)
    throw new CodexSecurityError(
      `Missing trigger analysis for sink(s): ${[...remaining].join(", ")}`,
    );
  return analysis;
}

type Affected = FrozenDependencyAdvisory["affected"][number];
type Range = NonNullable<Affected["ranges"]>[number];

export function versionInRange(scheme: string, version: string, range: string) {
  if (scheme === "semver") {
    if (!semverValid(version) || !semverValidRange(range)) return;
    return semverSatisfies(version, range, { includePrerelease: true });
  }
  if (scheme === "pep440") return pythonRangeMatches(version, range);
}

export function compareVersions(scheme: string, left: string, right: string) {
  if (scheme === "pep440") return comparePythonVersions(left, right);
  if (scheme === "semver" && semverValid(left) && semverValid(right))
    return semverCompare(left, right);
}

// Compare only dotted Maven releases and their numbered prereleases.
// Vendor qualifiers and other forms remain inconclusive.
function compareMavenVersions(left: string, right: string) {
  const release = /^([0-9]+(?:\.[0-9]+)*)(?:-(alpha|beta|m|rc)([0-9]+))?$/iu;
  const a = release.exec(left);
  const b = release.exec(right);
  if (!a || !b) return;
  // Both ecosystems zero-pad numeric release components for comparison.
  const numeric = comparePythonVersions(a[1]!, b[1]!);
  if (numeric !== 0) return numeric;
  const qualifiers = ["alpha", "beta", "m", "rc", ""];
  return (
    qualifiers.indexOf(a[2]?.toLowerCase() ?? "") -
      qualifiers.indexOf(b[2]?.toLowerCase() ?? "") ||
    comparePythonVersions(a[3] ?? "0", b[3] ?? "0")
  );
}

// OSV's ordered events delimit disjoint intervals. Only rule out an entire
// version when every relevant range is understood and excludes it.
function inRange(
  version: string,
  range: Range,
  ecosystem: string,
): boolean | undefined {
  function compare(left: string, right: string) {
    if (range.type === "SEMVER") return compareVersions("semver", left, right);
    if (range.type !== "ECOSYSTEM") return;
    if (ecosystem === "Maven") return compareMavenVersions(left, right);
    if (ecosystem === "PyPI") return comparePythonVersions(left, right);
    if (["npm", "Go", "crates.io"].includes(ecosystem))
      return compareVersions("semver", left, right);
  }
  if (!range.events.length || compare(version, version) === undefined) return;
  // Track only whether this version falls in an interval. Continue validating
  // later events even after a match so malformed ranges remain inconclusive.
  let afterStart: boolean | undefined;
  let previous: string | undefined;
  let matched = false;
  for (const event of range.events) {
    const [name, boundary] = Object.entries(event)[0]!;
    if (name === "introduced" && boundary === "0") {
      if (afterStart !== undefined || previous !== undefined) return;
      afterStart = true;
      continue;
    }
    const order = compare(version, boundary);
    if (order === undefined) return;
    if (previous !== undefined && compare(boundary, previous)! < 0) return;
    previous = boundary;
    if (name === "introduced") {
      if (afterStart !== undefined) return;
      afterStart = order >= 0;
    } else {
      if (
        afterStart === undefined ||
        !["fixed", "limit", "last_affected"].includes(name)
      )
        return;
      const beforeEnd = name === "last_affected" ? order <= 0 : order < 0;
      matched ||= afterStart && beforeEnd;
      afterStart = undefined;
    }
  }
  return matched || afterStart === true;
}

// A single positive range is decisive. Exclusion needs every range to be understood.
export function anyAffected(values: (boolean | undefined)[]) {
  if (values.includes(true)) return true;
  return values.includes(undefined) ? undefined : false;
}

// GitHub and OSV use different ecosystem labels. Keep the original records intact.
const githubEcosystems = new Map([
  ["pip", "PyPI"],
  ["go", "Go"],
  ["maven", "Maven"],
  ["nuget", "NuGet"],
  ["rust", "crates.io"],
  ["rubygems", "RubyGems"],
  ["composer", "Packagist"],
  ["swift", "SwiftURL"],
  ["pub", "Pub"],
  ["erlang", "Hex"],
]);

export function githubPackages(advisory: Pick<Advisory, "vulnerabilities">) {
  return (advisory.vulnerabilities ?? []).flatMap((entry) => {
    const { name, ecosystem } = entry.package;
    if (!name) return [];
    return [
      {
        ...entry,
        package: {
          name,
          ecosystem: githubEcosystems.get(ecosystem) ?? ecosystem,
        },
      },
    ];
  });
}

export function affectedByOsvEntry(
  ecosystem: string,
  version: string,
  entry: Pick<Affected, "ranges" | "versions">,
) {
  if (entry.versions?.includes(version)) return true;
  const versions = (entry.versions ?? []).map((listed) => {
    if (ecosystem === "Go" || ecosystem === "npm")
      return listed.replace(/^v/u, "") === version.replace(/^v/u, "");
    if (ecosystem !== "PyPI") return false;
    return pythonVersionMatches(version, listed);
  });
  const ranges = (entry.ranges ?? []).map((range) =>
    inRange(version, range, ecosystem),
  );
  return versions.length || ranges.length
    ? anyAffected([...versions, ...ranges])
    : undefined;
}

export function affectedByFrozenVersion(
  pkg: DependencyPackage,
  version: string,
  advisories: FrozenDependencyAdvisory[],
): boolean | undefined {
  const relevant = advisories.flatMap((a) =>
    a.affected.filter(
      (entry) => entry.package && matchesPackage(pkg, entry.package),
    ),
  );
  const matches = relevant.map((entry) =>
    affectedByOsvEntry(pkg.ecosystem, version, entry),
  );
  for (const entry of advisories.flatMap(githubPackages)) {
    if (!matchesPackage(pkg, entry.package)) continue;
    const range = entry.vulnerable_version_range?.trim();
    if (!range) matches.push(undefined);
    else if (pkg.ecosystem === "PyPI") {
      // GitHub writes equality as `= 1.2.0`; PEP 440 spells it `==`.
      const spec = range.replace(/(^|,\s*)=(?!=)/gu, "$1==");
      matches.push(versionInRange("pep440", version, spec));
    } else if (pkg.ecosystem === "npm")
      matches.push(
        versionInRange("semver", version, range.replaceAll(",", " ")),
      );
    else matches.push(undefined);
  }
  return matches.length ? anyAffected(matches) : undefined;
}
