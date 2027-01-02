import { nonempty as text } from "./schemas.js";
import SemVerRange from "semver/classes/range.js";
import semverInc from "semver/functions/inc.js";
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
  pythonListMatches,
} from "./python-version.js";
import { compareComposerVersions } from "./composer-version.js";
import { compareMavenVersions, mavenVersionParts } from "./maven-version.js";
import { compareNugetVersions, nugetVersionMatches } from "./nuget-version.js";
import { comparePubVersions } from "./pub-version.js";
import { compareRubyVersions } from "./ruby-version.js";
import { dependencyRecordHash } from "./record-hash.js";
import { evidenceJsonValue } from "./evidence.js";
import { findingGroupRoots } from "../finding-catalogue.js";
import { CodexSecurityError, errorMessage } from "../errors.js";
import { asRecord } from "../record.js";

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

// Keep OSV's original events and explicit versions. A single package may have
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
  .extend({
    ecosystem_specific: z.unknown().optional(),
    database_specific: z.unknown().optional(),
  })
  .transform(({ ecosystem_specific, database_specific, ...entry }) => {
    if (entry.package?.ecosystem === "GitHub Actions") {
      const upper =
        asRecord(database_specific)?.["last_known_affected_version_range"];
      // Null means OSV supplied no bound. Older snapshots dropped this field.
      if (upper === undefined || typeof upper === "string")
        return { ...entry, last_known_affected_version_range: upper ?? null };
    }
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

// OSV collections can be absent or explicitly null.
function osvList<T extends z.ZodType>(item: T) {
  return z
    .array(item)
    .nullish()
    .transform((values) => values ?? []);
}

const osvRecord = z.object({
  id: z.string(),
  aliases: osvList(z.string()),
  withdrawn: z.string().optional(),
  modified: z.string().optional(),
  summary: z.string().optional(),
  details: z.string().optional(),
  references: osvList(advisoryReference),
  affected: osvList(osvAffected),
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
      last_known_affected_version_range: z.string().nullish(),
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
    const json: unknown = await response.json();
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
  if (!cveIdSchema.validate(cve))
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
          const { code, message } = asRecord(await response.json()) ?? {};
          if (
            code === 5 &&
            typeof message === "string" &&
            message.startsWith(aliasHint)
          ) {
            const aliases = message.slice(aliasHint.length).split(/\s+/u);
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
  const published = new Map(records.map((record) => [record.id, record]));
  const roots = findingGroupRoots(
    records.values().map(({ id, aliases = [] }) => [id, ...aliases]),
  );
  const groups = Map.groupBy(roots.keys(), (id) => roots.get(id));
  return Array.from(groups.values(), (ids) => {
    ids.sort();
    const advisories = ids
      .map((id) => published.get(id))
      .filter((record) => record !== undefined);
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
      id: ids.find((id) => cveIdSchema.validate(id)) ?? advisories[0]!.id,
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

const semverEcosystems = new Set([
  "npm",
  "Go",
  "crates.io",
  "Hex",
  "SwiftURL",
  "GitHub Actions",
]);

// Ecosystem release order. Some ecosystems have separate equality rules for lists.
const releaseOrder = new Map([
  ["Maven", compareMavenVersions],
  ["NuGet", compareNugetVersions],
  ["Packagist", compareComposerVersions],
  ["Pub", comparePubVersions],
  ["RubyGems", compareRubyVersions],
]);

// GitHub advisories can shorten or zero-pad a boundary, such as 0.62, 19.03.9
// or 2.10-rc2. Like OSV, fill missing parts with zero and drop the padding.
function semverBoundary(boundary: string) {
  // Require at least major.minor before a prerelease to avoid coercing dates.
  const parts = /^v?(\d+)(?:\.(\d+)(?:\.(\d+))?(-.+)?)?$/u.exec(boundary);
  if (!parts) return boundary;
  const [, major, minor = "0", patch = "0", suffix = ""] = parts;
  // Strip zero padding from release numbers only. A suffix like rc.01 stays invalid.
  const release = `${major}.${minor}.${patch}`.replace(/\b0+(?=\d)/gu, "");
  return release + suffix;
}

function releaseComparator(ecosystem: string, semver: boolean) {
  if (semver) return (a: string, b: string) => compareVersions("semver", a, b);
  if (ecosystem === "PyPI") return comparePythonVersions;
  return releaseOrder.get(ecosystem);
}

// OSV events may arrive in any order. The latest transition reached by this
// release decides its status. Limits apply to the entire timeline.
function inRange(
  version: string,
  range: Range,
  ecosystem: string,
): boolean | undefined {
  if (range.type !== "SEMVER" && range.type !== "ECOSYSTEM") return;
  const semver = range.type === "SEMVER" || semverEcosystems.has(ecosystem);
  const compare = releaseComparator(ecosystem, semver);
  if (!compare || compare(version, version) === undefined) return;
  // A public PyPI last_affected endpoint follows every local build of
  // that release, both when testing a query and when ordering transitions.
  const pyRange = ecosystem === "PyPI" && range.type === "ECOSYSTEM";
  const compareBound = (left: string, right: string, inclusive: boolean) =>
    inclusive && pyRange && !right.includes("+")
      ? compare(left.split("+", 1)[0]!, right)
      : compare(left, right);
  function later(current: string | undefined, next: string, inclusive = false) {
    if (current === undefined) return next;
    // Between inclusive ends, a public endpoint outranks a local one.
    if (inclusive && pyRange && !next.includes("+"))
      return compareBound(current, next, inclusive)! <= 0 ? next : current;
    return compareBound(next, current, inclusive)! > 0 ? next : current;
  }
  const kinds = new Set<string>();
  let start: string | undefined;
  let end: string | undefined;
  let latestNumbers: string | undefined;
  const unranked =
    ecosystem === "Maven" && !semver
      ? new Map<string, boolean | undefined>()
      : undefined;
  let affectedFromBeginning = false;
  let beforeAnyLimit = false;
  for (const event of range.events) {
    const [name, value] = Object.entries(event)[0]!;
    kinds.add(name);
    if (name === "introduced" && value === "0") {
      affectedFromBeginning = true;
      continue;
    }
    const boundary = semver ? semverBoundary(value) : value;
    if (name === "limit" && boundary.includes("*")) {
      beforeAnyLimit = true;
      continue;
    }
    const inclusive = name === "last_affected";
    const order = compareBound(version, boundary, inclusive);
    if (order === undefined) return;
    if (name === "limit") {
      beforeAnyLimit ||= order < 0;
      continue;
    }
    // last_affected ends coverage just *after* the boundary release.
    if (order < 0 || (order === 0 && inclusive)) continue;
    if (unranked) {
      const { numeric, qualifier } = mavenVersionParts(boundary)!;
      const numericOrder =
        latestNumbers === undefined
          ? 1
          : comparePythonVersions(numeric, latestNumbers)!;
      if (numericOrder < 0) continue;
      if (numericOrder > 0) {
        latestNumbers = numeric;
        start = end = undefined;
        unranked.clear();
      }
      // Distinct unsupported qualifiers cannot be ordered within this group.
      // An inclusive end at the same release follows its introduction.
      if (!qualifier) {
        let affected: boolean | undefined = name === "introduced";
        if (unranked.has(boundary) && unranked.get(boundary) !== affected)
          affected = kinds.has("last_affected") ? false : undefined;
        unranked.set(boundary, affected);
        continue;
      }
    }
    if (name === "introduced") start = later(start, boundary);
    else end = later(end, boundary, inclusive);
  }
  if (
    !kinds.has("introduced") ||
    (kinds.has("fixed") && kinds.has("last_affected"))
  )
    return;
  if (kinds.has("limit") && !beforeAnyLimit) return false;
  let affected: boolean | undefined;
  if (end === undefined)
    affected = start !== undefined || affectedFromBeginning;
  else if (start === undefined) affected = false;
  else {
    const order = compareBound(start, end, kinds.has("last_affected"))!;
    // OSV doesn't define the order of a fix and introduction at the same release.
    if (order !== 0 || !kinds.has("fixed")) affected = order > 0;
  }
  if (!unranked?.size) return affected;
  // Any unranked release or the latest ranked release could come last.
  const outcomes = new Set(unranked.values());
  if (start !== undefined || end !== undefined) outcomes.add(affected);
  if (outcomes.size === 1) return outcomes.values().next().value;
}

// A single positive range is decisive. Exclusion needs every range to be understood.
export function anyAffected(values: (boolean | undefined)[]) {
  if (values.includes(true)) return true;
  return values.includes(undefined) ? undefined : false;
}

// GitHub and OSV use different ecosystem labels. Keep the original records intact.
const githubEcosystems = new Map([
  ["actions", "GitHub Actions"],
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

// Only explicit tag matches can resolve moving Actions refs such as v1.
function movingTag(version: string) {
  return /^v?(\d+(?:\.\d+)?)$/u.exec(version)?.[1];
}

function affectedActionVersion(version: string, entry: Affected) {
  const { versions = [], ranges = [] } = entry;
  const moving = movingTag(version);
  if (!moving && !semverValid(version)) return;
  const alias = version.startsWith("v") ? version.slice(1) : `v${version}`;
  if (versions.includes(alias)) return true;
  if (moving) return;
  if (!ranges.length) return versions.length ? false : undefined;

  // OSV enumerates the tags covered by a Git range alongside the releases.
  const releases = ranges.filter((r) => r.type !== "GIT" || !versions.length);
  if (!releases.length) return;
  const upper = entry.last_known_affected_version_range;
  const hasGitTags = releases.length < ranges.length;
  function match(range: Range) {
    if (range.type !== "ECOSYSTEM")
      return inRange(version, range, "GitHub Actions");
    if (upper === undefined) return;
    const { events } = range;
    if (upper === null) {
      if (events.every((e) => "introduced" in e)) return;
      const hit = inRange(version, range, "GitHub Actions");
      // An unlisted tag may fall between a single affected tag and its fix.
      return hit && hasGitTags ? undefined : hit;
    }
    // GitHub may report an upper bound before the first fix.
    const start = events.find((e) => "introduced" in e);
    const fix = events.find((e) => "fixed" in e);
    if (
      !start ||
      events.length !== (fix ? 2 : 1) ||
      !upper.trimStart().startsWith("<")
    )
      return;
    const bounds = `>= ${start.introduced}, ${upper}`;
    return githubRange("GitHub Actions", version, bounds, fix?.fixed);
  }
  return anyAffected(releases.map(match));
}

export function affectedByOsvEntry(
  ecosystem: string,
  version: string,
  entry: Affected,
  query: "release" | "source" = "source",
) {
  const { versions = [], ranges = [] } = entry;
  if (versions.includes(version)) return true;
  if (ecosystem === "GitHub Actions")
    return affectedActionVersion(version, entry);
  if (ecosystem === "SwiftURL" && /^v?\d/u.test(version)) {
    const tag = version.startsWith("v") ? version.slice(1) : `v${version}`;
    if (versions.includes(tag)) return true;
  }
  const publicRange =
    ecosystem === "PyPI" &&
    !version.includes("+") &&
    ranges.some((range) => range.type === "ECOSYSTEM");
  // A Maven name like r09 cannot match a nonzero numeric core. Let the range decide.
  const skipMavenNames =
    ecosystem === "Maven" && ranges.length > 0 && /^[0.]*[1-9]/u.test(version);
  const matches =
    ecosystem === "PyPI" && versions.length
      ? [pythonListMatches(version, versions, publicRange)]
      : versions.map((listed) => {
          if (ecosystem === "Go" || ecosystem === "npm")
            return listed.replace(/^v/u, "") === version.replace(/^v/u, "");
          if (ecosystem === "NuGet")
            return nugetVersionMatches(version, listed);
          if (skipMavenNames && /^[A-Za-z]/u.test(listed)) return false;
          const compare = releaseOrder.get(ecosystem);
          if (!compare) return false;
          const order = compare(version, listed);
          return order === undefined ? undefined : order === 0;
        });
  // OSV requires Git ranges to enumerate affected releases. A mixed PyPI
  // entry with both that list and a release range can answer a public version
  // query. It cannot establish the commit ancestry of a fork or local build.
  const skipGit = query === "release" && publicRange && versions.length > 0;
  for (const range of ranges) {
    if (skipGit && range.type === "GIT") continue;
    matches.push(inRange(version, range, ecosystem));
  }
  return matches.length ? anyAffected(matches) : undefined;
}

// GitHub's `= 12.0` names one release. Ordinary npm ranges keep their
// wildcard semantics. Leave `>= 0` alone to include 0.0.0 prereleases.
function githubNpmIntervals(range: string) {
  if (range.split(/,|\|\|/u).some((part) => !part.trim())) return;
  const spec = range
    .replaceAll(",", " ")
    .replace(
      /([<>]=?|=)\s*([^\s<>=|]+)/gu,
      (term, op: string, bound: string) =>
        op === ">=" && bound === "0" ? term : op + semverBoundary(bound),
    );
  // node-semver strips even malformed build metadata before parsing a range.
  for (const bound of spec.split(/[\s<>=|~^]+/u))
    if (bound.includes("+") && !semverValid(bound)) return;
  try {
    // Parsing the whole union would silently drop an empty interval.
    return spec
      .split("||")
      .map((part) => new SemVerRange(part, { includePrerelease: true }));
  } catch {
    return;
  }
}

function githubRange(
  ecosystem: string,
  version: string,
  range: string,
  patched?: string | null,
) {
  const semver = semverEcosystems.has(ecosystem);
  const compare = releaseComparator(ecosystem, semver);
  if (!compare) return;
  const boundary = (v: string) => (semver ? semverBoundary(v) : v);
  const checkFix = (affected: boolean) => {
    if (!patched) return affected;
    // Do not clear the gap before a fix or mark a reported fix vulnerable.
    const release = /^(?:>=\s*)?([^\s,<>=|*]+)$/u.exec(patched.trim())?.[1];
    if (!release) return;
    const fix = compare(version, boundary(release));
    if (fix === undefined || (affected ? fix >= 0 : fix < 0)) return;
    return affected;
  };

  if (ecosystem === "npm") {
    const current = semverValid(version);
    const intervals = githubNpmIntervals(range);
    if (!current || !intervals) return;
    if (intervals.some((interval) => interval.test(current)))
      return checkFix(true);

    // A release below all alternatives is unaffected. Above an interval,
    // it may be in the gap before the first fix.
    let pastEnd = false;
    for (const interval of intervals) {
      // Test the first possible release. Strict bounds can leave no version
      // between them, e.g. >1.2.0 and <1.2.1-0 when prereleases count.
      let first = "0.0.0-0";
      for (const bound of interval.set[0]!) {
        if (bound.operator.startsWith("<") || bound.test(first)) continue;
        first = bound.semver.version;
        if (bound.operator === ">")
          first = bound.semver.prerelease.length
            ? `${first}.0`
            : semverInc(first, "prepatch")!;
      }
      if (!interval.test(first)) return;
      pastEnd ||= semverCompare(current, first) > 0;
    }
    return pastEnd ? checkFix(false) : false;
  }

  // Other GitHub ranges describe a single interval.
  const bounds = new Map<string, string>();
  for (const term of range.split(",")) {
    const [, op, value] =
      /^(>=?|<=?|=)\s*([^\s<>=|*]+)$/u.exec(term.trim()) ?? [];
    if (!op || !value || bounds.has(op)) return;
    bounds.set(op, value);
  }
  const exact = bounds.get("=");
  const lower = bounds.get(">") ?? bounds.get(">=");
  const upper = bounds.get("<") ?? bounds.get("<=");
  if (bounds.size > 1 && (bounds.size !== 2 || !lower || !upper)) return;
  const tag = ecosystem === "GitHub Actions" && exact && movingTag(exact);
  if (tag) {
    if (!patched && tag === movingTag(version)) return true;
    return semverValid(version) ? false : undefined;
  }
  if (compare(version, version) === undefined) return;
  // GitHub uses >= 0 for all versions, including Go pseudo-versions.
  const first = exact ?? lower;
  const start = first && bounds.get(">=") !== "0" ? boundary(first) : undefined;
  const end = exact ? start : upper && boundary(upper);
  if (start && end) {
    const order = compare(start, end);
    if (
      order === undefined ||
      order > 0 ||
      (order === 0 && (bounds.has(">") || bounds.has("<")))
    )
      return;
  }
  if (start) {
    const order = compare(version, start);
    if (order === undefined) return;
    if (order < 0 || (order === 0 && bounds.has(">"))) return false;
  }
  const order = end ? compare(version, end) : -1;
  if (order === undefined) return;
  return checkFix(order < 0 || (order === 0 && !bounds.has("<")));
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
      matches.push(pythonRangeMatches(version, spec, "advisory"));
    } else {
      const patched = entry.first_patched_version ?? entry.patched_versions;
      matches.push(githubRange(pkg.ecosystem, version, range, patched));
    }
  }
  return matches.length ? anyAffected(matches) : undefined;
}
