import { isDeepStrictEqual } from "node:util";
import { dependencyInventory, packageKey } from "./dependency-leads.js";
import { ConfigurationError, errorMessage } from "./errors.js";
import {
  affectedByFrozenVersion,
  affectedSymbols,
  affectedByOsvEntry,
  githubPackages,
  lookupLeadAdvisories,
  type FrozenDependencyAdvisory,
} from "./exploitability/advisory.js";
import {
  matchesPackage,
  type DependencyPackage,
} from "./exploitability/package.js";
import { lookupLeadSources } from "./lead-source.js";
import { readRegularInputFileBytes } from "./prompt-files.js";
import { asRecord } from "./record.js";
import { sarifArtifactReferences } from "./scanner-import.js";
import { parseLeadSarif } from "./scan-leads.js";
import { resolveInputPath } from "./runtime.js";
import { normalizeRepository } from "./targets.js";

export interface HydrateLeadSarifOptions {
  /** Also look up public release metadata and source files. Defaults to true. */
  includeSource?: boolean;
  signal?: AbortSignal;
  /** Host transport for public requests, e.g. to replay recorded responses. */
  fetch?: (url: string, init: RequestInit) => Promise<Response>;
}

type Inventory = Awaited<ReturnType<typeof dependencyInventory>>;

// SARIF requires unique artifacts and related locations. Compare the whole
// object so a matching URL alone can never vouch for pre-existing bytes.
function appendUnique(items: unknown[], value: unknown) {
  const index = items.findIndex((item) => isDeepStrictEqual(item, value));
  return index < 0 ? items.push(value) - 1 : index;
}

// One advisory can list different functions in different version ranges.
function forRelease(
  pkg: DependencyPackage,
  version: string,
  record: FrozenDependencyAdvisory,
) {
  const affected = record.affected.filter(
    (entry) =>
      entry.package &&
      matchesPackage(pkg, entry.package) &&
      affectedByOsvEntry(pkg.ecosystem, version, entry),
  );
  const vulnerabilities = record.vulnerabilities?.filter((entry) =>
    affectedByFrozenVersion(pkg, version, [
      { ...record, affected: [], vulnerabilities: [entry] },
    ]),
  );
  return affected.length || vulnerabilities?.length
    ? [{ ...record, affected, vulnerabilities }]
    : [];
}

// The report can narrow a match. Only the checkout can supply a version and
// only the public advisory can supply coordinates for a registry request.
function affectedPins(
  inventory: Inventory,
  advisories: FrozenDependencyAdvisory[],
  message: string | null,
) {
  const declared = /^Package '([^']+)@([^'@]+)' is vulnerable to /u.exec(
    message ?? "",
  );
  const pins = [];
  const seen = new Set<string>();
  for (const advisory of advisories) {
    for (const { package: pkg } of [
      ...advisory.affected,
      ...githubPackages(advisory),
    ]) {
      if (!pkg || (declared && !matchesPackage(pkg, { name: declared[1]! })))
        continue;
      const key = packageKey(pkg.ecosystem + ":" + pkg.name);
      if (seen.has(key)) continue;
      seen.add(key);
      for (const [version, manifests] of inventory.releases.get(key) ?? []) {
        const normalized = (v: string) =>
          pkg.ecosystem === "Go" ? v.replace(/^v/u, "") : v;
        if (declared && normalized(version) !== normalized(declared[2]!))
          continue;
        const records = advisories.flatMap((a) => forRelease(pkg, version, a));
        if (records.length) pins.push({ pkg, version, manifests, records });
      }
    }
  }
  return pins;
}

function describePin(
  { pkg, version, manifests, records }: ReturnType<typeof affectedPins>[number],
  description: unknown,
) {
  const lines = [
    `Affected pin ${pkg.ecosystem}:${pkg.name}@${version} in ${[...manifests].join(", ")}.`,
  ];
  for (const record of records) {
    lines.push(`${record.id} (${record.url})`);
    const symbols = new Set([
      ...record.affected.flatMap(affectedSymbols),
      ...githubPackages(record).flatMap((e) => e.vulnerable_functions ?? []),
    ]);
    if (symbols.size)
      lines.push(
        "Operations: " + [...symbols].map((s) => "`" + s + "`").join(", "),
      );
    const body = record.body ?? record.summary;
    if (body && body !== description && !lines.includes(body)) lines.push(body);
  }
  return lines.join("\n");
}

/**
 * Explicitly resolve public OSV-Scanner alerts before scanning. This returns
 * ordinary SARIF. No scan, preview or resume needs to repeat the requests.
 */
export async function hydrateLeadSarif(
  repository: string,
  file: string,
  {
    includeSource = true,
    signal,
    fetch: fetcher = fetch,
  }: HydrateLeadSarifOptions = {},
) {
  signal?.throwIfAborted();
  const repo = await normalizeRepository(repository, signal);
  const bytes = await readRegularInputFileBytes(
    resolveInputPath(file, process.cwd()),
    repo,
  );
  const { report, runs } = parseLeadSarif(bytes);
  const osvRuns = runs.filter(
    ({ origin }) => origin.toLowerCase() === "osv-scanner",
  );
  // Appending a file must never make a dangling reference in the original
  // report point at a different piece of evidence.
  if (includeSource)
    for (const { run, artifacts } of osvRuns) {
      for (const { index } of sarifArtifactReferences(run).locations) {
        if (typeof index === "number" && index >= artifacts.length)
          throw new ConfigurationError(
            "SARIF artifact index is out of bounds.",
          );
      }
    }
  const alerts = new Map<string, FrozenDependencyAdvisory[]>();
  const releases = new Map<
    string,
    Awaited<ReturnType<typeof lookupLeadSources>>
  >();
  const warnings = new Set<string>();
  let inventory: Inventory | undefined;
  let matched = 0;
  let sources = 0;
  async function lookup<T>(
    cache: Map<string, T[]>,
    key: string,
    load: () => Promise<T[]>,
  ) {
    let values = cache.get(key);
    if (!values) {
      try {
        values = await load();
      } catch (error) {
        signal?.throwIfAborted();
        warnings.add(`${key}: ${errorMessage(error)}`);
        values = [];
      }
      cache.set(key, values);
    }
    return values;
  }
  for (const { run, active, artifacts } of osvRuns) {
    const before = artifacts.length;
    for (const { ruleId: id, result, related, summary, rule } of active) {
      signal?.throwIfAborted();
      if (!id) continue;
      const advisories = await lookup(alerts, id, () =>
        lookupLeadAdvisories(id, signal, fetcher),
      );
      if (!advisories.length) continue;
      inventory ??= await dependencyInventory(repo, {
        paths: [],
        excludePaths: [],
        signal,
      });
      const pins = affectedPins(inventory, advisories, summary);
      if (!pins.length) {
        warnings.add(
          `${id}: Could not confirm an affected version in the checkout.`,
        );
        continue;
      }
      matched++;
      result["relatedLocations"] = related;
      for (const pin of pins) {
        appendUnique(related, {
          message: {
            text: describePin(
              pin,
              asRecord(rule?.["fullDescription"])?.["text"],
            ),
          },
        });
        if (!includeSource) continue;
        const { pkg, version, records } = pin;
        const label = `${pkg.ecosystem}:${pkg.name}@${version}`;
        const key = id + " " + label;
        const fetched = await lookup(releases, key, () =>
          lookupLeadSources(pkg, version, records, signal, fetcher),
        );
        if (!fetched.length)
          warnings.add(`${key}: No matching upstream source retrieved.`);
        for (const source of fetched) {
          const index = appendUnique(artifacts, {
            location: { uri: source.url },
            contents: { text: source.content },
          });
          appendUnique(related, {
            message: {
              text: `${label} upstream source at ${source.commit} (${source.revisionUrl})`,
            },
            physicalLocation: { artifactLocation: { index } },
          });
        }
      }
    }
    if (artifacts.length > before) {
      run["artifacts"] = artifacts;
      sources += artifacts.length - before;
    }
  }
  signal?.throwIfAborted();
  const resolved = [...alerts.values()].filter(
    (entries) => entries.length,
  ).length;
  return { report, resolved, matched, sources, warnings: [...warnings] };
}
