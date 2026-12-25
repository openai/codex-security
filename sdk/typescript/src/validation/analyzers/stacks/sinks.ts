import { CodexSecurityError } from "../../../errors.js";
import {
  affectedByFrozenVersion,
  affectedSymbols,
  githubPackages,
  versionInRange,
  anyAffected,
  type FrozenDependencyAdvisory,
  type Sink,
} from "../../advisory.js";
import {
  matchesPackage,
  parseDependencyPackage,
  unqualifiedPackageKey,
  type DependencyPackage,
} from "../../package.js";
import type { StackPacket } from "./packet.js";

export type ResolvedSink = {
  definition: Sink;
  pkg: { name: string; ecosystem: string | undefined };
};

// Keep the catalog entry intact for receipts and round-tripping through init.
// A hypothesis or an unambiguous advisory can supply a missing ecosystem.
export function resolveSink(
  definition: Sink,
  expected?: DependencyPackage,
): ResolvedSink {
  const { ecosystem = expected?.ecosystem } = definition;
  const pkg = {
    name: definition.package,
    ecosystem: typeof ecosystem === "string" ? ecosystem : undefined,
  };
  if (
    expected &&
    (typeof ecosystem !== "string" || !matchesPackage(expected, pkg))
  )
    throw new CodexSecurityError(
      `Sink ${definition.id} must belong to ${expected.ecosystem}:${expected.name}.`,
    );
  return { definition, pkg };
}

export function matchesSink(
  sink: ResolvedSink,
  component: string,
  operation?: string,
) {
  return (
    (operation === undefined || sink.definition.function === operation) &&
    matchesPackage(sink.pkg, { name: component })
  );
}

// Frames carry package names without an ecosystem. Ignore a name shared
// across ecosystems. A display-level list cannot bind a symbol to any package.
function advisoryPackages(advisories: readonly FrozenDependencyAdvisory[]) {
  const records = advisories.flatMap((advisory) => [
    ...advisory.affected.map((entry) => ({
      pkg: entry.package,
      symbols: affectedSymbols(entry),
    })),
    ...githubPackages(advisory).map((entry) => ({
      pkg: entry.package,
      symbols: entry.vulnerable_functions ?? [],
    })),
  ]);
  const key = unqualifiedPackageKey(records.map(({ pkg }) => pkg));
  const groups = Map.groupBy(records, ({ pkg }) =>
    pkg?.name ? key(pkg.name) : pkg?.name,
  );
  const packages = new Map<
    string,
    DependencyPackage & { symbols: Set<string> }
  >();
  for (const entries of groups.values()) {
    const name = entries[0]?.pkg?.name;
    const ecosystem = entries[0]?.pkg?.ecosystem;
    if (
      !name ||
      !ecosystem ||
      entries.some(({ pkg }) => pkg?.ecosystem !== ecosystem)
    )
      continue;
    packages.set(key(name), {
      name,
      ecosystem,
      symbols: new Set(entries.flatMap((entry) => entry.symbols)),
    });
  }
  // Include ambiguous groups when deciding whether sink IDs need a package.
  return { key, packages, qualifyIds: groups.size > 1 };
}

function advisorySinks({
  packages,
  qualifyIds,
}: ReturnType<typeof advisoryPackages>): Sink[] {
  const sinks: Sink[] = [];
  for (const { name, ecosystem, symbols } of packages.values()) {
    for (const symbol of symbols) {
      if (!symbol) continue;
      sinks.push({
        id: qualifyIds ? JSON.stringify([name, symbol]) : symbol,
        function: symbol,
        package: name,
        ecosystem,
        versionScheme: "osv",
        affectedVersions: [],
        preconditions: [],
      });
    }
  }
  return sinks;
}

/** Use the same required labels in the investigator's worklist and in proof validation. */
export function effectiveSinks(
  catalog: StackPacket["sinks"],
  names?: string[],
): ResolvedSink[] {
  const { triggerAnalysis, advisoryDetails } = catalog;
  const expected =
    catalog.hypothesis && parseDependencyPackage(catalog.hypothesis.package);
  const advisory = advisoryPackages(advisoryDetails ?? []);
  const candidates = catalog.sinks ?? advisorySinks(advisory);
  const sinks = names
    ? candidates.filter((s) => names.includes(s.function))
    : candidates;
  const triggers = catalog.sinks && triggerAnalysis;
  const derived = new Map(
    triggers?.map(({ sinkId, conditions }) => [
      sinkId,
      conditions.map(({ label }) => label),
    ]),
  );
  return sinks.map((sink) => {
    let pkg = expected;
    if (!pkg && sink["ecosystem"] === undefined)
      pkg = advisory.packages.get(advisory.key(sink.package));
    const labels = derived.get(sink.id);
    if (!labels) return resolveSink(sink, pkg);
    const preconditions = [...new Set([...sink.preconditions, ...labels])];
    return resolveSink({ ...sink, preconditions }, pkg);
  });
}

export function affectedSinkVersion(
  { definition: sink, pkg: { name, ecosystem } }: ResolvedSink,
  version: string,
  catalog: StackPacket["sinks"],
): boolean | undefined {
  if (!catalog.sinks && ecosystem !== undefined)
    return affectedByFrozenVersion(
      { ecosystem, name },
      version,
      catalog.advisoryDetails ?? [],
    );
  if (!sink.affectedVersions.length) return;
  const scheme = sink.versionScheme.toLowerCase();
  return anyAffected(
    sink.affectedVersions.map((range) =>
      versionInRange(scheme, version, range),
    ),
  );
}
