import { unzipSync } from "fflate";
import { z } from "zod";
import { isExternalSource } from "./dependency-sources.js";
import { ConfigurationError, errorMessage } from "./errors.js";
import {
  affectedByOsvEntry,
  affectedSymbols,
  groupOsvAliases,
  osvLeadRecord,
} from "./validation/advisory.js";
import {
  canonicalName,
  type DependencyPackage,
  pythonName,
} from "./validation/package.js";

export const packagePin = z.object({
  ecosystem: z.enum(["npm", "PyPI", "Go", "crates.io", "Maven"]),
  name: z.string().trim().min(1),
  version: z.string().trim().min(1),
});
export type PackagePin = z.infer<typeof packagePin>;
export type InstalledPackage = PackagePin & {
  locations: string[];
  roots?: string[];
  lockfiles?: string[];
};
export type LeadRequest = (url: string, init: RequestInit) => Promise<Response>;
export const sarifAlternative =
  "To use a SARIF 2.1.0 report, pass --include-dependencies=false --leads ./advisories.sarif and omit --on-lead-resolution-failure and --dependency-source.";

// Download by ecosystem so private package names and versions stay local.
async function* fetchAdvisories(
  ecosystem: string,
  signal: AbortSignal,
  request: LeadRequest,
) {
  const url = `https://osv-vulnerabilities.storage.googleapis.com/${ecosystem}/all.zip`;
  try {
    const response = await request(url, {
      redirect: "error",
      signal: AbortSignal.any([signal, AbortSignal.timeout(120_000)]),
    });
    if (!response.ok) {
      await response.body?.cancel();
      throw new Error(`HTTP ${response.status}`);
    }
    // MAL records describe malicious packages, outside the CVE review.
    const files = unzipSync(new Uint8Array(await response.arrayBuffer()), {
      filter: ({ name }) => name.endsWith(".json") && !name.startsWith("MAL-"),
    });
    const names = Object.keys(files).sort();
    if (!names.length) throw new Error("Empty vulnerability archive.");
    // ZIP entry order can change between downloads of the same advisories.
    const decoder = new TextDecoder("utf-8", { fatal: true });
    for (const name of names) {
      signal.throwIfAborted();
      const record = osvLeadRecord.parse(
        JSON.parse(decoder.decode(files[name]!)),
      );
      if (!record.withdrawn) yield record;
    }
  } catch (error) {
    signal.throwIfAborted();
    // An OSV 401 or 403 is a lead input failure, not a model authentication error.
    throw new ConfigurationError(
      `Could not load OSV advisories for ${ecosystem} (${errorMessage(error)}).`,
      { cause: error },
    );
  }
}

export function packageKey({ ecosystem, name }: DependencyPackage) {
  return ecosystem + ":" + (ecosystem === "PyPI" ? pythonName(name) : name);
}

// Match a crate by any spelling, but report the name the checkout uses.
function advisoryKey({ ecosystem, name }: DependencyPackage) {
  return ecosystem + ":" + canonicalName(name, ecosystem);
}

export function releaseKey(pin: PackagePin) {
  const version =
    pin.ecosystem === "npm" ? pin.version.replace(/^v/u, "") : pin.version;
  return JSON.stringify([packageKey(pin), version]);
}

type ResolvedPackage = InstalledPackage & { source: string };

export interface DependencyAlert<T extends InstalledPackage = ResolvedPackage> {
  ruleId: string;
  ids: string[];
  versions: string[];
  copies: T[];
  message: { text: string };
  properties: { package: string; advisories: unknown[] };
}

interface MatchedAdvisory {
  key: string;
  record: Pick<
    z.infer<typeof osvLeadRecord>,
    "id" | "aliases" | "summary" | "details"
  >;
  entries: { severity: string; symbols: string[]; pins: InstalledPackage[] }[];
}

export interface InconclusiveComparison {
  key: string;
  version: string;
  id: string;
  aliases: string[];
  affected: Parameters<typeof affectedByOsvEntry>[2];
}

export async function matchDependencies(
  pins: InstalledPackage[],
  signal: AbortSignal,
  request: LeadRequest = fetch,
  onInconclusive?: (comparison: InconclusiveComparison) => void,
) {
  const releases = Map.groupBy(pins, advisoryKey);
  const matches = new Set<InstalledPackage>();
  const advisories: MatchedAdvisory[] = [];
  let inconclusive = 0;
  let inconclusiveExample: string | undefined;
  const ecosystems = new Set(pins.map((pin) => pin.ecosystem));
  for (const ecosystem of [...ecosystems].sort()) {
    for await (const record of fetchAdvisories(ecosystem, signal, request)) {
      const selected = [];
      const undecided = [];
      for (const entry of record.affected ?? []) {
        // One advisory can appear in more than one ecosystem archive.
        if (entry.package?.ecosystem !== ecosystem) continue;
        const versions = releases.get(advisoryKey(entry.package));
        if (!versions) continue;
        const affected = [];
        for (const pin of versions) {
          const match = affectedByOsvEntry(
            ecosystem,
            pin.version,
            entry,
            "release",
          );
          if (match) {
            affected.push(pin);
            matches.add(pin);
          } else if (match === undefined) {
            undecided.push({ key: packageKey(pin), pin, entry });
          }
        }
        if (!affected.length) continue;
        const severity =
          entry.database_specific?.severity ??
          record.database_specific?.severity ??
          "UNRATED";
        const symbols = affectedSymbols(entry);
        for (const [key, pins] of Map.groupBy(affected, packageKey))
          selected.push({
            key,
            severity: severity.toUpperCase(),
            symbols,
            pins,
          });
      }
      // A match in any affected entry settles this release for this advisory.
      for (const { key, pin, entry } of undecided) {
        if (selected.some(({ pins }) => pins.includes(pin))) continue;
        inconclusive++;
        onInconclusive?.({
          key,
          version: pin.version,
          id: record.id,
          aliases: record.aliases ?? [],
          affected: { ranges: entry.ranges, versions: entry.versions },
        });
        inconclusiveExample ??= `${key}@${pin.version} against ${record.id}, ranges ${JSON.stringify(entry.ranges ?? [])}`;
      }
      if (!selected.length) continue;
      // Keep only the fields reviewers need after matching version ranges.
      const { id, aliases, summary, details } = record;
      for (const [key, entries] of Map.groupBy(selected, (entry) => entry.key))
        advisories.push({
          key,
          record: { id, aliases, summary, details },
          entries,
        });
    }
  }

  return {
    matches: [...matches],
    // Native reviewers resolve source in the scan thread after matching.
    advisories,
    inconclusive,
    inconclusiveExample,
    // SARIF export includes every match, even if the package isn't installed.
    versionAlerts: () => dependencyAlerts(advisories, (pin) => pin),
    alerts: (sources: Map<InstalledPackage, string>) =>
      dependencyAlerts(advisories, (pin) => {
        const source = sources.get(pin);
        if (source) return { ...pin, source };
      }),
  };
}

function dependencyAlerts<T extends InstalledPackage & { source?: string }>(
  advisories: MatchedAdvisory[],
  select: (pin: InstalledPackage) => T | undefined,
): DependencyAlert<T>[] {
  const resolved = [];
  for (const { key, record, entries } of advisories) {
    const affected = [];
    const copies = new Map<string, T>();
    for (const { severity, symbols, pins } of entries) {
      const matches = [];
      for (const pin of pins) {
        const copy = select(pin);
        if (!copy) continue;
        copies.set(pin.version, copy);
        matches.push({
          version: pin.version,
          source: copy.source,
          locations: pin.locations,
          ...(pin.lockfiles &&
            (!copy.source || isExternalSource(copy.source)) && {
              lockfiles: pin.lockfiles,
            }),
        });
      }
      if (matches.length) affected.push({ severity, matches, symbols });
    }
    if (!affected.length) continue;
    const versions = [...copies.keys()].sort();
    resolved.push({
      key,
      versions,
      copies: versions.map((version) => copies.get(version)!),
      advisory: { ...record, affected },
    });
  }

  // Group aliases only when they affect the same package and releases.
  const releases = Map.groupBy(resolved, ({ key, versions }) =>
    JSON.stringify([key, versions]),
  );
  const alerts = [];
  for (const group of releases.values()) {
    const { key, versions, copies } = group[0]!;
    const records = group.map((entry) => entry.advisory);
    for (const { ids, advisories } of groupOsvAliases(records)) {
      const ruleId =
        ids.find((id) => id.startsWith("CVE-")) ??
        ids.find((id) => id.startsWith("GHSA-")) ??
        advisories[0]!.id;
      alerts.push({
        ruleId,
        ids,
        versions,
        copies,
        message: { text: advisories[0]!.summary || `${ruleId} affects ${key}` },
        properties: { package: key, advisories },
      });
    }
  }
  return alerts;
}
