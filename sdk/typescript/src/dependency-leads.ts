import { unzipSync } from "fflate";
import { z } from "zod";
import { ConfigurationError, errorMessage } from "./errors.js";
import {
  affectedByOsvEntry,
  affectedSymbols,
  osvLeadRecord,
} from "./exploitability/advisory.js";
import {
  type DependencyPackage,
  pythonName,
} from "./exploitability/package.js";

export const packagePin = z.object({
  ecosystem: z.enum(["npm", "PyPI", "Go", "crates.io", "Maven"]),
  name: z.string().trim().min(1),
  version: z.string().trim().min(1),
});
export type PackagePin = z.infer<typeof packagePin>;
export type InstalledPackage = PackagePin & { locations: string[] };
export type LeadRequest = (url: string, init: RequestInit) => Promise<Response>;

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
      `Could not load OSV advisories for ${ecosystem} (${errorMessage(error)}). ` +
        "To use a SARIF 2.1.0 report, replace --include-dependencies with --leads ./advisories.sarif and omit --on-lead-resolution-failure.",
      { cause: error },
    );
  }
}

export function packageKey({ ecosystem, name }: DependencyPackage) {
  return ecosystem + ":" + (ecosystem === "PyPI" ? pythonName(name) : name);
}

export interface DependencyAlert {
  ruleId: string;
  versions: string[];
  message: { text: string };
  properties: { package: string; advisories: unknown[] };
}

interface MatchedAdvisory {
  key: string;
  record: z.infer<typeof osvLeadRecord>;
  entries: { severity: string; symbols: string[]; pins: InstalledPackage[] }[];
}

export async function matchDependencies(
  pins: InstalledPackage[],
  signal: AbortSignal,
  request: LeadRequest = fetch,
) {
  const releases = Map.groupBy(pins, packageKey);
  const matches = new Set<InstalledPackage>();
  const advisories: MatchedAdvisory[] = [];
  const ecosystems = new Set(pins.map((pin) => pin.ecosystem));
  for (const ecosystem of [...ecosystems].sort()) {
    for await (const record of fetchAdvisories(ecosystem, signal, request)) {
      const selected = [];
      for (const entry of record.affected ?? []) {
        // One advisory can appear in more than one ecosystem archive.
        if (entry.package?.ecosystem !== ecosystem) continue;
        const key = packageKey(entry.package);
        const versions = releases.get(key);
        if (!versions) continue;
        const severity = (
          entry.database_specific?.severity ??
          record.database_specific?.severity ??
          "UNRATED"
        ).toUpperCase();
        const symbols = affectedSymbols(entry);
        const highSeverity = severity === "CRITICAL" || severity === "HIGH";
        const unratedWithSymbols = severity === "UNRATED" && symbols.length > 0;
        if (!highSeverity && !unratedWithSymbols) continue;
        const affected = versions.filter((pin) =>
          affectedByOsvEntry(ecosystem, pin.version, entry),
        );
        if (!affected.length) continue;
        for (const pin of affected) matches.add(pin);
        selected.push({ key, severity, symbols, pins: affected });
      }
      for (const [key, entries] of Map.groupBy(selected, (entry) => entry.key))
        advisories.push({ key, record, entries });
    }
  }

  return {
    matches: [...matches],
    alerts: (sources: Map<InstalledPackage, string>) =>
      dependencyAlerts(advisories, sources),
  };
}

function dependencyAlerts(
  advisories: MatchedAdvisory[],
  sources: Map<InstalledPackage, string>,
) {
  const results = new Map<string, DependencyAlert>();
  for (const { key, record, entries } of advisories) {
    const affected = [];
    const versions = new Set<string>();
    for (const { severity, symbols, pins } of entries) {
      const matches = [];
      for (const pin of pins) {
        const source = sources.get(pin);
        if (!source) continue;
        versions.add(pin.version);
        matches.push({
          version: pin.version,
          source,
          locations: pin.locations,
        });
      }
      if (matches.length) affected.push({ severity, matches, symbols });
    }
    if (!affected.length) continue;

    // Group aliases only when they affect the same package and versions.
    const ids = [record.id, ...record.aliases].sort();
    const ruleId =
      ids.find((id) => id.startsWith("CVE-")) ??
      ids.find((id) => id.startsWith("GHSA-")) ??
      record.id;
    const releases = [...versions].sort();
    const group = JSON.stringify([key, releases, ruleId]);
    const result: DependencyAlert = results.get(group) ?? {
      ruleId,
      versions: releases,
      message: { text: record.summary || `${ruleId} affects ${key}` },
      properties: { package: key, advisories: [] },
    };
    result.properties.advisories.push({
      id: record.id,
      aliases: record.aliases,
      summary: record.summary,
      details: record.details,
      affected,
    });
    results.set(group, result);
  }
  return [...results.values()];
}
