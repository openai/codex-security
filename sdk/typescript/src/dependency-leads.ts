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
import { type DependencyPackage, pythonName } from "./validation/package.js";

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

// MAL records describe malicious packages, outside the CVE review.
const isAdvisory = (name: string) =>
  name.endsWith(".json") && !name.startsWith("MAL-");

// Yields the directory of a ZIP archive, then the parts that hold advisories.
// The caller fills in each range before asking for the next.
function* advisoryRanges(archive: Buffer) {
  const end = archive.lastIndexOf("PK\x05\x06");
  if (end < 0) return;
  let directory = archive.readUInt32LE(end + 16);
  // Archives with more than 65,535 records, such as npm's, use ZIP64.
  if (archive.readUInt32LE(end - 20) === 0x07064b50) {
    const record = Number(archive.readBigUInt64LE(end - 12));
    directory = Number(archive.readBigUInt64LE(record + 48));
  }
  yield { start: directory, end };

  const entries: { name: string; start: number }[] = [];
  let at = directory;
  while (archive.readUInt32LE(at) === 0x02014b50) {
    const extra = at + 46 + archive.readUInt16LE(at + 28);
    entries.push({
      name: archive.toString("utf8", at + 46, extra),
      start: archive.readUInt32LE(at + 42),
    });
    at = extra + archive.readUInt16LE(at + 30) + archive.readUInt16LE(at + 32);
  }
  entries.sort((a, b) => a.start - b.start);
  const ranges: { start: number; end: number }[] = [];
  for (const [i, { name, start }] of entries.entries()) {
    if (!isAdvisory(name)) continue;
    const end = entries[i + 1]?.start ?? directory;
    const last = ranges.at(-1);
    // Reading across a small gap is faster than another request.
    if (last && start - last.end < 1_000_000) last.end = end;
    else ranges.push({ start, end });
  }
  yield* ranges;
}

// Most of npm's archive is MAL records. Read only the parts that hold
// advisories and leave the rest empty. These parts are the same for every
// project, so the requests reveal nothing about its packages.
async function fetchArchive(get: (range: string) => Promise<Response>) {
  // A ZIP archive ends with a 22-byte record and up to 65,535 bytes of comment.
  const length = 65_557;
  const tail = await get(`-${length}`);
  // A proxy can ignore the range and send the whole archive.
  if (tail.status !== 206) return Buffer.from(await tail.arrayBuffer());
  const size = Number(tail.headers.get("content-range")?.split("/")[1]);
  const archive = Buffer.alloc(size);
  // Every part must be the exact range, from the same version of the archive.
  const add = async (part: Response, start: number, end: number) => {
    if (
      part.headers.get("etag") !== tail.headers.get("etag") ||
      part.headers.get("content-range") !== `bytes ${start}-${end - 1}/${size}`
    ) {
      await part.body?.cancel();
      throw new Error("Unexpected range response.");
    }
    const bytes = Buffer.from(await part.arrayBuffer());
    if (bytes.length !== end - start) throw new Error("Incomplete range.");
    bytes.copy(archive, start);
  };
  await add(tail, size - length, size);
  for (const { start, end } of advisoryRanges(archive))
    await add(await get(`${start}-${end - 1}`), start, end);
  return archive;
}

// Download by ecosystem so private package names and versions stay local.
async function* fetchAdvisories(
  ecosystem: string,
  signal: AbortSignal,
  request: LeadRequest,
) {
  const url = `https://osv-vulnerabilities.storage.googleapis.com/${ecosystem}/all.zip`;
  const deadline = AbortSignal.any([signal, AbortSignal.timeout(120_000)]);
  const get = async (range?: string) => {
    const response = await request(url, {
      ...(range && { headers: { range: `bytes=${range}` } }),
      redirect: "error",
      signal: deadline,
    });
    if (!response.ok) {
      await response.body?.cancel();
      throw new Error(`HTTP ${response.status}`);
    }
    return response;
  };
  const unzip = (archive: Uint8Array) =>
    unzipSync(archive, { filter: ({ name }) => isAdvisory(name) });
  try {
    const files = await fetchArchive(get)
      .then(unzip)
      .catch(async () => {
        deadline.throwIfAborted();
        // Ranges only save time. If one fails, read the whole archive.
        return unzip(new Uint8Array(await (await get()).arrayBuffer()));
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
  const releases = Map.groupBy(pins, packageKey);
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
        const key = packageKey(entry.package);
        const versions = releases.get(key);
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
            undecided.push({ key, pin, entry });
          }
        }
        if (!affected.length) continue;
        const severity =
          entry.database_specific?.severity ??
          record.database_specific?.severity ??
          "UNRATED";
        selected.push({
          key,
          severity: severity.toUpperCase(),
          symbols: affectedSymbols(entry),
          pins: affected,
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
