import { lstat, mkdtemp, rename, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { z } from "zod";
import { asRecord } from "./record.js";
import { installedPackages } from "./installed-packages.js";
import {
  matchDependencies,
  type InconclusiveComparison,
  type LeadRequest,
} from "./dependency-leads.js";
import { errorMessage } from "./errors.js";
import { readRegularInputFile } from "./prompt-files.js";
import { withPublicationLock } from "./publication-state.js";
import { nullIfMissingFile } from "./targets.js";

const fullScan = z.object({
  includeDependencies: z.literal(true),
  mode: z.enum(["standard", "deep"]),
  scope: z.literal("."),
  progress: z.object({ status: z.literal("running") }),
  scanDir: z.string().min(1),
  targetPath: z.string().min(1),
  contract: z.object({
    scope: z.object({
      requiredIncludePaths: z.tuple([z.literal(".")]),
      requiredExcludePaths: z.array(z.string()),
      filePaths: z.array(z.string()).length(0).nullish(),
    }),
  }),
});

/** Run once at native launch, using the workbench's saved target and exclusions. */
export async function prepareDependencyReview(
  scan: Record<string, unknown>,
  parentSignal: AbortSignal,
  request: LeadRequest = fetch,
): Promise<void> {
  const target = fullScan.parse(scan);
  parentSignal.throwIfAborted();
  const { scanDir } = target;
  const name = "dependency-review";
  const directory = join(scanDir, name);
  // Other MCP processes may join this scan. Publish the index and its files
  // together, so a disconnected producer cannot leave a partial review.
  await withPublicationLock(scanDir, name, parentSignal, async () => {
    const existing = await lstat(directory).catch(nullIfMissingFile);
    if (existing) {
      if (!existing.isDirectory())
        throw new Error("Dependency review must be a directory.");
      // Older launches wrote the index last, directly into the directory.
      const summary = asRecord(
        JSON.parse(
          await readRegularInputFile(join(directory, "index.json"), scanDir),
        ),
      );
      if (
        !Array.isArray(summary?.["index"]) &&
        typeof summary?.["error"] !== "string"
      )
        throw new Error("Incomplete dependency review index.");
      return;
    }
    const staged = await mkdtemp(join(scanDir, `.${name}-`));
    try {
      await writeDependencyReview(staged, target, parentSignal, request);
      parentSignal.throwIfAborted();
      await rename(staged, directory);
    } catch (error) {
      await rm(staged, { recursive: true, force: true });
      throw error;
    }
  });
}

async function writeDependencyReview(
  directory: string,
  { targetPath, contract }: z.infer<typeof fullScan>,
  parentSignal: AbortSignal,
  request: LeadRequest,
) {
  // Share one download budget across ecosystems to leave time for handoff.
  const signal = AbortSignal.any([parentSignal, AbortSignal.timeout(120_000)]);
  const save = (name: string, body: string) =>
    writeFile(join(directory, name), body, { flag: "wx", mode: 0o600 });
  const saveJsonl = (name: string, rows: object[]) =>
    save(name, rows.map((row) => JSON.stringify(row) + "\n").join(""));
  const warnings: string[] = [];
  let summary;
  try {
    const packages = await installedPackages({
      repository: targetPath,
      excludePaths: contract.scope.requiredExcludePaths,
      signal,
      warn: (message) => warnings.push(message),
    });
    // Each OSV archive covers one ecosystem. Keep completed lookups even
    // if a later archive is unavailable or the download budget expires.
    const ecosystems = Map.groupBy(packages, (pin) => pin.ecosystem);
    const checked = [];
    const failures = [];
    for (const ecosystem of [...ecosystems.keys()].sort()) {
      try {
        signal.throwIfAborted();
        const gaps: InconclusiveComparison[] = [];
        const { matches, advisories } = await matchDependencies(
          ecosystems.get(ecosystem)!,
          signal,
          request,
          (gap) => gaps.push(gap),
        );
        checked.push({ matches, advisories, gaps });
      } catch (error) {
        parentSignal.throwIfAborted();
        failures.push(`${ecosystem}: ${errorMessage(error)}`);
      }
    }
    if (!checked.length && failures.length)
      throw new Error(failures.join("\n"));
    warnings.push(...failures);
    const matches = checked.flatMap((row) => row.matches);
    const advisories = checked.flatMap((row) => row.advisories);
    const gaps = checked.flatMap((row) => row.gaps);
    const byPackage = Map.groupBy(advisories, (row) => row.key);
    const index = [];
    for (const [key, packageAdvisories] of byPackage) {
      parentSignal.throwIfAborted();
      const rows = packageAdvisories.flatMap(({ entries, record }) => {
        const installed = entries
          .map((entry) => ({
            ...entry,
            pins: entry.pins.filter((pin) => pin.locations.length),
          }))
          .filter((entry) => entry.pins.length);
        return installed.length ? [{ record, entries: installed }] : [];
      });
      if (!rows.length) continue;
      // Never use external identifiers as paths.
      const ordinal: number = index.length + 1;
      const file = `${ordinal}.jsonl`;
      const catalog = `${ordinal}.catalog.jsonl`;
      const previews = rows.map(
        ({ record: { id, aliases, summary }, entries }, i) => ({
          line: i + 1,
          id,
          aliases,
          summary,
          symbols: [...new Set(entries.flatMap((entry) => entry.symbols))],
        }),
      );
      await saveJsonl(file, rows);
      await saveJsonl(catalog, previews);
      index.push({ key, file, catalog, records: rows.length });
    }
    const inconclusiveFile = gaps.length ? "inconclusive.jsonl" : undefined;
    if (inconclusiveFile) await saveJsonl(inconclusiveFile, gaps);
    summary = {
      versions: packages.length,
      matched: matches.length,
      index,
      missing: matches.filter((pin) => !pin.locations.length),
      warnings,
      inconclusive: gaps.length,
      inconclusiveFile,
    };
  } catch (error) {
    parentSignal.throwIfAborted();
    summary = { error: errorMessage(error), warnings };
  }
  await save("index.json", JSON.stringify(summary));
}
