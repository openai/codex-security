import { lstat, mkdtemp, rename, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { z } from "zod";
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
  mode: z.literal("standard"),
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
  const name = "dependency-review";
  const directory = join(target.scanDir, name);
  // Other MCP processes may join this scan. Publish the index and its files
  // together, so a disconnected producer cannot leave a partial review.
  await withPublicationLock(target.scanDir, name, parentSignal, async () => {
    const existing = await lstat(directory).catch(nullIfMissingFile);
    if (existing) {
      if (!existing.isDirectory())
        throw new Error("Dependency review must be a directory.");
      // Older launches wrote the index last, directly into the directory.
      const summary = JSON.parse(
        await readRegularInputFile(
          join(directory, "index.json"),
          target.scanDir,
        ),
      );
      if (!Array.isArray(summary?.index) && typeof summary?.error !== "string")
        throw new Error("Incomplete dependency review index.");
      return;
    }
    const staged = await mkdtemp(join(target.scanDir, ".dependency-review-"));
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
    const gaps: InconclusiveComparison[] = [];
    const { matches, advisories, inconclusive } = await matchDependencies(
      packages,
      signal,
      request,
      (gap) => gaps.push(gap),
    );
    const missing = matches.filter((pin) => !pin.locations.length);
    const byPackage = Map.groupBy(advisories, (row) => row.key);
    const index = [];
    for (const [key, packageAdvisories] of byPackage) {
      signal.throwIfAborted();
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
      missing,
      warnings,
      inconclusive,
      inconclusiveFile,
    };
  } catch (error) {
    parentSignal.throwIfAborted();
    summary = { error: errorMessage(error), warnings };
  }
  await save("index.json", JSON.stringify(summary));
}
