import { mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { z } from "zod";
import { installedPackages } from "./installed-packages.js";
import {
  matchDependencies,
  type InconclusiveComparison,
  type LeadRequest,
} from "./dependency-leads.js";
import { errorMessage } from "./errors.js";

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
  const { scanDir, targetPath, contract } = fullScan.parse(scan);
  // Share one download budget across ecosystems to leave time for handoff.
  const signal = AbortSignal.any([parentSignal, AbortSignal.timeout(120_000)]);
  const directory = join(scanDir, "dependency-review");
  try {
    await mkdir(directory, { mode: 0o700 });
  } catch (error) {
    // A repeated launch rejoins the same scan. Never replace its evidence.
    if ((error as NodeJS.ErrnoException).code === "EEXIST") return;
    throw error;
  }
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
    summary = { error: errorMessage(error), warnings };
  }
  await save("index.json", JSON.stringify(summary));
}
