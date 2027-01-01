import { hash } from "node:crypto";
import { lstat, readdir, realpath } from "node:fs/promises";
import { join } from "node:path";
import { z } from "zod";
import { commandGitProtectionRoots } from "./local-git-metadata.js";
import { readRegularInputFile } from "./prompt-files.js";
import { withPublicationLock, writeAtomicJson } from "./publication-state.js";
import {
  type ProcessEnvironment,
  codexSecurityStateDirectory,
  prepareScanRegistrationOutput,
  requireOutputDirectoryOwnership,
  requireOutputOutsideRepositories,
  requirePrivateOutputDirectory,
  validateDirectoryLinks,
  validatePreparedOutputDir,
} from "./runtime.js";
import { nullIfMissingFile } from "./targets.js";

// Earlier assessments could infer a match from issue membership or keywords.
// Before version 8, a duplicate of an open issue was saved as discarded.
// Require explicit refresh for versions before these fixes.
export const continuumAssessmentVersion = 8;
const versions = { continuum: continuumAssessmentVersion, tenzai: 1 };
type Provider = keyof typeof versions;
export type AssessmentStore = Awaited<ReturnType<typeof assessmentStore>>;

// Older entries omit host times and preserve file order.
const hostTime = z
  .number()
  .refine((ms) => Number.isFinite(new Date(ms).getTime()))
  .optional();
const entry = z.object({
  environmentId: z.string(),
  record: z.object({ itemId: z.string() }),
  requestedAt: hostTime,
  completedAt: hostTime,
});
type Entry = z.infer<typeof entry>;
const snapshot = z.object({
  schemaVersion: z.number(),
  repositoryPath: z.string(),
  scanId: z.string(),
  entries: z.array(entry).min(1),
  checksum: z.string(),
});
const digest = (value: string) => hash("sha256", value);

function snapshotName(itemId: string, environmentId: string) {
  return `${digest(itemId)}.${digest(environmentId)}.json`;
}

/** One store per operation. Most scans have no assessment; discover Git metadata
 * only after locating a candidate or when preparing to write. */
export async function assessmentStore(
  environment: ProcessEnvironment,
  scanId: string,
  selectedRepository: string,
) {
  if (!/^[a-zA-Z0-9_-]+$/.test(scanId)) throw new Error("Invalid scan ID.");
  const state = codexSecurityStateDirectory(environment);
  const repositoryPath = await realpath(selectedRepository);
  const key = digest(JSON.stringify([repositoryPath, scanId]));
  const cli = (provider: Provider) =>
    join(state, `cli-${provider}-v${versions[provider]}-${key}`);
  const plugin = join(state, "validation-providers");
  const windows = process.platform === "win32";
  let gitRoots: Promise<string[]> | undefined;
  let pluginDirectory: Promise<string> | undefined;

  async function directory(path: string, create = false) {
    gitRoots ??= commandGitProtectionRoots(repositoryPath, environment);
    const roots = [repositoryPath, ...(await gitRoots)];
    const check = (location: string) =>
      requireOutputOutsideRepositories(roots, location, "state");
    check(path);
    await validateDirectoryLinks(path, check);
    const prepared = create
      ? await prepareScanRegistrationOutput(
          path,
          scanId,
          undefined,
          check,
          true,
        )
      : await validatePreparedOutputDir(path, check, true);
    if (!windows) {
      const metadata = await lstat(prepared);
      if (path !== plugin) requirePrivateOutputDirectory(metadata, prepared);
      else if (metadata.mode & 0o022) throw new Error("Writable plugin cache.");
    }
    return prepared;
  }

  async function read(path: string) {
    const metadata = await lstat(path, { bigint: true });
    requireOutputDirectoryOwnership({ uid: Number(metadata.uid) }, path);
    if (metadata.nlink !== 1n || (!windows && metadata.mode & 0o022n))
      throw new Error("Untrusted assessment file.");
    return readRegularInputFile(path, null, metadata);
  }

  async function readPlugin(suffix: string): Promise<unknown> {
    try {
      const name = scanId + suffix;
      if (!(await lstat(join(plugin, name)).catch(nullIfMissingFile)))
        return undefined;
      const prepared = await (pluginDirectory ??= directory(plugin));
      return JSON.parse(await read(join(prepared, name)));
    } catch {
      // An invalid binding must stay distinct from a missing one.
      return null;
    }
  }

  async function readEntries(
    provider: Provider,
    dir: string,
    name: string,
    itemId: string,
  ) {
    const saved: unknown = JSON.parse(await read(join(dir, name)));
    // Check the original in place to preserve provider fields and checksum order.
    if (
      !snapshot.validate(saved) ||
      saved.schemaVersion !== versions[provider] ||
      saved.repositoryPath !== repositoryPath ||
      saved.scanId !== scanId ||
      digest(JSON.stringify(saved.entries)) !== saved.checksum ||
      saved.entries.some(
        (entry) =>
          entry.record.itemId !== itemId ||
          snapshotName(itemId, entry.environmentId) !== name,
      )
    )
      throw new Error("Invalid assessment snapshot.");
    return saved.entries;
  }

  return {
    repository: selectedRepository,
    readPlugin,

    /** Save in explicit validation order, including a return to an earlier
     * submission. Concurrent partial selections must retain each other's results. */
    async writeSnapshots(
      provider: Provider,
      environmentId: string,
      records: readonly { itemId: string }[],
      requestedAt: number,
    ) {
      const completedAt = performance.timeOrigin + performance.now();
      const dir = await directory(cli(provider), true);
      await withPublicationLock(dir, "snapshots", undefined, async () => {
        for (const record of records) {
          const name = snapshotName(record.itemId, environmentId);
          const entries =
            (await readEntries(provider, dir, name, record.itemId).catch(
              nullIfMissingFile,
            )) ?? [];
          const raw = JSON.stringify(record);
          const index = entries.findIndex(
            (entry) => JSON.stringify(entry.record) === raw,
          );
          const prior = entries[index];
          // A late duplicate can extend the overlap with a workbench poll,
          // but cannot move a newer request backwards in time.
          const end = Math.max(completedAt, prior?.completedAt ?? 0);
          if (prior && (prior.requestedAt ?? 0) > requestedAt)
            prior.completedAt = end;
          else {
            if (prior) entries.splice(index, 1);
            entries.push({
              environmentId,
              record,
              requestedAt,
              completedAt: end,
            });
            entries.sort((a, b) => (a.requestedAt ?? 0) - (b.requestedAt ?? 0));
          }
          await writeAtomicJson(join(dir, name), {
            schemaVersion: versions[provider],
            repositoryPath,
            scanId,
            entries,
            checksum: digest(JSON.stringify(entries)),
          });
        }
      });
    },

    async readSnapshots(
      provider: Provider,
      requested: ReadonlySet<string>,
      environmentId?: string,
    ) {
      const records = new Map<string, Entry[] | null>();
      const path = cli(provider);
      if (!(await lstat(path).catch(nullIfMissingFile))) return records;
      const dir = await directory(path);
      const byHash = new Map([...requested].map((id) => [digest(id), id]));
      const destination = environmentId && digest(environmentId);
      for (const name of await readdir(dir)) {
        const [occurrence, environmentHash] = name.split(".");
        const itemId = byHash.get(occurrence!);
        if (
          !itemId ||
          (destination && environmentHash !== destination) ||
          !name.endsWith(".json")
        )
          continue;
        const batch = records.get(itemId);
        if (batch === null) continue;
        try {
          const entries = await readEntries(provider, dir, name, itemId);
          records.set(itemId, batch ? batch.concat(entries) : entries);
        } catch {
          // Corruption can conceal a conflict for this occurrence in either cache.
          records.set(itemId, null);
        }
      }
      return records;
    },
  };
}
