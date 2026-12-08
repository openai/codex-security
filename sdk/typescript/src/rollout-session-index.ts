import { randomUUID } from "node:crypto";
import { constants } from "node:fs";
import { lstat, mkdir, open, unlink, type FileHandle } from "node:fs/promises";
import { setTimeout as delay } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import { join, resolve } from "node:path";
import { z } from "zod";
import { CodexSecurityError } from "./errors.js";
import {
  requireSecureCredentialHome,
  runCodexCommand,
  requirePrivateOutputDirectory,
  requireTrustedRolloutArtifacts,
  validatePreparedOutputDir,
} from "./runtime.js";
import { readRegularInputFile } from "./prompt-files.js";
import type { ScanRolloutSession } from "./rollout-capture.js";
import { nullIfMissingFile } from "./targets.js";
import { compareTimestamps } from "./timestamps.js";
import { notify } from "./value.js";

export const ROLLOUT_SESSION_INDEX_RELATIVE_PATH =
  "artifacts/rollout-sessions/index.json";

const id = z.string().regex(/^[A-Za-z0-9][A-Za-z0-9._:-]*$/u);
const timestamp = z.iso.datetime();
const segment = z.strictObject({
  startedAt: timestamp,
  path: z
    .string()
    .regex(/^events-[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\.jsonl$/u),
});
const sessionEntry = z.strictObject({
  attribution: z.enum(["recorded", "inferred"]).optional(),
  threadId: id,
  parentThreadId: id.nullable(),
  eventSegments: z.array(segment).optional(),
});
const indexSchema = z.strictObject({
  schemaVersion: z.literal(1),
  scanId: id,
  rootThreadIds: z.array(id),
  sessions: z.array(sessionEntry),
});
export type RolloutSessionIndex = z.infer<typeof indexSchema>;

function requireUnique(items: string[]): void {
  if (new Set(items).size !== items.length) {
    throw new CodexSecurityError(
      "Duplicate identifier or event file in the rollout session index.",
    );
  }
}

async function privateRolloutFile(path: string) {
  const metadata = await lstat(path, { bigint: true });
  if (!metadata.isFile() || metadata.nlink !== 1n)
    throw new CodexSecurityError("Invalid rollout session file.");
  requirePrivateOutputDirectory(
    { uid: Number(metadata.uid), mode: Number(metadata.mode) },
    path,
  );
  return metadata;
}

async function readIndex(
  root: string,
  scanId: string,
): Promise<RolloutSessionIndex | null> {
  const artifacts = join(root, "artifacts");
  const parent = await lstat(artifacts).catch(nullIfMissingFile);
  if (parent === null) return null;
  if (!parent.isDirectory())
    throw new CodexSecurityError("Rollout artifacts must be a real directory.");
  const directory = join(artifacts, "rollout-sessions");
  const saved = await lstat(directory).catch(nullIfMissingFile);
  if (saved === null) return null;
  if (!saved.isDirectory())
    throw new CodexSecurityError("Rollout sessions must be a real directory.");
  requireTrustedRolloutArtifacts(await lstat(root), parent, artifacts);
  requirePrivateOutputDirectory(saved, directory);
  return readSavedIndex(directory, scanId);
}

async function readSavedIndex(directory: string, scanId: string) {
  const path = join(directory, "index.json");
  const metadata = await privateRolloutFile(path).catch(nullIfMissingFile);
  if (!metadata) return null;
  const contents = await readRegularInputFile(path, directory, metadata);
  const index = indexSchema.parse(JSON.parse(contents));
  if (index.scanId !== scanId)
    throw new CodexSecurityError(
      "The rollout session index belongs to another scan.",
    );
  requireUnique(index.rootThreadIds);
  requireUnique(index.sessions.map(({ threadId }) => threadId));
  const eventPaths: string[] = [];
  for (const session of index.sessions) {
    const available = [];
    let previous: string | undefined;
    for (const segment of session.eventSegments ?? []) {
      if (previous && compareTimestamps(previous, segment.startedAt) >= 0)
        throw new CodexSecurityError(
          "Rollout event segments must have distinct, chronological invocation times.",
        );
      previous = segment.startedAt;
      eventPaths.push(segment.path);
      const file = join(directory, segment.path);
      if (await privateRolloutFile(file).catch(nullIfMissingFile))
        available.push(segment);
    }
    if (available.length) session.eventSegments = available;
    else delete session.eventSegments;
  }
  requireUnique(eventPaths);
  return index;
}

export async function readRolloutSessionIndex(
  scanDir: string,
  scanId: string,
): Promise<RolloutSessionIndex | null> {
  const root = await validatePreparedOutputDir(
    resolve(scanDir),
    undefined,
    true,
  ).catch(nullIfMissingFile);
  return root === null ? null : readIndex(root, scanId);
}

// Unlink the empty spool before writing anything private. Only the open
// descriptor passed to the publisher can access it, even if a writer exits.
async function openEventSpool(stateDirectory: string) {
  const directory = join(stateDirectory, "rollout-spool");
  await mkdir(directory, { recursive: true, mode: 0o700 });
  await requireSecureCredentialHome(directory);
  const path = join(directory, `events-${randomUUID()}.tmp`);
  const file = await open(path, "wx+", 0o600);
  try {
    await unlink(path);
    return file;
  } catch (error) {
    await file.close();
    throw error;
  }
}

// Hold an open handle from registration to publication. Otherwise deletion
// and recreation can recycle the very inode the publisher must check.
export function pinRolloutDirectory(scanDir: string) {
  return open(
    scanDir,
    constants.O_RDONLY |
      (constants.O_DIRECTORY ?? 0) |
      (constants.O_NOFOLLOW ?? 0),
  );
}

interface RolloutInvocation {
  scanId: string;
  startedAt: string;
  rootThreadIds: readonly string[];
}

interface WriteRolloutSessionOptions extends RolloutInvocation {
  scanDir: string;
  sessions: readonly ScanRolloutSession[];
  expectedDirectory: FileHandle;
  stateDirectory: string;
  retainEvents?: boolean;
  signal?: AbortSignal;
  onWarning?: (message: string) => void;
}

export const ROLLOUT_PUBLISH_BUSY = 75;
export type ByteRange = { start: number; end: number };
type StagedSession = Omit<ScanRolloutSession, "events"> & { range?: ByteRange };
export type Publication = RolloutInvocation & { sessions: StagedSession[] };

function hasSegment(
  entry: RolloutSessionIndex["sessions"][number] | undefined,
  startedAt: string,
) {
  return entry?.eventSegments?.some(
    (segment) => compareTimestamps(segment.startedAt, startedAt) === 0,
  );
}

// Called from the publisher's pinned working directory with its writer lock held.
export async function mergeRolloutPublication(publication: Publication) {
  const { scanId, startedAt, rootThreadIds, sessions } = publication;
  const previous = await readSavedIndex(".", scanId);
  const entries = new Map(
    previous?.sessions.map((entry) => [entry.threadId, entry]),
  );
  const pending: (ByteRange & { filename: string })[] = [];
  for (const { threadId, parentThreadId, attribution, range } of sessions) {
    const entry = entries.get(threadId) ?? { threadId, parentThreadId };
    if (entry.parentThreadId !== parentThreadId)
      throw new CodexSecurityError(
        "The rollout session parent changed for an existing thread.",
      );
    if (attribution && entry.attribution !== "recorded")
      entry.attribution = attribution;
    entries.set(threadId, entry);
    if (range && !hasSegment(entry, startedAt)) {
      const filename = `events-${randomUUID()}.jsonl`;
      const segments = (entry.eventSegments ??= []);
      segments.push({ startedAt, path: filename });
      segments.sort((a, b) => compareTimestamps(a.startedAt, b.startedAt));
      pending.push({ ...range, filename });
    }
  }
  const index = indexSchema.parse({
    schemaVersion: 1,
    scanId,
    rootThreadIds: [
      ...new Set([...(previous?.rootThreadIds ?? []), ...rootThreadIds]),
    ],
    sessions: [...entries.values()],
  });
  return { pending, contents: JSON.stringify(index) + "\n" };
}

export async function writeRolloutSessionIndex(
  options: WriteRolloutSessionOptions,
): Promise<string> {
  const { scanDir, scanId, startedAt, rootThreadIds, sessions, retainEvents } =
    options;
  const root = await validatePreparedOutputDir(
    resolve(scanDir),
    undefined,
    true,
  );
  requireUnique(sessions.map(({ threadId }) => threadId));
  const capture = retainEvents && timestamp.safeParse(startedAt).success;
  if (retainEvents && !capture)
    notify(() =>
      options.onWarning?.(
        "Could not retain rollout events with an invalid invocation time.",
      ),
    );
  // Only a hint to avoid reading an already saved stream. Another publisher
  // may replace the index as we read it, so merge/validate again under lock.
  const previous = capture
    ? await readIndex(root, scanId).catch(() => null)
    : null;
  const saved = new Map(
    previous?.sessions.map((entry) => [entry.threadId, entry]),
  );
  const staged: StagedSession[] = [];
  let spool: FileHandle | undefined;
  try {
    for (const source of sessions) {
      const { threadId, parentThreadId, attribution } = source;
      const entry: StagedSession = { threadId, parentThreadId, attribution };
      staged.push(entry);
      if (!capture || hasSegment(saved.get(threadId), startedAt)) continue;
      try {
        // A failed stream can leave unpublished bytes between complete segments.
        const start = (await spool?.stat())?.size ?? 0;
        for await (const event of source.events()) {
          spool ??= await openEventSpool(options.stateDirectory);
          await spool.writeFile(JSON.stringify(event) + "\n");
        }
        const end = (await spool?.stat())?.size ?? 0;
        if (end > start) entry.range = { start, end };
      } catch {
        notify(() =>
          options.onWarning?.(
            `Could not retain rollout events for thread ${threadId}.`,
          ),
        );
      }
    }
    const publication: Publication = {
      scanId,
      startedAt,
      rootThreadIds,
      sessions: staged,
    };
    const input = JSON.stringify(publication);
    const fds = [options.expectedDirectory.fd];
    if (spool) fds.push(spool.fd);
    while (true) {
      const result = await runCodexCommand(
        { command: process.execPath },
        [fileURLToPath(new URL("./rollout-publish.js", import.meta.url)), root],
        { SystemRoot: process.env["SystemRoot"] },
        input,
        undefined,
        {
          cwd: fileURLToPath(new URL(".", import.meta.url)),
          extraInputFds: fds,
        },
      );
      if (result.success)
        return join(root, ROLLOUT_SESSION_INDEX_RELATIVE_PATH);
      if (result.exitCode !== ROLLOUT_PUBLISH_BUSY)
        throw new CodexSecurityError(
          result.stderr || "Could not publish the rollout index.",
        );
      // Even canceled scans may publish if the first attempt is uncontended.
      await delay(25, undefined, { signal: options.signal });
    }
  } finally {
    await spool?.close();
  }
}
