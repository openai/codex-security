import { randomUUID } from "node:crypto";
import { constants } from "node:fs";
import { lstat, mkdir, open, unlink, type FileHandle } from "node:fs/promises";
import { tmpdir } from "node:os";
import { fileURLToPath } from "node:url";
import { join, resolve } from "node:path";
import { z } from "zod";
import { CodexSecurityError } from "./errors.js";
import {
  acquireCodexSecurityCredentialHomeLock,
  runCodexCommand,
  requirePrivateOutputDirectory,
  requireTrustedRolloutArtifacts,
  validatePreparedOutputDir,
} from "./runtime.js";
import { readRegularInputFile } from "./prompt-files.js";
import type { ScanRolloutSession } from "./scan-logs.js";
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
  const eventPaths = index.sessions.flatMap(({ eventSegments = [] }) => {
    for (let i = 1; i < eventSegments.length; i++) {
      if (
        compareTimestamps(
          eventSegments[i - 1]!.startedAt,
          eventSegments[i]!.startedAt,
        ) >= 0
      )
        throw new CodexSecurityError(
          "Rollout event segments must have distinct, chronological invocation times.",
        );
    }
    return eventSegments.map(({ path }) => path);
  });
  requireUnique(eventPaths);
  for (const filename of eventPaths)
    await privateRolloutFile(join(directory, filename));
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
async function openEventSpool(directory: string) {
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

interface WriteRolloutSessionOptions {
  scanDir: string;
  scanId: string;
  startedAt: string;
  rootThreadIds: readonly string[];
  sessions: readonly ScanRolloutSession[];
  expectedDirectory?: FileHandle;
  stateDirectory?: string;
  retainEvents?: boolean;
  signal?: AbortSignal;
  onWarning?: (message: string) => void;
}

export async function writeRolloutSessionIndex(
  options: WriteRolloutSessionOptions,
): Promise<string> {
  if (options.expectedDirectory)
    return writePinnedRolloutIndex(options, options.expectedDirectory);
  const handle = await pinRolloutDirectory(options.scanDir);
  try {
    return await writePinnedRolloutIndex(options, handle);
  } finally {
    await handle.close();
  }
}

async function writePinnedRolloutIndex(
  options: WriteRolloutSessionOptions,
  handle: FileHandle,
): Promise<string> {
  const { scanDir, scanId, rootThreadIds, sessions } = options;
  const directory = await handle.stat({ bigint: true });
  if (!directory.isDirectory() || directory.ino === 0n)
    throw new CodexSecurityError("Cannot identify the scan output directory.");
  const identity = `${directory.dev}-${directory.ino}`;
  const root = await validatePreparedOutputDir(
    resolve(scanDir),
    undefined,
    true,
  );
  const path = join(root, ROLLOUT_SESSION_INDEX_RELATIVE_PATH);
  // Resume and terminal callbacks can overlap across SDK processes.
  // An archive can rename the scan directory while its exporter is paused.
  const stateRoot = options.stateDirectory ?? tmpdir();
  const writerState = join(
    stateRoot,
    `codex-rollout-writer-${process.getuid?.() ?? "user"}-${identity}`,
  );
  await mkdir(writerState, { recursive: true, mode: 0o700 });
  // A canceled scan can still publish diagnostics when the writer is available.
  const release = await acquireCodexSecurityCredentialHomeLock(
    writerState,
    options.signal,
    { allowImmediateAcquisitionOnAbort: true },
  );
  try {
    const previous = await readIndex(root, scanId);
    requireUnique(sessions.map(({ threadId }) => threadId));
    const entries = new Map(
      previous?.sessions.map((entry) => [entry.threadId, entry]),
    );
    for (const { threadId, parentThreadId, attribution } of sessions) {
      const saved = entries.get(threadId);
      if (saved && saved.parentThreadId !== parentThreadId) {
        throw new CodexSecurityError(
          "The rollout session parent changed for an existing thread.",
        );
      }
      const entry = saved ?? { threadId, parentThreadId };
      if (attribution && entry.attribution !== "recorded")
        entry.attribution = attribution;
      entries.set(threadId, entry);
    }
    const index = {
      schemaVersion: 1,
      scanId,
      rootThreadIds: [
        ...new Set([...(previous?.rootThreadIds ?? []), ...rootThreadIds]),
      ],
      sessions: [...entries.values()],
    };
    indexSchema.parse(index);
    let spool: FileHandle | undefined;
    let contents = JSON.stringify(index) + "\n";
    const pending: { filename: string; start: number; end: number }[] = [];
    try {
      if (options.retainEvents) {
        try {
          const startedAt = timestamp.parse(options.startedAt);
          for (const source of sessions) {
            const entry = entries.get(source.threadId)!;
            // Published segments are immutable. An overlapping terminal callback for
            // this invocation may already have retained the same thread.
            const segments = entry.eventSegments ?? [];
            if (
              segments.some(
                (s) => compareTimestamps(s.startedAt, startedAt) === 0,
              )
            )
              continue;
            const start = pending.at(-1)?.end ?? 0;
            let end = start;
            for await (const event of source.events()) {
              spool ??= await openEventSpool(writerState);
              const row = Buffer.from(JSON.stringify(event) + "\n");
              await spool.writeFile(row);
              end += row.length;
            }
            if (end === start) continue;
            const filename = `events-${randomUUID()}.jsonl`;
            pending.push({ filename, start, end });
            entry.eventSegments = [
              ...segments,
              { startedAt, path: filename },
            ].sort((a, b) => compareTimestamps(a.startedAt, b.startedAt));
          }
          contents = JSON.stringify(index) + "\n";
        } catch {
          pending.length = 0;
          notify(() =>
            options.onWarning?.(
              "Could not retain rollout events. The session index preserves available metadata and previous event files.",
            ),
          );
        }
      }
      const result = await runCodexCommand(
        { command: process.execPath },
        [
          fileURLToPath(new URL("./rollout-publish.js", import.meta.url)),
          identity,
          root,
        ],
        { SystemRoot: process.env["SystemRoot"] },
        JSON.stringify({ pending, contents }),
        undefined,
        {
          cwd: fileURLToPath(new URL(".", import.meta.url)),
          extraInputFd: pending.length ? spool?.fd : undefined,
        },
      );
      if (!result.success)
        throw new CodexSecurityError(
          result.stderr || "Could not publish the rollout index.",
        );
    } finally {
      await spool?.close();
    }
    return path;
  } finally {
    await release();
  }
}
