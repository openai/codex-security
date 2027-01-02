import { readScanFile, type ScanFile } from "./scan-read-root.js";
import { isRecord } from "./record.js";
import { needsNumberReviver } from "./contract-json.js";
import { assertUniqueJsonKeys, parseUniqueJson } from "./json-keys.js";
import { rawLines } from "./record-lines.js";
import { isUtf8 } from "node:buffer";
import { parseJsonNumbers, rawJsonNumber } from "./helpers/json.js";
import { canonicalDirectory } from "./artifact-context.js";
import type { ZodType, ZodError } from "zod/v4";
import { randomUUID } from "node:crypto";
import { promises as fs } from "node:fs";
import { dirname, isAbsolute, join, sep } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";

export interface DiscoveryBoardContext {
  root: string;
  author: string;
}

export interface WorkerFindingScope {
  scope?: string;
  includePaths?: readonly string[];
  excludePaths?: readonly string[];
  filePaths?: readonly string[];
}

/**
 * Host-bound artifact state. Never construct this object from model tool input.
 */
interface ArtifactContextBase extends WorkerFindingScope {
  root: string;
  /** The owning scan directory when recovering a saved worker layout. */
  scanRoot?: string;
  repoRoot: string;
  discoveryBoard?: DiscoveryBoardContext;
  pluginRoot?: string;
  targetContract?: Readonly<Record<string, unknown>>;
  targetRevision?: string;
  sealManifestDigest?: string;
  handoffClaimToken?: string;
  modelThreadId?: string;
  status?: string;
  mode?: string;
}

export type StandaloneArtifactContext = ArtifactContextBase & {
  layout: "scan";
  scanId?: never;
};
export type ParentArtifactContext = ArtifactContextBase & {
  layout: "scan";
  scanId: string;
};
export type WorkerArtifactContext = ArtifactContextBase & {
  layout: "worker";
  /** Coordinator-owned marker for this worker's active draft attempt. */
  draftAttempt?: string;
  // Receipt and checkpoint readers can open a worker before a scan is bound.
  scanId?: string;
};
export type ArtifactContext =
  StandaloneArtifactContext | ParentArtifactContext | WorkerArtifactContext;

export interface ArtifactPage {
  cursor?: string;
  limit?: number;
}

/**
 * Components are fixed, internal operation constants, not model-facing paths.
 */
export async function readArtifactText(
  context: ArtifactContext,
  components: readonly string[],
  label: string,
): Promise<string> {
  return (await readArtifactTextWithMetadata(context, components, label))
    .contents;
}

export async function readArtifactTextWithMetadata(
  context: ArtifactContext,
  components: readonly string[],
  label: string,
): Promise<{ contents: string; modifiedMs: number }> {
  return readArtifactFile(context, components, label, (file) =>
    // Parent digests and checkpoint ownership require the exact stored bytes.
    // Keep truncated worker results eligible for checkpoint recovery.
    file.readText(context.layout === "scan" || components[0] === "checkpoints"),
  );
}

export async function readArtifactFile<T>(
  context: ArtifactContext,
  components: readonly string[],
  label: string,
  read: (file: ScanFile) => T | Promise<T>,
) {
  const root = await artifactSource(context, components, label);
  try {
    return await readScanFile(root, components.join("/"), read);
  } catch (error) {
    throw new Error(
      `${label}: the requested artifact cannot be read: ${error instanceof Error ? error.message : String(error)}`,
      { cause: error },
    );
  }
}

export class ArtifactUnavailable extends Error {}

export async function artifactSource(
  context: ArtifactContext,
  components: readonly string[],
  label: string,
) {
  validateArtifactComponents(components, label);
  const root = await requireArtifactRoot(context.root, label);
  let current = root;

  for (const [index, component] of components.entries()) {
    current = join(current, component);
    const metadata = await inspectOptionalPath(current, label);
    if (!metadata) {
      throw new ArtifactUnavailable(
        label + ": the requested artifact is unavailable.",
      );
    }
    const isLast = index === components.length - 1;
    if (isLast ? !metadata.isFile() : !metadata.isDirectory()) {
      throw new Error(
        label + ": the requested artifact is not a safe regular file.",
      );
    }
  }

  const canonical = await fs.realpath(current).catch(() => undefined);
  if (!canonical || !canonical.startsWith(root + sep)) {
    throw new Error(
      label + ": the requested artifact escaped its bound context.",
    );
  }
  return root;
}

export function parseStoredJson(source: string, label: string) {
  try {
    return parseUniqueJson(source);
  } catch (cause) {
    throw new Error(label + ": stored JSON is malformed.", { cause });
  }
}

export async function readArtifactJsonObject(
  context: ArtifactContext,
  components: readonly string[],
  label: string,
): Promise<Record<string, unknown>> {
  const source = await readArtifactText(context, components, label);
  const value = parseStoredJson(source, label);
  if (!isRecord(value)) {
    throw new Error(label + ": stored JSON must contain an object.");
  }
  return value;
}

export async function readArtifactJsonl<Row>(
  context: ArtifactContext,
  components: readonly string[],
  label: string,
  rowSchema: ZodType<Row>,
  keep?: (row: Row) => boolean,
): Promise<Row[]> {
  const stream = await readArtifactFile(context, components, label, (file) =>
    file.takeReadStream(),
  );
  const rows: Row[] = [];
  let lineNumber = 0;
  for await (const bytes of rawLines(stream)) {
    const location = `${label}: row ${++lineNumber}`;
    if (!isUtf8(bytes)) throw new Error(`${location} is not valid UTF-8.`);
    const line = bytes.toString("utf8");
    if (!line.trim()) continue;
    let value: unknown;
    try {
      value = needsNumberReviver(line)
        ? parseJsonNumbers(line, (number, token) => {
            // Enrichment must preserve large integers in open-ended evidence.
            if (typeof number === "string") return rawJsonNumber(number);
            if (!Number.isFinite(number))
              throw new Error(`${location} contains a non-finite number.`);
            return Number.isInteger(number) && !Number.isSafeInteger(number)
              ? rawJsonNumber(token)
              : number;
          })
        : JSON.parse(line);
      assertUniqueJsonKeys(line);
    } catch (error) {
      if (!(error instanceof SyntaxError)) throw error;
      throw new Error(`${location} is not valid JSON.`);
    }
    if (!isRecord(value)) throw new Error(`${location} must be a JSON object.`);
    const parsed = rowSchema.safeParse(value);
    if (!parsed.success)
      throw new Error(
        `${location} does not match its artifact schema${formatRowSchemaError(parsed.error)}`,
      );
    if (!keep || keep(parsed.data)) rows.push(parsed.data);
  }
  return rows;
}

/** Read and validate the entire artifact, retaining only the requested rows. */
export async function paginateArtifactRows<Row>(
  page: ArtifactPage,
  label: string,
  read: (keep: () => boolean) => Promise<Row[]>,
) {
  const start = Number(page.cursor ?? "0");
  const end = start + (page.limit ?? 200);
  let total = 0;
  const rows = await read(() => {
    const index = total++;
    return index >= start && index < end;
  });
  if (!Number.isSafeInteger(start) || start < 0 || start > total)
    throw new Error(label + ": cursor is outside the available rows.");
  return { rows, ...(end < total ? { nextCursor: String(end) } : {}) };
}

/**
 * Resolve one operation-owned destination inside its bound scan or worker root.
 */
export async function artifactDestination(
  context: ArtifactContext,
  components: readonly string[],
  label: string,
): Promise<string> {
  validateArtifactComponents(components, label);
  const root = await requireArtifactRoot(context.root, label);
  let directory = root;

  for (const component of components.slice(0, -1)) {
    directory = join(directory, component);
    let metadata = await inspectOptionalPath(directory, label);
    if (!metadata) {
      try {
        await fs.mkdir(directory, { mode: 0o700 });
      } catch (error) {
        if (!isNodeError(error) || error.code !== "EEXIST") {
          throw new Error(label + ": destination directory cannot be created.");
        }
      }
      metadata = await inspectOptionalPath(directory, label);
    }
    if (!metadata || !metadata.isDirectory()) {
      throw new Error(
        label + ": destination directory is not a regular directory.",
      );
    }
    const canonical = await fs.realpath(directory).catch(() => undefined);
    if (!canonical || !canonical.startsWith(root + sep)) {
      throw new Error(label + ": destination escaped its bound context.");
    }
  }

  const destination = join(root, ...components);
  if (!destination.startsWith(root + sep)) {
    throw new Error(label + ": destination escaped its bound context.");
  }
  if ((await inspectOptionalPath(destination, label))?.isFile() === false) {
    throw new Error(label + ": destination is not a regular file.");
  }
  return destination;
}

const WINDOWS_RENAME_RETRY_MS = [10, 25, 50, 100, 200, 400];

async function publishArtifact(
  temporary: string,
  destination: string,
): Promise<void> {
  // Windows can deny replacement while a reader or another publisher still
  // holds the previous file. Retry the same rename, keeping the old file visible.
  for (let attempt = 0; ; attempt++) {
    try {
      await fs.rename(temporary, destination);
      return;
    } catch (error) {
      const delay = WINDOWS_RENAME_RETRY_MS[attempt];
      if (
        process.platform !== "win32" ||
        delay === undefined ||
        !isNodeError(error) ||
        !["EPERM", "EBUSY", "EACCES"].includes(error.code ?? "")
      ) {
        throw error;
      }
      await sleep(delay);
    }
  }
}

export async function replaceArtifactText(
  path: string,
  content: string | Iterable<string>,
): Promise<void> {
  const temporary = join(dirname(path), "." + randomUUID() + ".tmp");
  const handle = await fs.open(temporary, "wx", 0o600);
  try {
    await handle.writeFile(content, "utf8").then(
      () => handle.close(),
      async (writeError: NodeJS.ErrnoException) => {
        try {
          await handle.close();
        } catch (closeError) {
          throw Object.assign(
            new AggregateError([writeError, closeError], writeError.message),
            { code: writeError.code },
          );
        }
        throw writeError;
      },
    );
    await publishArtifact(temporary, path);
  } catch (error) {
    await fs.rm(temporary, { force: true });
    throw error;
  }
}

export async function replaceArtifactJson(
  path: string,
  value: unknown,
): Promise<void> {
  await replaceArtifactText(path, JSON.stringify(value, null, 2) + "\n");
}

export async function replaceArtifactJsonl<Row>(
  path: string,
  rows: Iterable<Row>,
  line: (row: Row) => string = (row) => JSON.stringify(row) + "\n",
): Promise<void> {
  function* chunks() {
    let pending = "";
    for (const row of rows) {
      pending += line(row);
      if (pending.length >= 64 * 1024) {
        yield pending;
        pending = "";
      }
    }
    if (pending) yield pending;
  }
  await replaceArtifactText(path, chunks());
}

function validateArtifactComponents(
  components: readonly string[],
  label: string,
): void {
  if (components.length === 0) {
    throw new Error(label + ": a fixed artifact destination is required.");
  }
  for (const component of components) {
    if (
      !component ||
      component === "." ||
      component === ".." ||
      component.includes("/") ||
      component.includes("\\") ||
      component.includes("\0")
    ) {
      throw new Error(label + ": the artifact destination is unsafe.");
    }
  }
}

export function requireArtifactRoot(
  artifactRoot: string,
  label: string,
): Promise<string> {
  if (!artifactRoot || !isAbsolute(artifactRoot)) {
    return Promise.reject(
      new Error(label + ": artifact context must have an absolute bound root."),
    );
  }
  return canonicalDirectory(artifactRoot, label + ": artifact context");
}

export async function inspectOptionalPath(
  path: string,
  label?: string,
): Promise<Awaited<ReturnType<typeof fs.lstat>> | undefined> {
  try {
    return await fs.lstat(path);
  } catch (error) {
    if (isNodeError(error) && error.code === "ENOENT") return undefined;
    if (label === undefined) throw error;
    throw new Error(
      `${label}: artifact path cannot be inspected: ${error instanceof Error ? error.message : String(error)}`,
      { cause: error },
    );
  }
}

function formatRowSchemaError(error: ZodError): string {
  const issue = error.issues[0];
  if (!issue) return ".";
  const issuePath = issue.path.map(String).join(".");
  if (!issuePath && !issue.message) return ".";
  return ": " + (issuePath ? issuePath + ": " : "") + issue.message;
}

function isNodeError(error: unknown): error is NodeJS.ErrnoException {
  return error instanceof Error;
}
