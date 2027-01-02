import { constants, type BigIntStats } from "node:fs";
import {
  lstat,
  open,
  readlink,
  realpath,
  type FileHandle,
} from "node:fs/promises";
import {
  basename,
  dirname,
  format,
  isAbsolute,
  join,
  parse,
  sep,
} from "node:path";
import { sameCheckedFileDevice } from "./contract.js";
import { CodexSecurityError } from "./errors.js";
import { resolveInputPath, resolveParentTraversal } from "./runtime.js";
import { inputFileRoots } from "./targets.js";
import { isWithin } from "./trusted-executable.js";
import { decodeUtf8Input } from "./utf8.js";
import { bomEncoding } from "./xml-encoding.js";
import type { ScanPromptSettings } from "./scan-settings.js";

/** Canonical source directories, or null when a checkout cannot be verified. */
export type DocumentRoots = readonly string[] | null;
export type DocumentRootSource = DocumentRoots | (() => Promise<DocumentRoots>);

type ResolvedScanPrompts = Pick<
  ScanPromptSettings,
  "scanPrompt" | "validationPrompt" | "postScanPrompt"
> & {
  scanPromptFile: undefined;
  validationPromptFile: undefined;
  postScanPromptFile: undefined;
};

/** Resolve selected files once; an inline SDK prompt overrides its file. */
export async function resolveScanPrompts(
  options: ScanPromptSettings,
  repository: string | DocumentRootSource,
  directory = process.cwd(),
): Promise<ResolvedScanPrompts> {
  const read = async (inline: string | undefined, file: string | undefined) =>
    inline !== undefined || file === undefined
      ? inline
      : await readUtf8InputFile(resolveInputPath(file, directory), repository);
  const [scanPrompt, validationPrompt, postScanPrompt] = await Promise.all([
    read(options.scanPrompt, options.scanPromptFile),
    read(options.validationPrompt, options.validationPromptFile),
    read(options.postScanPrompt, options.postScanPromptFile),
  ]);
  if (
    options.validationPrompt === undefined &&
    validationPrompt !== undefined &&
    !validationPrompt.trim()
  ) {
    throw new CodexSecurityError("The validation prompt must not be empty.");
  }
  return {
    scanPrompt:
      options.scanPrompt !== undefined || scanPrompt?.trim()
        ? scanPrompt
        : undefined,
    validationPrompt,
    postScanPrompt:
      options.postScanPrompt !== undefined || postScanPrompt?.trim()
        ? postScanPrompt
        : undefined,
    // Spreading the resolved prompts back into options must clear file inputs,
    // including blank files, so later preparation does not read them again.
    scanPromptFile: undefined,
    validationPromptFile: undefined,
    postScanPromptFile: undefined,
  };
}

/** A selected source cannot use a directory link to supply a document outside it. */
export async function checkDocumentPath(
  path: string,
  canonical: string,
  source: DocumentRootSource,
  signal?: AbortSignal,
): Promise<void> {
  if (path === canonical) return;
  const roots = typeof source === "function" ? await source() : source;
  const outside = roots?.filter((root) => !isWithin(root, canonical));
  if (outside?.length === 0) return;

  const directories = new Set([dirname(path)]);
  for (const directory of directories) {
    const parsed = parse(directory);
    if (!parsed.base) continue;
    directories.add(parsed.dir);
    signal?.throwIfAborted();
    // A trailing slash would make lstat follow the link. Keep any raw "..".
    const entry = format(parsed);
    if (!(await lstat(entry)).isSymbolicLink()) continue;
    if (!outside) {
      throw new CodexSecurityError(
        "Select the document by its canonical path when the source checkout is unknown.",
      );
    }
    const owner = await realpath(await resolveParentTraversal(parsed.dir));
    if (outside.some((root) => isWithin(root, owner))) {
      throw new CodexSecurityError(
        `Input files must not follow repository directory links outside the selected repository: ${entry}`,
      );
    }
    // An external alias can point through a directory link inside a checkout.
    const target = await readlink(entry);
    directories.add(isAbsolute(target) ? target : `${owner}${sep}${target}`);
  }
}

export async function readUtf8InputFile(
  path: string,
  repository: string | DocumentRootSource,
): Promise<string> {
  const bytes = await readRegularInputFileBytes(path, repository);
  return decodeUtf8Input(bytes, path);
}

/** Read text that Windows PowerShell may have saved as UTF-16 with a BOM. */
export async function readTextInputFile(
  path: string,
  repository: string | DocumentRootSource,
  metadata?: Pick<BigIntStats, "isFile" | "dev" | "ino">,
): Promise<string> {
  const bytes = await readRegularInputFileBytes(path, repository, metadata);
  const encoding = bomEncoding(bytes);
  // Preserve the existing UTF-8 fallback for unmarked finding text.
  return new TextDecoder(encoding, { fatal: encoding !== "utf-8" }).decode(
    bytes,
  );
}

export async function readRegularInputFile(
  path: string,
  repository: string | DocumentRootSource,
  metadata?: Pick<BigIntStats, "isFile" | "dev" | "ino">,
): Promise<string> {
  return (await readRegularInputFileBytes(path, repository, metadata)).toString(
    "utf8",
  );
}

export async function readRegularInputFileBytes(
  path: string,
  repository: string | DocumentRootSource,
  metadata?: Pick<BigIntStats, "isFile" | "dev" | "ino">,
): Promise<Buffer> {
  return withRegularInputFile(
    path,
    repository,
    (file) => file.readFile(),
    metadata,
  );
}

// Keep the same checked handle for random-access readers such as ZIP parsers.
export async function withRegularInputFile<T>(
  path: string,
  repository: string | DocumentRootSource,
  read: (file: FileHandle) => Promise<T>,
  metadata?: Pick<BigIntStats, "isFile" | "dev" | "ino">,
): Promise<T> {
  const selected = metadata ?? (await lstat(path, { bigint: true }));
  if (!selected.isFile()) {
    throw new CodexSecurityError("Input files must be regular files.");
  }
  const resolveDirectory = async (path: string) =>
    realpath(await resolveParentTraversal(path));
  const canonical = join(await resolveDirectory(dirname(path)), basename(path));
  // A saved checkout must still exist even when the file is selected directly.
  if (typeof repository === "string")
    repository = await resolveDirectory(repository);
  await checkDocumentPath(path, canonical, async () => {
    if (typeof repository === "string") return inputFileRoots(repository);
    if (typeof repository === "function") return repository();
    return repository && Promise.all(repository.map(resolveDirectory));
  });
  return withCheckedFile(
    canonical,
    selected,
    "Input files must remain regular files.",
    read,
  );
}

/** Read the selected file after the caller has checked its directory links. */
export async function readCheckedFileBytes(
  path: string,
  metadata: Pick<BigIntStats, "dev" | "ino">,
  mismatchMessage: string,
  signal?: AbortSignal,
): Promise<Buffer> {
  return withCheckedFile(
    path,
    metadata,
    mismatchMessage,
    (file) => file.readFile({ signal }),
    signal,
  );
}

async function withCheckedFile<T>(
  path: string,
  metadata: Pick<BigIntStats, "dev" | "ino">,
  mismatchMessage: string,
  read: (file: FileHandle) => Promise<T>,
  signal?: AbortSignal,
): Promise<T> {
  const file = await open(
    path,
    constants.O_RDONLY |
      (constants.O_NOFOLLOW ?? 0) |
      (constants.O_NONBLOCK ?? 0),
  );
  try {
    signal?.throwIfAborted();
    const opened = await file.stat({ bigint: true });
    const current = await lstat(path, { bigint: true });
    if (
      !opened.isFile() ||
      !current.isFile() ||
      current.dev !== metadata.dev ||
      current.ino !== metadata.ino ||
      !(await sameCheckedFileDevice(file, { path, metadata }, opened))
    ) {
      throw new CodexSecurityError(mismatchMessage);
    }
    return await read(file);
  } finally {
    await file.close();
  }
}
