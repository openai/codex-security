import { asRecord } from "./record.js";
import { normalizedScanRelativePath } from "./contract-values.js";
import type { ScanManifest } from "./models.js";
import type { RestorationIdentity } from "./contract-helpers.js";
import { workbenchArgs } from "./workbench-arguments.js";
import { isUtf8 } from "node:buffer";
import { realpath as callbackRealpath } from "node:fs";
import { lstat, realpath } from "node:fs/promises";
import { basename, dirname, join, relative, resolve } from "node:path";
import { finished as watchFinished, Writable } from "node:stream";
import { pipeline } from "node:stream/promises";
import { promisify } from "node:util";
import type { JsonObject } from "./config.js";
import { resolveConfigPath } from "./config-path.js";
import { contractError, validatedFileDigests } from "./contract.js";
import { contractHelper } from "./bundled-plugin.js";
import {
  ARTIFACT_EXPORT_FILENAMES,
  resolveArtifactFormat as selectFormat,
  type ArtifactProjection,
  type ArtifactExportArguments,
  type ExportFormat,
  type ExportArtifactKind,
} from "./artifact-format.js";
export {
  ARTIFACT_EXPORT_FILENAMES,
  type ArtifactExportArguments,
  type ExportFormat,
  type ExportArtifactKind,
};
import { CodexSecurityError } from "./errors.js";
import {
  abortable,
  gitMarkerRoot,
  nullIfMissingFile,
  pathAncestors,
} from "./targets.js";
import { isWithin, relativeWithin } from "./trusted-executable.js";
import {
  bundledPluginRoot,
  codexSecurityStateDirectory,
  expandHome,
  resolveInputPath,
  resolveParentTraversal,
  runWorkbench,
  scanArtifactWriter,
  validateDirectoryLinks,
} from "./runtime.js";

// Bun's promise-based realpath can return drive-relative Windows roots.
const nativeRealpath = promisify(callbackRealpath.native);

export type ArtifactOutput = Pick<NodeJS.WriteStream, "write">;

export type ExportArtifactOptions = {
  source:
    | { directory: string; scanId?: never }
    | { scanId: string; directory?: never };
  output: string;
  /** @deprecated Ignored by the Node.js exporter. */
  pythonPath?: string;
  signal?: AbortSignal;
} & (
  | {
      artifact: "threat-model";
      format?: "md";
      sourceRoot?: never;
      avitTemplate?: never;
    }
  | {
      artifact?: "findings";
      format?: Exclude<ExportFormat, "md" | "servicenow-avit">;
      sourceRoot?: never;
      avitTemplate?: never;
    }
  | {
      artifact?: "findings";
      // Preserve the original SDK option shape for existing callers.
      format?: "csv" | "json" | "sarif";
      sourceRoot?: string;
      avitTemplate?: never;
    }
  | {
      artifact?: "findings";
      format: "servicenow-avit";
      avitTemplate: string;
      sourceRoot?: never;
    }
);

export interface ArtifactExportResult {
  path: string | null;
  provenance: JsonObject | null;
}

export async function artifactSourceProtectionRoots(
  sourceRoot: string | undefined,
  directory = process.cwd(),
): Promise<string[] | undefined> {
  if (sourceRoot === undefined) return;
  const path = await resolveParentTraversal(sourceRoot);
  return [...new Set([directory, resolve(directory, sourceRoot), path])];
}

export function resolveArtifactFormat(
  artifact: ExportArtifactKind,
  format?: ExportFormat,
  avitTemplate?: string,
): ExportFormat {
  return selectFormat(artifact, format, avitTemplate, CodexSecurityError);
}

export async function writeThreatModel(
  directory: string | RestorationIdentity,
  signal?: AbortSignal,
): Promise<string> {
  signal?.throwIfAborted();
  const helper = await scanArtifactWriter(
    typeof directory === "string" ? directory : directory[0],
  );
  return helper.projectSavedModel(directory, signal);
}

/** Read the current document path without making an optional projection required. */
export async function readThreatModelPath(
  directory: string,
  options: {
    manifest?: ScanManifest;
    pluginRoot?: string;
    signal?: AbortSignal;
  } = {},
): Promise<string | null> {
  try {
    options.signal?.throwIfAborted();
    const { manifest, signal, pluginRoot } = options;
    if (manifest?.scan.status !== "completed") {
      const helper = await contractHelper();
      return (await helper.readThreatModelExport(directory, signal)).path;
    }
    if (!manifest.scan.threatModel) {
      // Only indexed Markdown can provide a historical model in a sealed scan.
      const historical = manifest.scan.artifacts.some(({ path }) =>
        /(?:^|\/)threat_?model\.md$/iu.test(
          normalizedScanRelativePath(path) ?? "",
        ),
      );
      if (!historical) return null;
    }
    // Bind both sealed lookups to the manifest the SDK already validated.
    const digest = validatedFileDigests
      .get(manifest)
      ?.get("scan-manifest.json");
    if (!digest) return null;
    const expectedManifestDigest = `sha256:${digest}`;
    const helper = await contractHelper();
    if (!manifest.scan.threatModel) {
      const historical = await helper.readThreatModelExport(
        directory,
        signal,
        expectedManifestDigest,
        pluginRoot,
      );
      return historical.path;
    }
    const { threatModelPath } = await helper.loadSealedContract(directory, {
      pluginRoot,
      profile: "threat-model",
      expectedManifestDigest,
      signal,
    });
    return threatModelPath;
  } catch {
    options.signal?.throwIfAborted();
    return null;
  }
}

// The artifact helper escapes non-printable characters in errors, including
// user-supplied paths. Preserve that boundary for in-process exports.
function exportFailure(cause: unknown, scanDir: string): never {
  if (!(cause instanceof Error)) throw cause;
  const io = asRecord(cause.cause);
  const path = resolve(scanDir);
  const diagnostic =
    io?.["code"] === "ENOENT" && io["path"]?.toString() === path
      ? `scan directory ${path}: expected an existing non-symlink directory: No such file or directory`
      : cause.message;
  const message = diagnostic.replace(/[\p{C}\p{Z}]/gu, (char) => {
    if (char === " ") return char;
    if (char === "\n") return "\\n";
    if (char === "\t") return "\\t";
    if (char === "\r") return "\\r";
    const code = char.codePointAt(0)!;
    const hex = code.toString(16);
    if (code <= 255) return "\\x" + hex.padStart(2, "0");
    if (code <= 65535) return "\\u" + hex.padStart(4, "0");
    return "\\U" + hex.padStart(8, "0");
  });
  if (message === cause.message) {
    if (cause instanceof CodexSecurityError) throw cause;
    if (
      cause.name === "SealedContractError" ||
      cause.name === "SealedContractSchemaError"
    )
      throw contractError(cause);
  }
  throw new CodexSecurityError(message, { cause });
}

async function projectArtifact(
  arguments_: ArtifactExportArguments,
  output?: ArtifactOutput,
  diagnostics: ArtifactOutput = process.stderr,
): Promise<ArtifactProjection> {
  const { signal, sourceRoot } = arguments_;
  signal?.throwIfAborted();
  let result: ArtifactProjection;
  try {
    const helper = await contractHelper();
    result = await helper.exportScanArtifact({
      ...arguments_,
      sourceRoot:
        arguments_.format === "sarif" && sourceRoot !== undefined
          ? await resolveParentTraversal(sourceRoot)
          : sourceRoot,
    });
  } catch (error) {
    signal?.throwIfAborted();
    exportFailure(error, arguments_.scanDir);
  }
  // File publication has already committed. Only stdout is still pending.
  if (result.contents) signal?.throwIfAborted();
  if (result.stderr) writeOptionalDiagnostic(diagnostics, result.stderr);
  const bytes = result.contents;
  if (bytes && output)
    await abortable(
      () => writeArtifactOutput(output, artifactChunks(bytes, signal)),
      signal,
    );
  return result;
}

export async function runArtifactExport(
  arguments_: ArtifactExportArguments,
  output?: ArtifactOutput,
  diagnostics?: ArtifactOutput,
): Promise<string | undefined> {
  const { metadata, contents } = await projectArtifact(
    arguments_,
    output,
    diagnostics,
  );
  if (metadata) return JSON.stringify(metadata);
  if (!output) return contents?.toString("utf8");
}

// Reject lossy replacement-character spellings of undecodable POSIX paths.
async function exportRealpath(path: string, allowMissing = false) {
  const bytes = await realpath(path, { encoding: "buffer" }).catch((error) => {
    if (allowMissing) return undefined;
    throw error;
  });
  if (!path.isWellFormed() || (bytes && !isUtf8(bytes)))
    throw new CodexSecurityError("Export path cannot be represented as UTF-8.");
  return bytes?.toString("utf8") ?? path;
}

export async function resolveArtifactExportOutput(
  arguments_: ArtifactExportArguments,
  currentDirectory: string,
): Promise<ArtifactExportArguments> {
  const scanDir = await resolveParentTraversal(arguments_.scanDir, {
    allowMissing: true,
  });
  const canonicalScan = await exportRealpath(scanDir, true);
  const scanRelativeOutput = relativeWithin(scanDir, arguments_.output);
  const scanLocal =
    arguments_.output !== "-" && scanRelativeOutput !== undefined;
  const filename = ARTIFACT_EXPORT_FILENAMES[arguments_.format];
  if (scanLocal && scanRelativeOutput !== join("exports", filename)) {
    throw new CodexSecurityError(
      "The export output path cannot overwrite a scan artifact.",
    );
  }
  return {
    ...arguments_,
    scanDir: canonicalScan,
    output:
      arguments_.output === "-"
        ? "-"
        : await resolveExportFile(
            arguments_.output,
            await exportCheckoutRoot(currentDirectory, arguments_.signal),
            scanLocal ? join(canonicalScan, scanRelativeOutput) : undefined,
          ),
    avitTemplate:
      arguments_.avitTemplate &&
      resolveConfigPath(currentDirectory, arguments_.avitTemplate),
  };
}

/** Use the same checkout for all file exports. */
export async function exportCheckoutRoot(
  directory: string,
  signal?: AbortSignal,
) {
  const current = await exportRealpath(directory, true);
  return (await gitMarkerRoot(current, signal, "outermost", true)) ?? current;
}

/** Resolve the selected parent without following a checkout-controlled directory link. */
export async function resolveExportFile(
  output: string,
  checkout: string,
  scanLocalPath?: string,
): Promise<string> {
  if (!output.isWellFormed())
    throw new CodexSecurityError("Export path cannot be represented as UTF-8.");
  let outputPath = scanLocalPath;
  if (!outputPath) {
    const parent = await exportRealpath(dirname(output)).catch(
      nullIfMissingFile,
    );
    if (!parent)
      throw new CodexSecurityError(
        `Export output directory does not exist: ${dirname(output)}. Create the directory and retry.`,
      );
    outputPath = join(parent, basename(output));
  }
  let traversedSymlink = false;
  let expectedOutput: string | undefined;
  for (const directory of pathAncestors(dirname(output))) {
    const metadata = await lstat(directory).catch(nullIfMissingFile);
    const current = relative(checkout, directory) === "";
    if (!metadata && !current) continue;
    const canonicalDirectory = current
      ? checkout
      : process.platform === "win32"
        ? await nativeRealpath(directory)
        : await exportRealpath(directory);
    expectedOutput ??= resolve(canonicalDirectory, relative(directory, output));
    if (
      isWithin(checkout, canonicalDirectory) &&
      (traversedSymlink ||
        !isWithin(checkout, outputPath) ||
        relative(expectedOutput, outputPath) !== "")
    ) {
      throw new CodexSecurityError(
        "The export output path cannot traverse a repository symlink.",
      );
    }
    // An external alias may select the repository, but links below it are
    // repository-owned. Check ancestors before counting the current link.
    traversedSymlink ||= metadata?.isSymbolicLink() ?? false;
    if (current) break;
  }
  if (traversedSymlink)
    await validateDirectoryLinks(output, (link) => {
      if (isWithin(checkout, link))
        throw new CodexSecurityError(
          "The export output path cannot traverse a repository symlink.",
        );
    });
  return outputPath;
}

/** Resolve saved artifacts after the workbench validates their recorded identity. */
export async function resolveSavedArtifact(
  scanId: string,
  artifact: ExportArtifactKind,
  workbench: (args: readonly string[]) => Promise<JsonObject>,
): Promise<
  Pick<
    ArtifactExportArguments,
    "scanDir" | "savedDeferredCount" | "expectedManifestDigest"
  >
> {
  // Reuse the workbench's recorded digest and scan binding checks without
  // requiring a writable saved-scan directory for stdout or external exports.
  const context = await workbench(
    workbenchArgs("export-findings", {
      scanId,
      artifact,
      validateOnly: true,
    }),
  );
  const scan = context["scan"] as JsonObject | undefined;
  if (typeof scan?.["scanDir"] !== "string")
    throw new CodexSecurityError(
      `Artifacts for scan ${scanId} are unavailable.`,
    );
  const savedDeferredCount = scan["savedDeferredCount"];
  return {
    scanDir: resolve(expandHome(scan["scanDir"])),
    ...(typeof scan["manifestDigest"] === "string"
      ? { expectedManifestDigest: scan["manifestDigest"] }
      : {}),
    ...(typeof savedDeferredCount === "number" ? { savedDeferredCount } : {}),
  };
}

/** Export saved artifacts without authenticating or starting Codex. */
export async function exportArtifact(
  options: ExportArtifactOptions,
): Promise<ArtifactExportResult> {
  const artifact = options.artifact ?? "findings";
  const format = resolveArtifactFormat(
    artifact,
    options.format,
    options.avitTemplate,
  );
  const sourceRoot =
    options.sourceRoot === undefined
      ? undefined
      : resolveInputPath(options.sourceRoot);
  const environment = {
    ...exportEnvironment(),
    CODEX_SECURITY_STATE_DIR: codexSecurityStateDirectory(),
  };
  let source;
  if (options.source.directory !== undefined) {
    source = { scanDir: resolveInputPath(options.source.directory) };
  } else {
    const workbench = {
      pluginRoot: await bundledPluginRoot(),
      environment,
      signal: options.signal,
      protectedRoot: await artifactSourceProtectionRoots(sourceRoot),
      failureMessage: "Could not export Codex Security scan artifacts",
    };
    source = await resolveSavedArtifact(
      options.source.scanId,
      artifact,
      (args) => runWorkbench(workbench, args),
    );
  }
  const arguments_ = await resolveArtifactExportOutput(
    {
      ...source,
      artifact,
      format,
      output:
        options.output === "-" ? "-" : resolve(expandHome(options.output)),
      signal: options.signal,
      includeMetadata: artifact === "threat-model" && options.output !== "-",
      avitTemplate: options.avitTemplate,
      sourceRoot,
    },
    process.cwd(),
  );
  const { metadata } = await projectArtifact(
    arguments_,
    options.output === "-" ? process.stdout : undefined,
  );
  return {
    path: arguments_.output === "-" ? null : arguments_.output,
    provenance: metadata?.provenance ?? null,
  };
}

function* artifactChunks(bytes: Buffer, signal?: AbortSignal) {
  const chunkSize = 64 * 1024;
  for (let offset = 0; offset < bytes.length; offset += chunkSize) {
    if (signal?.aborted) return;
    yield bytes.subarray(offset, offset + chunkSize);
  }
}

export function writeOptionalDiagnostic(
  stream: ArtifactOutput,
  message: string,
): void {
  try {
    if (!(stream instanceof Writable)) {
      stream.write(message);
    } else if (stream.writable) {
      stream.write(message, (error) => {
        // Node calls the write callback before emitting its error. A stalled
        // write needs no listener, and other consumers still receive the event.
        if (
          error &&
          !stream.closed &&
          stream.errored === error &&
          !stream.listenerCount("error")
        )
          stream.once("error", () => {});
      });
    }
  } catch {}
}

export async function writeArtifactOutput(
  output: ArtifactOutput,
  value: string | Uint8Array | Iterable<Uint8Array>,
): Promise<void> {
  const stream = output instanceof Writable ? output : undefined;
  let writePending = false;
  const destination = new Writable({
    write(chunk: Buffer, _encoding, callback) {
      try {
        if (stream) {
          writePending = true;
          stream.write(chunk, (error) => {
            // Stdio can still be writable here, before it emits the write error.
            if (!error) writePending = false;
            callback(error);
            if (destination.destroyed) detachIfIdle();
          });
        } else if (output.write(chunk)) {
          callback();
        } else {
          callback(
            new CodexSecurityError(
              "The export stdout stream cannot report backpressure safely.",
            ),
          );
        }
      } catch (error) {
        writePending = false;
        callback(error instanceof Error ? error : new Error(String(error)));
      }
    },
  });
  const detach =
    stream &&
    watchFinished(stream, { readable: false }, (error) => {
      detach?.();
      destination.destroy(error ?? undefined);
    });
  function detachIfIdle() {
    // A producer can fail during a write. A write can fail before its
    // stream emits the error from asynchronous destruction.
    if (!writePending && stream?.writable) detach?.();
  }
  destination.once("close", detachIfIdle);
  const source =
    typeof value === "string" || value instanceof Uint8Array ? [value] : value;
  await pipeline(source, destination);
}

export function exportEnvironment(
  environment: NodeJS.ProcessEnv = process.env,
): NodeJS.ProcessEnv {
  return Object.fromEntries(
    [
      "PATH",
      "Path",
      "PATHEXT",
      "ProgramFiles",
      "SystemRoot",
      "SYSTEMROOT",
      "WINDIR",
      "TMP",
      "TEMP",
      "TMPDIR",
      "XDG_CACHE_HOME",
      "LANG",
      "LC_ALL",
      "LC_CTYPE",
    ]
      .filter((key) => environment[key] !== undefined)
      .map((key) => [key, environment[key]]),
  );
}
