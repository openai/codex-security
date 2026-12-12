import { normalizedScanRelativePath } from "./contract-values.js";
import type { FindingLocation, ScanManifest } from "./models.js";
import { workbenchArgs } from "./workbench-arguments.js";
import { isUtf8 } from "node:buffer";
import { spawn } from "node:child_process";
import { realpath as callbackRealpath } from "node:fs";
import { access, constants, lstat, readFile, realpath } from "node:fs/promises";
import { basename, dirname, join, relative, resolve } from "node:path";
import { finished as watchFinished, Writable } from "node:stream";
import { finished, pipeline } from "node:stream/promises";
import { promisify } from "node:util";
import type { JsonObject } from "./config.js";
import { resolveConfigPath } from "./config-path.js";
import {
  readCompletedThreatModelPath,
  readSealedFindingsExport,
  readThreatModelExport,
  type SealedFindingsExport,
} from "./contract.js";
import { checkTemplateOutput, writeExportFile } from "./artifact-output.js";
import { contractHelper } from "./bundled-plugin.js";
import {
  primaryLocation,
  renderFindingsCsv,
  renderServiceNowAvit,
} from "./findings-csv.js";
import { findingsSarif } from "./findings-sarif.js";
import { CodexSecurityError } from "./errors.js";
import {
  abortable,
  pathAncestors,
  relativePathIsOutside as isOutsidePath,
} from "./targets.js";
import { campaignCommandEnvironment, isWithin } from "./trusted-executable.js";
import {
  type PluginPythonOptions,
  bundledPluginRoot,
  codexSecurityStateDirectory,
  expandHome,
  resolveInputPath,
  resolveParentTraversal,
  pythonUtf8Environment,
  resolvePluginPython,
  runWorkbench,
  tryBundledScanHistory,
} from "./runtime.js";

// Bun's promise-based realpath can return drive-relative Windows roots.
const nativeRealpath = promisify(callbackRealpath.native);

export type ArtifactOutput = Pick<NodeJS.WriteStream, "write">;

export const ARTIFACT_EXPORT_FILENAMES = {
  csv: "findings.csv",
  "servicenow-avit": "servicenow-avit.csv",
  json: "findings.json",
  sarif: "results.sarif",
  md: "threatmodel.md",
} as const;
export type ExportFormat = keyof typeof ARTIFACT_EXPORT_FILENAMES;
export type ExportArtifactKind = "findings" | "threat-model";

export interface ArtifactExportArguments {
  scanDir: string;
  savedDeferredCount?: number;
  expectedManifestDigest?: string;
  artifact?: ExportArtifactKind;
  format: ExportFormat;
  output: string;
  sourceRoot?: string;
  avitTemplate?: string;
  pythonPath?: string;
  signal?: AbortSignal;
  includeMetadata?: boolean;
  noClobber?: boolean;
}

export type ExportArtifactOptions = {
  source:
    | { directory: string; scanId?: never }
    | { scanId: string; directory?: never };
  output: string;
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

interface HelperOptions {
  pythonPath?: string;
  protectedRoot?: PluginPythonOptions["protectedRoot"];
  pluginRoot?: string;
  signal?: AbortSignal;
  output?: ArtifactOutput;
  failureMessage?: string;
}

export async function artifactSourceProtectionRoots(
  sourceRoot: string | undefined,
  directory = process.cwd(),
): Promise<string[] | undefined> {
  return (await resolveArtifactSource(sourceRoot, directory))?.protectedRoots;
}

async function resolveArtifactSource(
  sourceRoot: string | undefined,
  directory = process.cwd(),
) {
  if (sourceRoot === undefined) return;
  const path = await resolveParentTraversal(sourceRoot);
  return {
    path,
    protectedRoots: [
      ...new Set([directory, resolve(directory, sourceRoot), path]),
    ],
  };
}

export function resolveArtifactFormat(
  artifact: ExportArtifactKind,
  format?: ExportFormat,
  avitTemplate?: string,
): ExportFormat {
  const selected = format ?? (artifact === "threat-model" ? "md" : "sarif");
  if ((artifact === "threat-model") !== (selected === "md")) {
    throw new CodexSecurityError(
      artifact === "threat-model"
        ? "Threat-model exports only support --export-format md."
        : "Findings exports support --export-format csv, json, sarif, or servicenow-avit.",
    );
  }
  if (selected === "servicenow-avit" && !avitTemplate) {
    throw new CodexSecurityError(
      "--export-format servicenow-avit requires --avit-template.",
    );
  }
  if (selected !== "servicenow-avit" && avitTemplate !== undefined) {
    throw new CodexSecurityError(
      "--avit-template is only supported with --export-format servicenow-avit.",
    );
  }
  return selected;
}

export async function runArtifactHelper(
  args: readonly string[],
  options: HelperOptions = {},
): Promise<{ stdout: string; stderr: string }> {
  const environment = exportEnvironment();
  const python = await resolvePluginPython({
    configuredPath: options.pythonPath,
    environment,
    protectedRoot: options.protectedRoot,
    signal: options.signal,
  });
  const plugin = options.pluginRoot ?? (await bundledPluginRoot());
  const invocation = spawn(
    python,
    [
      "-I",
      "-X",
      "utf8",
      "-B",
      join(plugin, "scripts", "finalize_scan_contract.py"),
      ...args,
    ],
    {
      env: (await campaignCommandEnvironment(environment)) ?? environment,
      stdio: ["ignore", "pipe", "pipe"],
      windowsHide: true,
      signal: options.signal,
    },
  );
  let stderr = "";
  let stdout = "";
  invocation.stderr.setEncoding("utf8");
  invocation.stderr.on("data", (chunk: string) => {
    stderr = `${stderr}${chunk}`.slice(-64 * 1024);
  });
  const forwarded =
    options.output === undefined
      ? (async () => {
          invocation.stdout.setEncoding("utf8");
          for await (const chunk of invocation.stdout) stdout += chunk;
        })()
      : writeArtifactOutput(options.output, invocation.stdout);
  let status: number;
  try {
    [status] = await Promise.all([
      new Promise<number>((resolve, reject) => {
        invocation.once("error", reject);
        invocation.once("close", (code, signal) =>
          resolve(signal === null ? (code ?? 1) : 1),
        );
      }),
      forwarded,
    ]);
  } catch (error) {
    invocation.stdout.destroy();
    invocation.kill();
    throw error;
  }
  if (status !== 0) {
    const detail = stderr.trim().split("\n").at(-1);
    throw new CodexSecurityError(
      detail?.replace(/^finalize_scan_contract\.py: error: /, "") ||
        options.failureMessage ||
        "Could not export Codex Security artifacts.",
    );
  }
  return { stdout, stderr };
}

export async function writeThreatModel(
  directory: string,
  options: HelperOptions = {},
): Promise<string> {
  const result = await runArtifactHelper(
    ["--scan-dir", directory, "--write-threat-model"],
    options,
  );
  return result.stderr.trim().replace(/^codex-security: warning: /u, "");
}

export interface ModelPathOptions extends HelperOptions {
  bundled?: boolean;
}

/** Read the current document path without making an optional projection required. */
export async function readThreatModelPath(
  directory: string,
  options: ModelPathOptions & { manifest?: ScanManifest } = {},
): Promise<string | null> {
  try {
    options.signal?.throwIfAborted();
    const { manifest, bundled, signal } = options;
    if (bundled && manifest?.scan.status === "completed") {
      if (!manifest.scan.threatModel) {
        // Only indexed Markdown can provide a historical model in a sealed scan.
        const historical = manifest.scan.artifacts.some(({ path }) =>
          /(?:^|\/)threat_?model\.md$/iu.test(
            normalizedScanRelativePath(path) ?? "",
          ),
        );
        if (!historical) return null;
      } else if (
        process.platform === "linux" ||
        process.platform === "darwin"
      ) {
        // Keep the Windows reader's reparse-point and sharing checks.
        return await readCompletedThreatModelPath(directory, manifest, signal);
      }
    }
    const result = await runArtifactHelper(
      ["--scan-dir", directory, "--describe-threat-model"],
      options,
    );
    return (JSON.parse(result.stdout) as ArtifactExportResult).path;
  } catch {
    options.signal?.throwIfAborted();
    return null;
  }
}

async function supportsSealedFileLookup(
  format: ExportFormat,
): Promise<boolean> {
  // Preserve the existing JSON route. New projections on Windows still
  // rely on the Python reader's reparse-point and sharing checks.
  if (process.platform !== "linux")
    return process.platform === "darwin" || format === "json";
  // On Linux the Node reader walks children through held parent descriptors.
  try {
    await access("/proc/self/fd", constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

// The artifact helper escapes non-printable characters in errors, including
// user-supplied paths. Preserve that boundary for in-process exports.
function exportFailure(cause: unknown): never {
  if (!(cause instanceof Error)) throw cause;
  const message = cause.message.replace(/[\p{C}\p{Z}]/gu, (char) => {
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
  if (message === cause.message) throw cause;
  throw new CodexSecurityError(message, { cause });
}

async function projectFindings(
  format: Exclude<ExportFormat, "md">,
  options: ArtifactExportArguments,
) {
  const { scanDir, sourceRoot, signal } = options;
  const source = await resolveArtifactSource(sourceRoot);
  let root;
  if (source) {
    root = await realpath(source.path, { encoding: "buffer" }).catch(
      () => undefined,
    );
    if (!root || !(await lstat(root).catch(() => undefined))?.isDirectory())
      throw new CodexSecurityError(
        "source root: expected an existing directory",
      );
  }
  const scan = await readSealedFindingsExport(
    scanDir,
    signal,
    format,
    options.expectedManifestDigest,
  );
  return {
    scanIdentity: scan.scanIdentity,
    ...(await renderFindings(scan, format, options, root)),
  };
}

async function renderFindings(
  scan: SealedFindingsExport,
  format: Exclude<ExportFormat, "md">,
  { savedDeferredCount, avitTemplate, signal }: ArtifactExportArguments,
  root?: Buffer,
) {
  // SARIF carries review notifications inside the report.
  if (format === "sarif") {
    const hashes: Map<FindingLocation, string> | undefined = root
      ? await (
          await contractHelper()
        ).sarifSourceHashes(
          root,
          scan.findings.findings.map(primaryLocation),
          signal,
        )
      : undefined;
    return {
      contents: findingsSarif(scan, savedDeferredCount, hashes),
      stderr: "",
    };
  }

  const count = scan.deferredCount ?? savedDeferredCount;
  const stderr = count
    ? `codex-security: warning: Deferred review items: ${count}\n`
    : "";
  if (format === "json") return { contents: scan.findingsBytes, stderr };
  const rows = scan.findings.findings;
  if (format === "csv")
    return { contents: renderFindingsCsv(rows, scan.mode), stderr };

  const path = avitTemplate!; // Required by resolveArtifactFormat.
  const template = await readFile(path, { signal }).catch((error: Error) => {
    signal?.throwIfAborted();
    throw new CodexSecurityError(
      `Could not read AVIT template ${path}: ${error.message}`,
      { cause: error },
    );
  });
  const avit = renderServiceNowAvit(rows, template, path);
  return { contents: avit.contents, stderr: stderr + avit.stderr };
}

export async function runArtifactExport(
  arguments_: ArtifactExportArguments,
  output?: ArtifactOutput,
  diagnostics: ArtifactOutput = process.stderr,
): Promise<string | undefined> {
  const artifact = arguments_.artifact ?? "findings";
  const { format, signal } = arguments_;
  resolveArtifactFormat(artifact, format, arguments_.avitTemplate);
  if (
    (artifact === "findings" || artifact === "threat-model") &&
    Object.hasOwn(ARTIFACT_EXPORT_FILENAMES, format) &&
    (!arguments_.includeMetadata ||
      (format === "md" && arguments_.output !== "-")) &&
    arguments_.pythonPath === undefined &&
    (arguments_.output === "-" || process.platform === "linux") &&
    (await supportsSealedFileLookup(format))
  ) {
    if (arguments_.sourceRoot !== undefined && format !== "sarif") {
      throw new CodexSecurityError(
        "source-root is only supported for SARIF exports",
      );
    }
    if (arguments_.avitTemplate && arguments_.output !== "-")
      await checkTemplateOutput(
        arguments_.avitTemplate,
        arguments_.output,
      ).catch(exportFailure);
    const projection =
      format === "md"
        ? readThreatModelExport(
            arguments_.scanDir,
            signal,
            arguments_.expectedManifestDigest,
          )
        : projectFindings(format, arguments_);
    const result = await projection.catch((error: Error) => {
      signal?.throwIfAborted();
      const missing = error.cause as NodeJS.ErrnoException | undefined;
      const path = resolve(arguments_.scanDir);
      if (missing?.code === "ENOENT" && missing.path?.toString() === path)
        exportFailure(
          new CodexSecurityError(
            `scan directory ${path}: expected an existing non-symlink directory: [Errno 2] No such file or directory: '${path}'`,
            { cause: error },
          ),
        );
      exportFailure(error);
    });
    const { contents: bytes, scanIdentity } = result;
    const stderr = "stderr" in result ? result.stderr : "";
    signal?.throwIfAborted();
    if (arguments_.output === "-") {
      if (stderr) writeOptionalDiagnostic(diagnostics, stderr);
      if (output === undefined) return bytes.toString("utf8");
      // Let the writer handle its pending callback and any late stream error.
      await abortable(
        () => writeArtifactOutput(output, artifactChunks(bytes, signal)),
        signal,
      );
      return;
    }
    if (
      await writeExportFile(
        arguments_,
        ARTIFACT_EXPORT_FILENAMES[format],
        bytes,
        scanIdentity,
        "unsealed" in result && result.unsealed,
      ).catch(exportFailure)
    ) {
      if (stderr) writeOptionalDiagnostic(diagnostics, stderr);
      if (arguments_.includeMetadata && "threatModel" in result)
        return JSON.stringify({
          path: resolve(arguments_.output),
          provenance: result.provenance,
          threatModel: result.threatModel,
        });
      return;
    }
  }
  const source = await resolveArtifactSource(arguments_.sourceRoot);
  const result = await runArtifactHelper(
    [
      "--scan-dir",
      arguments_.scanDir,
      ...(artifact === "findings" ? [] : ["--export-artifact", artifact]),
      "--export-format",
      arguments_.format,
      ...(arguments_.savedDeferredCount
        ? ["--saved-deferred-count", String(arguments_.savedDeferredCount)]
        : []),
      ...(arguments_.avitTemplate === undefined
        ? []
        : ["--avit-template", arguments_.avitTemplate]),
      ...(arguments_.output === "-"
        ? []
        : ["--export-output", arguments_.output]),
      ...(source === undefined ? [] : ["--source-root", source.path]),
      ...(arguments_.includeMetadata ? ["--export-metadata"] : []),
      ...(arguments_.noClobber ? ["--no-clobber"] : []),
    ],
    {
      pythonPath: arguments_.pythonPath,
      protectedRoot: source?.protectedRoots,
      signal: arguments_.signal,
      failureMessage:
        artifact === "findings"
          ? `Could not export Codex Security findings as ${arguments_.format.toUpperCase()}.`
          : "Could not export the saved threat model as Markdown.",
      ...(arguments_.output === "-" && output !== undefined ? { output } : {}),
    },
  );
  if (artifact === "findings" && result.stderr) {
    writeOptionalDiagnostic(diagnostics, result.stderr);
  }
  return (arguments_.output === "-" && output === undefined) ||
    arguments_.includeMetadata
    ? result.stdout
    : undefined;
}

// The returned path goes to Node, Python argv or both. Neither accepts a
// lossy replacement-character spelling of an undecodable POSIX pathname.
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
  if (!arguments_.output.isWellFormed())
    throw new CodexSecurityError("Export path cannot be represented as UTF-8.");
  const scanDir = await resolveParentTraversal(arguments_.scanDir, {
    allowMissing: true,
  });
  const canonicalScan = await exportRealpath(scanDir, true);
  const scanRelativeOutput = relative(scanDir, arguments_.output);
  const scanLocalOutput = join(
    "exports",
    ARTIFACT_EXPORT_FILENAMES[arguments_.format],
  );
  if (
    arguments_.output !== "-" &&
    !isOutsidePath(scanRelativeOutput) &&
    scanRelativeOutput !== scanLocalOutput
  ) {
    throw new CodexSecurityError(
      "The export output path cannot overwrite a scan artifact.",
    );
  }
  const outputPath =
    arguments_.output === "-"
      ? "-"
      : !isOutsidePath(scanRelativeOutput)
        ? join(canonicalScan, scanRelativeOutput)
        : join(
            await exportRealpath(dirname(arguments_.output)).catch(
              (error: NodeJS.ErrnoException) => {
                if (error.code === "ENOENT")
                  throw new CodexSecurityError(
                    `Export output directory does not exist: ${dirname(arguments_.output)}. Create the directory and retry.`,
                  );
                throw error;
              },
            ),
            basename(arguments_.output),
          );
  if (arguments_.output !== "-") {
    const canonicalCurrent = await exportRealpath(currentDirectory, true);
    let traversedSymlink = false;
    let expectedOutput: string | undefined;
    for (const directory of pathAncestors(dirname(arguments_.output))) {
      const metadata = await lstat(directory).catch(
        (error: NodeJS.ErrnoException) => {
          if (error.code === "ENOENT") return undefined;
          throw error;
        },
      );
      const canonicalDirectory =
        relative(currentDirectory, directory) === ""
          ? canonicalCurrent
          : metadata === undefined
            ? undefined
            : process.platform === "win32"
              ? await nativeRealpath(directory)
              : await exportRealpath(directory);
      if (canonicalDirectory !== undefined) {
        expectedOutput ??= resolve(
          canonicalDirectory,
          relative(directory, arguments_.output),
        );
        if (
          isWithin(canonicalCurrent, canonicalDirectory) &&
          (traversedSymlink ||
            !isWithin(canonicalCurrent, outputPath) ||
            relative(expectedOutput, outputPath) !== "")
        ) {
          throw new CodexSecurityError(
            "The export output path cannot traverse a repository symlink.",
          );
        }
      }
      // An external alias may select the repository, but links below it are
      // repository-owned. Check ancestors before counting the current link.
      traversedSymlink ||= metadata?.isSymbolicLink() ?? false;
      if (relative(currentDirectory, directory) === "") break;
    }
  }
  return {
    ...arguments_,
    scanDir: canonicalScan,
    output: outputPath,
    avitTemplate:
      arguments_.avitTemplate &&
      resolveConfigPath(currentDirectory, arguments_.avitTemplate),
  };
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
      failureMessage: "Could not export Codex Security scan artifacts",
    };
    source = await resolveSavedArtifact(
      options.source.scanId,
      artifact,
      async (args) => {
        if (options.pythonPath === undefined) {
          const saved = await tryBundledScanHistory(workbench, args);
          if (saved !== undefined) return saved;
        }
        const python = await resolvePluginPython({
          configuredPath: options.pythonPath,
          environment,
          protectedRoot: await artifactSourceProtectionRoots(sourceRoot),
          signal: options.signal,
        });
        return runWorkbench(
          { ...workbench, python, skipBundledHistory: true },
          args,
        );
      },
    );
  }
  const arguments_ = await resolveArtifactExportOutput(
    {
      ...source,
      artifact,
      format,
      output:
        options.output === "-" ? "-" : resolve(expandHome(options.output)),
      pythonPath: options.pythonPath,
      signal: options.signal,
      includeMetadata: artifact === "threat-model" && options.output !== "-",
      avitTemplate: options.avitTemplate,
      sourceRoot,
    },
    process.cwd(),
  );
  const metadata = await runArtifactExport(
    arguments_,
    options.output === "-" ? process.stdout : undefined,
  );
  const description =
    metadata === undefined
      ? null
      : (JSON.parse(metadata) as ArtifactExportResult);
  return {
    path: arguments_.output === "-" ? null : arguments_.output,
    provenance: description?.provenance ?? null,
  };
}

async function* artifactChunks(bytes: Buffer, signal?: AbortSignal) {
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
  value: string | Uint8Array | AsyncIterable<Uint8Array>,
): Promise<void> {
  const stream = output instanceof Writable ? output : undefined;
  let writePending = false;
  const destination = new Writable({
    write(chunk, _encoding, callback) {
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
  // An exporter may wait for the destination before producing another chunk.
  // Observe write failures before pipeline waits for the source to close.
  await Promise.all([
    finished(destination, { cleanup: true }),
    pipeline(source, destination),
  ]);
}

export function exportEnvironment(
  environment: NodeJS.ProcessEnv = process.env,
): NodeJS.ProcessEnv {
  return pythonUtf8Environment(
    Object.fromEntries(
      [
        "PATH",
        "Path",
        "PATHEXT",
        "SystemRoot",
        "SYSTEMROOT",
        "WINDIR",
        "TMP",
        "TEMP",
        "TMPDIR",
        "PYTHON",
        "XDG_CACHE_HOME",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
      ]
        .filter((key) => environment[key] !== undefined)
        .map((key) => [key, environment[key]]),
    ),
  );
}
