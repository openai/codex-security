import { constants, type BigIntStats, type Stats } from "node:fs";
import { lstat, open, type FileHandle } from "node:fs/promises";
import { ContractValidationError, abortReason } from "./errors.js";
import { isRecord } from "./record.js";
import type {
  CoverageDocument,
  FindingsDocument,
  ScanManifest,
} from "./models.js";
import type { NormalizedTarget, ScanMode } from "./targets.js";
import { contractHelper } from "./bundled-plugin.js";
import { safeScopePath as sharedSafeScopePath } from "./contract-values.js";
export {
  DEFERRED_PATH_LOCATION,
  SEALED_DEFERRED_PATH_RULE,
  deriveFindingIdentity,
  hasRequiredFindingText,
} from "./contract-values.js";
/** @internal */
export { sha256Text } from "./contract-values.js";

const PRODUCER_NAME = "codex-security-plugin";
export interface ScanExpectation {
  repository: string;
  repositoryRevision: string | null;
  target: NormalizedTarget;
  excludePaths?: readonly string[];
  mode: ScanMode;
  pluginVersion: string;
}

export interface LoadedContract {
  mode: NonNullable<ScanManifest["scan"]["mode"]>;
  manifest: ScanManifest;
  findings: FindingsDocument;
  review: NonNullable<ScanManifest["scan"]["review"]>;
}

// Hosted receipts compare reread files with the bytes that passed validation.
export const validatedFileDigests = new WeakMap<
  ScanManifest,
  ReadonlyMap<string, string>
>();

export class ContractSchemaError extends ContractValidationError {}

type LoadContractOptions = {
  pluginRoot: string;
  expectedScanId?: string;
  expectedManifestDigest?: string;
  expectation?: ScanExpectation;
  workbenchValidated?: boolean;
  signal?: AbortSignal;
};

async function translateContractError<T>(
  signal: AbortSignal | undefined,
  operation: (helper: Awaited<ReturnType<typeof contractHelper>>) => Promise<T>,
): Promise<T> {
  try {
    return await operation(await contractHelper());
  } catch (error) {
    if (signal?.aborted) throw abortReason(signal);
    if (error instanceof ContractValidationError) throw error;
    const message = error instanceof Error ? error.message : String(error);
    if (error instanceof Error && error.name === "SealedContractSchemaError")
      throw new ContractSchemaError(message, { cause: error.cause });
    throw new ContractValidationError(message, {
      cause:
        error instanceof Error && error.name === "SealedContractError"
          ? error.cause
          : error,
    });
  }
}

export async function digestScanFiles(
  scanDirectory: string,
  paths: readonly string[],
  expected: ReadonlyMap<string, string>,
): Promise<{ path: string; sha256: string; bytes: number }[]> {
  return translateContractError(undefined, (helper) =>
    helper.digestSealedScanFiles(scanDirectory, paths, expected),
  );
}

export async function snapshotHostedSources(
  scanDirectory: string,
  manifest: ScanManifest,
): Promise<void> {
  const sources = manifest.scan["preservedSources"];
  if (!isRecord(sources)) return;
  // Checkpoint seals describe parsed content. Hash the bytes on disk at
  // validation so receipt collection can detect later changes.
  const expected = new Map(validatedFileDigests.get(manifest));
  const paths = Object.keys(sources).filter((path) => !expected.has(path));
  if (!paths.length) return;
  const files = await digestScanFiles(scanDirectory, paths, expected);
  for (const { path, sha256 } of files) expected.set(path, sha256);
  validatedFileDigests.set(manifest, expected);
}

export async function loadContract(
  scanDirectory: string,
  options: LoadContractOptions,
): Promise<LoadedContract> {
  return (await loadContractWithScanDirectory(scanDirectory, options)).contract;
}

export interface SealedFindingsExport extends LoadedContract {
  scanIdentity: { dev: bigint; ino: bigint };
  findingsBytes: Buffer;
  decimalFields: ReadonlyMap<object, ReadonlySet<string>>;
  deferredCount: number | undefined;
  deferredReasons: string[];
}

export async function readSealedFindingsExport(
  scanDirectory: string,
  signal?: AbortSignal,
  findingsFormat: "json" | "csv" | "servicenow-avit" | "sarif" = "json",
  expectedManifestDigest?: string,
  schemaDirectory?: string,
): Promise<SealedFindingsExport> {
  return translateContractError(signal, async (helper) => {
    const {
      findingsBytes,
      decimalFields,
      deferredReasons,
      contract,
      scanIdentity,
    } = await helper.loadSealedContract(scanDirectory, {
      profile: "findings-export",
      findingsFormat,
      expectedManifestDigest,
      schemaDirectory,
      signal,
    });
    const { manifest, review } = contract as LoadedContract;
    // Legacy SARIF lists each reason. Other legacy exports print the count.
    // For inline reviews a missing count can be supplied by saved history.
    const deferredCount = manifest.scan.coverageRef
      ? findingsFormat === "sarif"
        ? 0
        : (review.deferredCount ?? 0)
      : manifest.scan.review?.deferredCount;
    return {
      ...(contract as LoadedContract),
      scanIdentity,
      findingsBytes,
      decimalFields,
      deferredCount,
      deferredReasons,
    };
  });
}

export async function loadContractWithScanDirectory(
  scanDirectory: string,
  options: LoadContractOptions,
): Promise<{ contract: LoadedContract; scanDirectory: string }> {
  return translateContractError(options.signal, async (helper) => {
    const result = (await helper.loadSealedContract(scanDirectory, {
      pluginRoot: options.pluginRoot,
      expectedScanId: options.expectedScanId,
      expectedManifestDigest: options.expectedManifestDigest,
      signal: options.signal,
    })) as {
      contract: LoadedContract;
      scanDirectory: string;
      fileDigests: ReadonlyMap<string, string>;
    };
    if (options.expectation !== undefined)
      validateExpectation(
        result.contract.manifest,
        result.contract.mode,
        options.expectation,
        options.workbenchValidated === true,
      );
    validatedFileDigests.set(result.contract.manifest, result.fileDigests);
    return {
      contract: result.contract,
      scanDirectory: result.scanDirectory,
    };
  });
}

export async function requireScanFile(
  scanDirectory: string,
  relativePath: string,
  context: string,
  signal?: AbortSignal,
): Promise<string> {
  return translateContractError(signal, (helper) =>
    helper.requireSealedScanFile(scanDirectory, relativePath, context, signal),
  );
}

export async function readScanFile(
  scanDirectory: string,
  relativePath: string,
  context: string,
  signal?: AbortSignal,
): Promise<Buffer> {
  return translateContractError(signal, (helper) =>
    helper.readSealedScanFile(scanDirectory, relativePath, context, signal),
  );
}

export function safeScopePath(value: string): string {
  try {
    return sharedSafeScopePath(value);
  } catch (error) {
    throw new ContractValidationError(
      error instanceof Error ? error.message : String(error),
      { cause: error },
    );
  }
}

export async function readThreatModelExport(
  scanDirectory: string,
  signal?: AbortSignal,
  expectedManifestDigest?: string,
  schemaDirectory?: string,
): Promise<{
  path: string | null;
  scanIdentity: SealedFindingsExport["scanIdentity"];
  contents: Buffer;
  provenance: Record<string, unknown>;
  threatModel: Record<string, unknown>;
  unsealed: boolean;
}> {
  return translateContractError(signal, (helper) =>
    helper.readThreatModelExport(
      scanDirectory,
      signal,
      expectedManifestDigest,
      undefined,
      schemaDirectory,
    ),
  );
}

export async function readCompletedThreatModelPath(
  directory: string,
  manifest: ScanManifest,
  signal?: AbortSignal,
  pluginRoot?: string,
): Promise<string | null> {
  // Bind the optional document to the manifest the SDK already validated.
  const digest = validatedFileDigests.get(manifest)?.get("scan-manifest.json");
  if (!digest) return null;
  const helper = await contractHelper();
  if (!manifest.scan.threatModel) {
    const historical = await helper.readThreatModelExport(
      directory,
      signal,
      "sha256:" + digest,
      pluginRoot,
    );
    return historical.path;
  }
  const { threatModelPath } = await helper.loadSealedContract(directory, {
    pluginRoot,
    profile: "threat-model",
    expectedManifestDigest: `sha256:${digest}`,
    signal,
  });
  return threatModelPath;
}

function validateExpectation(
  manifest: ScanManifest,
  mode: LoadedContract["mode"],
  expectation: ScanExpectation,
  workbenchValidated = false,
): void {
  const scan = manifest.scan;
  if (scan.producer.name !== PRODUCER_NAME) {
    throw new ContractValidationError(
      `Manifest producer must be ${PRODUCER_NAME}, got ${scan.producer.name}.`,
    );
  }
  if (scan.producer.version !== expectation.pluginVersion) {
    throw new ContractValidationError(
      "Manifest producer version does not match the installed Codex Security plugin.",
    );
  }

  const expectedMode = expectedCoverageMode(
    expectation.target,
    expectation.mode,
  );
  if (mode !== expectedMode) {
    throw new ContractValidationError(
      `Coverage mode must be ${expectedMode}, got ${mode}.`,
    );
  }

  const requested = expectation.target;
  if (
    JSON.stringify(scan.scope.excludePaths) !==
    JSON.stringify(expectation.excludePaths ?? [])
  )
    throw new ContractValidationError(
      "Manifest exclusions do not match the requested scan scope.",
    );
  if (!workbenchValidated) {
    const target = scan.target;
    if (requested.kind === "refs" || requested.kind === "working_tree") {
      if (target.kind !== "git_diff") {
        throw new ContractValidationError(
          "Diff scan manifest target must be git_diff.",
        );
      }
      if (target.baseRevision !== requested.base) {
        throw new ContractValidationError(
          "Diff scan base revision does not match the request.",
        );
      }
      if (target.headRevision !== requested.head) {
        throw new ContractValidationError(
          "Diff scan head revision does not match the request.",
        );
      }
    } else if (target.kind === "git_diff") {
      throw new ContractValidationError(
        "Repository scan manifest target must not be git_diff.",
      );
    } else if (
      target.kind !== "directory_snapshot" &&
      expectation.repositoryRevision !== null &&
      target.revision !== expectation.repositoryRevision
    ) {
      throw new ContractValidationError(
        "Scan target revision does not match the repository.",
      );
    }
  }

  if (requested.kind === "paths") {
    const actualPaths = scan.scope.includePaths.map(safeScopePath);
    const actual = new Set(actualPaths);
    if (actualPaths.length === actual.size) {
      const expected = new Set(requested.paths);
      if (actual.size === expected.size && actual.isSubsetOf(expected)) return;
    }
    throw new ContractValidationError(
      "Manifest include paths do not match the requested path target.",
    );
  }
}

export function expectedCoverageMode(
  target: NormalizedTarget,
  mode: ScanMode,
): CoverageDocument["mode"] {
  if (target.kind === "paths") return "scoped_path";
  if (target.kind === "refs") return "branch_diff";
  if (target.kind === "working_tree") return "working_tree";
  return mode === "deep" ? "deep_repository" : "repository";
}

export async function sameCheckedFileDevice(
  file: FileHandle,
  checked: { path: string; metadata: Pick<Stats | BigIntStats, "dev" | "ino"> },
  opened: Pick<Stats | BigIntStats, "dev" | "ino">,
  platform: NodeJS.Platform = process.platform,
  openReference: (path: string, flags: number) => Promise<FileHandle> = open,
): Promise<boolean> {
  if (opened.ino !== checked.metadata.ino) return false;
  if (opened.dev === checked.metadata.dev) return true;
  if (platform !== "win32") return false;

  const [openedIdentity, checkedIdentity] = await Promise.all([
    file.stat({ bigint: true }),
    lstat(checked.path, { bigint: true }),
  ]);
  if (
    !openedIdentity.isFile() ||
    !checkedIdentity.isFile() ||
    openedIdentity.ino !== checkedIdentity.ino
  ) {
    return false;
  }

  const reference = await openReference(
    checked.path,
    constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK,
  );
  try {
    const referenceIdentity = await reference.stat({ bigint: true });
    return (
      referenceIdentity.isFile() &&
      openedIdentity.dev === referenceIdentity.dev &&
      openedIdentity.ino === referenceIdentity.ino
    );
  } finally {
    await reference.close();
  }
}
