import type {
  ArtifactExportArguments,
  ArtifactProjection,
} from "./artifact-format.js";
import type { LoadedContract } from "./contract-values.js";
import type { Finding } from "./models.js";

type ScanFileReader<T> = (
  directory: string,
  relativePath: string,
  context: string,
  signal?: AbortSignal,
) => Promise<T>;
export type RestorationIdentity = readonly [
  path: string,
  device: string,
  inode: string,
];

export type ParsedFinding = Partial<Finding> &
  Pick<Finding, "ruleId" | "title" | "locations" | "severity" | "provenance">;

export type CitedFinding = Pick<ParsedFinding, "locations" | "codeEvidence">;

/** The SDK-facing parts of the bundled helpers. The plugin checks its exports against this interface. */
export interface ContractHelpers {
  preserveProfilePaths(env: NodeJS.ProcessEnv): void;
  loadSealedContract(
    directory: string,
    options: {
      pluginRoot?: string;
      expectedScanId?: string;
      expectedManifestDigest?: string;
      validateRecoveryCoverage?: boolean;
      signal?: AbortSignal;
      profile?: "threat-model";
    },
  ): Promise<{
    contract: LoadedContract;
    scanDirectory: string;
    fileDigests: ReadonlyMap<string, string>;
    threatModelPath: string | null;
  }>;
  digestSealedScanFiles(
    directory: string,
    paths: readonly string[],
    expected: ReadonlyMap<string, string>,
  ): Promise<{ path: string; sha256: string; bytes: number }[]>;
  requireSealedScanFile: ScanFileReader<string>;
  readSealedScanFile: ScanFileReader<Buffer>;
  chainMarkdown(finding: Finding): string;
  pathText(path: string): string;
  readThreatModelExport(
    directory: string,
    signal?: AbortSignal,
    expectedManifestDigest?: string,
    pluginRoot?: string,
  ): Promise<{ path: string | null }>;
  projectSavedModel(
    directory: string | RestorationIdentity,
    signal?: AbortSignal,
  ): Promise<string>;
  exportScanArtifact(
    request: ArtifactExportArguments,
  ): Promise<ArtifactProjection>;
  scanRestorationIdentity(path: string): RestorationIdentity | null;
  restoreScanArtifact(
    identity: RestorationIdentity,
    path: string,
    contents: Uint8Array,
  ): Promise<void>;
  parseCurrentFindings(input: unknown): ParsedFinding[];
  sourceReferenceWarnings(
    root: string,
    findings: readonly CitedFinding[] | ReadonlyMap<number, CitedFinding>,
  ): Promise<string[]>;
  chainReferences(finding: ParsedFinding): readonly object[];
  createDraftDigest(): {
    update(name: string, contents: Buffer | undefined): void;
    finish(): string;
  };
  parseCanonicalScanDraft(input: {
    scanId?: string;
    manifest: Record<string, unknown>;
    findings: Record<string, unknown>;
    reviewState: Record<string, unknown>;
  }): { complete?: boolean };
  validatePatchRiskAssessment(value: unknown): Promise<string[]>;
  protectedHostPathResolver(
    cwd: string,
    roots: readonly string[],
  ): (path: string) => string | null;
  decodePosixBytes(bytes: Buffer): string;
  inventoryToolPath(
    path: string,
    cwd: string,
    roots: readonly string[],
    mode: "campaign" | "patch",
  ): {
    path: string;
    cleanup(): void;
    allows(path: string): boolean;
    safeHelpers(path: string): Promise<boolean>;
    verifyLinkedTools(): void;
  };
}
