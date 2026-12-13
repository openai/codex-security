import { isDeepStrictEqual as sameArray } from "node:util";
import { createHash, hash } from "node:crypto";
import { lstat, readFile, realpath } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { setImmediate } from "node:timers/promises";
import Ajv2020, { type ErrorObject } from "ajv/dist/2020.js";
import { regexes } from "zod";
import { normalizePersistedFindingDetails } from "./finding-normalization.js";
import { isUtf8 } from "node:buffer";
import { earlierUrlLiterals, nonblank } from "./threat-model-format.js";
import { renderThreatModel } from "./threat-model-render.js";
import { isRecord } from "./record.js";
import {
  adaptTrackingSchema,
  isTrackingDateTime,
  isTrackingRemoteAuthority,
  trackingPortableRelativePath,
} from "./tracking-contract-compat.js";
import type {
  CoverageDocument,
  FindingsDocument,
  ScanManifest,
} from "./models.js";
import { openScanReadRoot, scanParentProblem } from "./scan-read-root.js";
import { filesystemErrorMessage, fsPath } from "./helpers/helper-files.js";
import { decodePosixBytes, encodePosixPath } from "./helpers/posix-path.js";
import { escapeControls } from "./helpers/json.js";
import {
  SealedContractError as ContractValidationError,
  SealedContractSchemaError as ContractSchemaError,
  DEFERRED_PATH_LOCATION,
  SEALED_DEFERRED_PATH_RULE,
  deriveFindingIdentity,
  hasRequiredFindingText,
  safeScopePath,
  safeRelativePath,
  portableRelativePath,
} from "./contract-values.js";

const DOCUMENTS = {
  "scan-manifest.json": "scan-manifest.schema.json",
  "findings.json": "findings.schema.json",
  "coverage.json": "coverage.schema.json",
} as const;

type AdmissionProfile = "sdk" | "tracking";
type ContractProfile = AdmissionProfile | "threat-model";

type ScanRoot = {
  path: string;
  digestBuffer?: Buffer;
  reader: ReturnType<typeof openScanReadRoot>;
  profile: AdmissionProfile;
};
export interface LoadedSealedContract {
  mode: NonNullable<ScanManifest["scan"]["mode"]>;
  manifest: ScanManifest;
  findings: FindingsDocument;
  review: NonNullable<ScanManifest["scan"]["review"]>;
}

export function scanProvenance(
  scan: Record<string, unknown>,
  sealed: boolean,
  legacyDiff = false,
): Record<string, unknown> {
  const target = "target" in scan ? scan.target : {};
  if (!isRecord(target))
    throw new ContractValidationError(
      "manifest.scan.target: expected an object",
    );
  const base = !legacyDiff && target.kind === "git_diff" && target.baseRevision;
  const status =
    !sealed && scan.status === "completed" ? "draft" : (scan.status ?? null);
  return {
    source: "scan",
    scanId: scan.id ?? null,
    target: target.displayName ?? null,
    ...(base ? { baseRevision: base } : {}),
    revision:
      (base
        ? target.headRevision || target.revision
        : target.revision || target.headRevision) ?? null,
    snapshotDigest: target.snapshotDigest ?? null,
    scanScope: scan.scope ?? null,
    status,
    provisional: status !== "completed",
  };
}

function policyProvenance(
  policy: Record<string, unknown>,
): Record<string, unknown> {
  const { status = "completed", scope } = policy;
  return {
    source: "policy",
    target: policy.repository ?? null,
    revision: policy.revision ?? null,
    scanScope: scope ? { includePaths: [scope], excludePaths: [] } : null,
    status,
    provisional: status !== "completed",
  };
}

async function readThreatModelPath(
  root: ScanRoot,
  scan: Record<string, unknown>,
  signal?: AbortSignal,
  context = scanProvenance(scan, true),
  sealed = true,
): Promise<string | null> {
  const name = "threatmodel.md";
  const matches = (text: string) =>
    root.reader.matches(name, Buffer.from(text), signal);
  // Earlier diff documents omitted the base and preferred revision over headRevision.
  const versions = context.baseRevision
    ? [context, scanProvenance(scan, sealed, true)]
    : [context];
  for (const provenance of versions) {
    const input = { threatModel: scan.threatModel, provenance };
    const current = renderThreatModel(input);
    if (await matches(current)) return join(root.path, name);
    // Compare complete documents. Older structured bodies left block markers
    // unescaped, independently of the URL spelling in the generated footer.
    const patterns = current.includes("_")
      ? [undefined, ...earlierUrlLiterals]
      : [undefined];
    for (const pattern of patterns) {
      const rendered = pattern ? renderThreatModel(input, pattern) : current;
      if (pattern && rendered === current) continue;
      if (pattern && (await matches(rendered))) return join(root.path, name);
      if (!rendered.includes("\\")) continue;
      const earlier = renderThreatModel(input, pattern, true);
      if (earlier !== rendered && (await matches(earlier)))
        return join(root.path, name);
    }
  }
  return null;
}

export const legacyModelPaths = [
  "threatmodel.md",
  "THREAT_MODEL.md",
  "artifacts/01_context/threat_model.md",
  "threat_model.md",
];

async function readOptional(
  root: ScanRoot,
  name: string,
  signal?: AbortSignal,
) {
  try {
    return await readHeldFile(root, name, name, signal);
  } catch (error) {
    throwIfAborted(signal);
    if (
      error instanceof ContractValidationError &&
      nodeErrorCode(error.cause) === "ENOENT"
    )
      return undefined;
    throw error;
  }
}

export async function readThreatModelExport(
  scanDirectory: string,
  signal?: AbortSignal,
  expectedManifestDigest?: string,
  pluginRoot?: string,
  schemaDirectory?: string,
) {
  return withVerifiedScanRoot(scanDirectory, signal, readModel, "tracking");

  async function readModel(root: ScanRoot) {
    const scanIdentity = root.reader.verify();
    const manifest = await readOptional(root, "scan-manifest.json", signal);
    if (
      expectedManifestDigest !== undefined &&
      (!manifest ||
        expectedManifestDigest !== "sha256:" + hash("sha256", manifest))
    )
      throw new ContractValidationError(
        "The saved scan manifest changed during export.",
      );
    const document =
      manifest ?? (await readOptional(root, "policy-draft.json", signal));
    let seals: Map<string, string> | undefined;
    let provenance: Record<string, unknown> | undefined;
    if (document) {
      const name = manifest ? "scan-manifest.json" : "policy-draft.json";
      const data = parseJson(name, document, "model-draft");
      const record = manifest ? data.scan : data;
      if (!isRecord(record))
        throw new ContractValidationError("manifest.scan: expected an object");
      const index = record.artifacts;
      // A nonempty or malformed index always requires full seal validation.
      // Drafts can retain stale timestamps and non-Unicode source spellings.
      if (
        manifest &&
        index != null &&
        !(Array.isArray(index) && !index.length)
      ) {
        const loaded = await loadSealedContract(root.path, {
          profile: "threat-model-export",
          pluginRoot,
          schemaDirectory,
          expectedManifestDigest: `sha256:${hash("sha256", document)}`,
          signal,
        });
        seals = new Map(
          loaded.contract.manifest.scan.artifacts.map(({ path, sha256 }) => [
            portableContractPath(path, "sealed artifact path", root.profile),
            sha256,
          ]),
        );
      }
      if (data.documentType === "codex-security.policy-draft")
        provenance = policyProvenance(data);
      else if (isRecord(data.scan))
        provenance = scanProvenance(data.scan, seals !== undefined);
      else
        throw new ContractValidationError("manifest.scan: expected an object");
      if ("threatModel" in record) {
        const { threatModel } = record;
        if (!isRecord(threatModel))
          throw new ContractValidationError(
            `${manifest ? "manifest.scan" : "policy draft"}.threatModel: expected an object`,
          );
        try {
          const contents = Buffer.from(
            renderThreatModel({ threatModel, provenance }),
          );
          const path = await readThreatModelPath(
            root,
            record,
            signal,
            provenance,
            !!seals,
          ).catch(() => {
            // An unavailable projection does not invalidate a canonical model.
            throwIfAborted(signal);
            return null;
          });
          return {
            path,
            scanIdentity,
            contents,
            provenance,
            threatModel,
            unsealed: !seals,
          };
        } catch (cause) {
          throw new ContractValidationError(
            `threat model projection failed: ${cause instanceof Error ? cause.message : cause}`,
            { cause },
          );
        }
      }
    }
    for (const name of legacyModelPaths) {
      if (seals && !seals.has(name)) continue;
      const contents = await readOptional(root, name, signal);
      if (seals && (!contents || hash("sha256", contents) !== seals.get(name)))
        throw new ContractValidationError(`${name}: sealed artifact changed`);
      if (!contents) continue;
      if (!isUtf8(contents))
        throw new ContractValidationError(`${name}: expected UTF-8 Markdown`);
      const content = contents.toString("utf8");
      if (nonblank(content))
        return {
          path: join(root.path, name),
          scanIdentity,
          contents,
          unsealed: !seals,
          threatModel: { format: "markdown", content },
          provenance: provenance ?? {
            source: name,
            status: "unknown",
            provisional: true,
          },
        };
    }
    throw new ContractValidationError(
      "No saved threat model is available for this result.",
    );
  }
}

export async function loadSealedContract(
  scanDirectory: string,
  options: {
    pluginRoot?: string;
    schemaDirectory?: string;
    expectedScanId?: string;
    expectedManifestDigest?: string;
    signal?: AbortSignal;
    // Preserve the existing readers' admission rules without changing public SDK options.
    profile?:
      | ContractProfile
      | "validation"
      | "findings-export"
      | "threat-model-export";
    findingsFormat?: "json" | "csv" | "servicenow-avit" | "sarif";
  } = {},
): Promise<{
  contract: LoadedSealedContract;
  threatModelPath: string | null;
  scanDirectory: string;
  scanIdentity?: { dev: bigint; ino: bigint };
  fileDigests: ReadonlyMap<string, string>;
  findingsBytes: Buffer | undefined;
  decimalFields: Map<object, Set<string>>;
  deferredReasons: string[];
}> {
  return readSealedContract(scanDirectory, options);
}

// Give the standalone validator's public completion and artifact receipts
// before loading documents that the manifest has not bound.
function validateReceiptFields(manifest: Record<string, unknown>) {
  if (
    manifest.documentType !== "codex-security.scan-manifest" ||
    manifest.schemaVersion !== "1.0"
  )
    return;
  function required(value: unknown, location: string, expected: string): never {
    throw new ContractValidationError(location + ": expected " + expected, {
      reason:
        value == null ? "missing_required_field" : "invalid_required_field",
      location,
    });
  }
  const scan = manifest.scan;
  if (!isRecord(scan)) required(scan, "manifest.scan", "an object");
  const requireText = (key: string) => {
    if (!hasRequiredFindingText(scan[key]))
      required(scan[key], "manifest.scan." + key, "a non-empty string");
  };
  for (const key of ["id", "startedAt", "completedAt"]) requireText(key);
  if (
    !["completed", "failed", "canceled", "interrupted"].includes(
      scan.status as string,
    )
  )
    required(scan.status, "manifest.scan.status", "a terminal scan outcome");
  for (const key of ["producer", "target", "scope"])
    if (!isRecord(scan[key]))
      required(scan[key], "manifest.scan." + key, "an object");
  if ("coverageRef" in scan) requireText("coverageRef");
  requireText("findingsRef");
  if (!Array.isArray(scan.artifacts))
    required(scan.artifacts, "manifest.scan.artifacts", "an array");
  if (scan.artifacts.length) {
    const paths = new Set(
      scan.artifacts.map((item: unknown) =>
        isRecord(item) && typeof item.path === "string"
          ? trackingPortableRelativePath(item.path, "manifest.scan.artifacts")
          : undefined,
      ),
    );
    for (const name of [
      "findings.json",
      ...("coverageRef" in scan ? ["coverage.json"] : []),
    ])
      if (!paths.has(name))
        throw new ContractValidationError(
          "manifest.scan.artifacts: missing required artifact " + name,
          { reason: "missing_artifact_record", location: name },
        );
  }
  if (!("coverageRef" in scan)) {
    for (const key of ["mode", "review"])
      if (!(key in scan))
        required(
          undefined,
          "scan-manifest.schema.scan." + key,
          "a required schema property",
        );
  }
}

/** Compile the installed schemas once per matching plan. Each scan still
 * needs its own directory identity, sealed bytes and artifact checks. */
export function comparisonReader(pluginRoot = defaultPluginRoot()) {
  const profile = "tracking";
  let validators: ReturnType<typeof loadContractValidators> | undefined;
  return (
    directory: string,
    expectedScanId: string,
    expectedManifestDigest: string,
  ) =>
    readSealedContract(
      directory,
      { expectedScanId, expectedManifestDigest, profile },
      (validators ??= loadContractValidators(pluginRoot, undefined, profile)),
    );
}

async function readSealedContract(
  scanDirectory: string,
  options: NonNullable<Parameters<typeof loadSealedContract>[1]>,
  comparison?: ReturnType<typeof loadContractValidators>,
) {
  const operation =
    options.profile === "validation" ? "tracking" : (options.profile ?? "sdk");
  // Saved models share tracking's file checks, but follow the current
  // projection rules for Markdown content and integral line numbers.
  const exporting = operation === "findings-export";
  const format = options.findingsFormat ?? "json";
  const sarif = exporting && format === "sarif";
  const profile = operation === "sdk" ? "sdk" : "tracking";
  const validators = await (comparison ??
    loadContractValidators(
      options.pluginRoot ?? defaultPluginRoot(),
      options.signal,
      exporting || operation === "threat-model-export" ? "sdk" : operation,
      options.schemaDirectory,
    ));
  return withVerifiedScanRoot(
    scanDirectory,
    options.signal,
    readContract,
    comparison ? "sdk" : profile,
  );

  async function readContract(root: ScanRoot) {
    // Comparison preflight combines tracking's document rules with owned
    // directories, required writeups and the optional report output.
    if (comparison && root.path !== scanDirectory)
      throw new ContractValidationError(
        "Comparison requires a canonical scan directory.",
      );
    const scanRoot: ScanRoot = comparison ? { ...root, profile } : root;
    const fileDigests = new Map<string, string>();
    const payloads: Record<string, unknown> = {};
    const manifestFile = "scan-manifest.json";
    let findingsBytes: Buffer | undefined;
    const decimalFields = new Map<object, Set<string>>();
    async function readScanJson(filename: keyof typeof DOCUMENTS) {
      const bytes = await readHeldFile(
        scanRoot,
        filename,
        filename,
        options.signal,
      );
      if (exporting && filename === "findings.json") findingsBytes = bytes;
      fileDigests.set(filename, hash("sha256", bytes));
      const path =
        profile === "tracking" ? filename : join(scanRoot.path, filename);
      return parseJson(
        path,
        bytes,
        operation === "threat-model-export" ? "threat-model" : operation,
        sarif && filename === "findings.json" ? decimalFields : undefined,
      );
    }
    const rawManifest = await readScanJson(manifestFile);
    if (options.profile === "validation") validateReceiptFields(rawManifest);
    if (
      options.expectedManifestDigest !== undefined &&
      options.expectedManifestDigest !==
        `sha256:${fileDigests.get(manifestFile)}`
    ) {
      throw new ContractValidationError(
        "The sealed scan manifest changed after completion.",
      );
    }
    payloads[manifestFile] = rawManifest;
    const scan = rawManifest["scan"];
    if (
      exporting &&
      isRecord(scan) &&
      (scan["artifacts"] == null ||
        (Array.isArray(scan["artifacts"]) && scan["artifacts"].length === 0))
    )
      throw new ContractValidationError(
        `manifest.scan: ${format === "sarif" ? "SARIF projection" : format.toUpperCase() + " export"} requires a sealed scan`,
      );
    const hasCoverage = isRecord(scan) && scan["coverageRef"] !== undefined;
    for (const filename of ["findings.json", "coverage.json"] as const) {
      if (filename === "coverage.json" && !hasCoverage) continue;
      payloads[filename] = await readScanJson(filename);
    }
    throwIfAborted(options.signal);

    // Only SARIF needs evidence rows discarded by legacy normalization.
    const original = sarif
      ? (payloads["findings.json"] as FindingsDocument)
      : undefined;
    if (original) payloads["findings.json"] = structuredClone(original);
    let verified: Set<string> | undefined;
    for (const { filename, schemaName, validate } of validators) {
      if (filename === "coverage.json" && !hasCoverage) {
        if (profile === "sdk") continue;
        // Inline coverage shares nested data with the returned manifest.
        payloads[filename] = structuredClone(
          trackingReviewState((payloads[manifestFile] as ScanManifest).scan),
        );
      }
      const payload = payloads[filename];
      if (profile === "tracking" && filename === "findings.json") {
        // The tracking reader historically validates the normalized legacy view.
        // Seals continue to bind the original bytes read above.
        normalizePersistedFindings(payload, profile);
        validateParsedJson(payload, filename);
      } else if (profile === "tracking" && filename === "coverage.json") {
        normalizeTrackingCoverage(payload);
      }
      let valid: boolean;
      try {
        valid = validate(payload);
        if (
          valid === false &&
          profile === "sdk" &&
          filename === "findings.json"
        ) {
          normalizePersistedFindings(payload, profile);
          valid = validate(payload);
        }
        if (typeof valid !== "boolean") {
          throw new Error("asynchronous JSON Schema validation is unsupported");
        }
      } catch {
        throw new ContractSchemaError(`${schemaName}: invalid JSON Schema.`);
      }
      if (!valid) {
        throw schemaError(filename, validate.errors ?? []);
      }
      // The standalone validator reports tampered bytes before inspecting
      // the schema or semantics of the findings and coverage they encode.
      if (options.profile === "validation" && filename === manifestFile)
        verified = await verifyArtifactDigests(
          scanRoot,
          payload as ScanManifest,
          fileDigests,
          options.signal,
        );
      throwIfAborted(options.signal);
    }
    const manifest = payloads["scan-manifest.json"] as ScanManifest;
    const findings = payloads["findings.json"] as FindingsDocument;
    const coverage = payloads["coverage.json"] as CoverageDocument | undefined;
    const mode = coverage?.mode ?? manifest.scan.mode!;
    const review = coverage
      ? {
          // Tracking also validates synthetic coverage for inline reports.
          ...(hasCoverage && Array.isArray(coverage.deferred)
            ? { deferredCount: coverage.deferred.length }
            : {}),
          excludedPaths: (coverage.explicitExclusions ?? []).map(
            (entry) => entry.pattern,
          ),
        }
      : manifest.scan.review!;
    if (
      options.expectedScanId !== undefined &&
      manifest.scan.id !== options.expectedScanId
    ) {
      throw new ContractValidationError(
        `Scan artifacts do not match selected scan ${options.expectedScanId}.`,
      );
    }
    validateCanonicalContract(manifest, findings, coverage, profile);

    await validateSeal(
      scanRoot,
      manifest,
      findings,
      coverage,
      verified ??
        (await verifyArtifactDigests(
          scanRoot,
          manifest,
          fileDigests,
          options.signal,
        )),
      options.signal,
      Boolean(comparison),
    );
    if (comparison) scanRoot.reader.openFile("report.md")?.close();
    else if (operation === "tracking")
      await checkScanFile(scanRoot, "report.md", "report.md", options.signal);
    return {
      contract: { mode, manifest, findings: original ?? findings, review },
      threatModelPath:
        operation === "threat-model"
          ? await readThreatModelPath(scanRoot, manifest.scan, options.signal)
          : null,
      scanDirectory: scanRoot.path,
      ...(exporting ? { scanIdentity: scanRoot.reader.verify() } : {}),
      fileDigests,
      findingsBytes,
      decimalFields,
      deferredReasons: sarif
        ? (coverage?.deferred ?? []).map((item) => item.reason)
        : [],
    };
  }
}

/** Tracking validates this materialized coverage view for current manifests. */
export function trackingReviewState(scan: ScanManifest["scan"]) {
  const mode = scan.mode ?? "repository";
  return {
    surfaces: [],
    deferred: [],
    explicitExclusions: (scan.review?.excludedPaths ?? []).map((pattern) => ({
      pattern,
      reason: "Excluded from review",
    })),
    ...scan.reviewState,
    documentType: "codex-security.coverage",
    schemaVersion: "1.0",
    scanId: scan.id,
    mode,
    inventoryStrategy:
      mode === "scoped_path"
        ? mode
        : ["diff", "commit", "branch_diff", "working_tree"].includes(mode)
          ? "diff"
          : "repository",
    includePaths: scan.scope.includePaths,
    excludePaths: scan.scope.excludePaths,
  };
}

/** Normalize freshly parsed legacy details. Seals always cover the original bytes. */
function normalizePersistedFindings(
  payload: unknown,
  profile: AdmissionProfile,
): void {
  if (!isRecord(payload) || !Array.isArray(payload["findings"])) return;
  for (const finding of payload["findings"]) {
    if (isRecord(finding)) normalizePersistedFindingDetails(finding, profile);
  }
}

function normalizeTrackingCoverage(payload: unknown): void {
  if (!isRecord(payload) || !Array.isArray(payload["surfaces"])) return;
  for (const [surfaceIndex, surface] of payload["surfaces"].entries()) {
    if (!isRecord(surface) || !Array.isArray(surface["receiptRefs"])) continue;
    for (const [refIndex, reference] of surface["receiptRefs"].entries()) {
      if (typeof reference !== "string") continue;
      surface["receiptRefs"][refIndex] = trackingPortableRelativePath(
        reference,
        `coverage.surfaces[${surfaceIndex}].receiptRefs[${refIndex}]`,
      );
    }
  }
}

// Accept new documents only after schema and cross-document validation. The
// returned validator is reused if completion adds warnings before publication.
export async function validatePreparedDocuments(
  manifest: ScanManifest,
  findings: FindingsDocument,
  coverage: CoverageDocument,
  pluginRoot?: string,
  schemaDirectory?: string,
) {
  const validators = await loadContractValidators(
    pluginRoot ?? defaultPluginRoot(),
    undefined,
    "sdk",
    schemaDirectory,
  );
  const documents = {
    "scan-manifest.json": manifest,
    "findings.json": findings,
    "coverage.json": coverage,
  };
  const validate = () => {
    for (const rule of validators) {
      const value = documents[rule.filename as keyof typeof documents];
      validateParsedJson(value, rule.filename);
      if (rule.validate(value) !== true)
        throw schemaError(rule.filename, rule.validate.errors ?? []);
    }
    validateCanonicalContract(manifest, findings, coverage, "tracking");
    if (
      manifest.scan.status === "completed" &&
      manifest.scan.complete === false
    )
      throw new ContractValidationError(
        "Cannot validate an incomplete scan as completed.",
      );
  };
  validate();
  return validate;
}

function validateCanonicalContract(
  manifest: ScanManifest,
  findings: FindingsDocument,
  coverage: CoverageDocument | undefined,
  profile: AdmissionProfile,
): void {
  if (
    findings.scanId !== manifest.scan.id ||
    (coverage !== undefined && coverage.scanId !== manifest.scan.id)
  ) {
    throw new ContractValidationError(
      "Canonical contract scan IDs do not match.",
    );
  }
  if (
    coverage !== undefined &&
    !sameArray(coverage.includePaths, manifest.scan.scope.includePaths)
  ) {
    throw new ContractValidationError(
      "Coverage include paths do not match the manifest scope.",
    );
  }
  if (
    coverage !== undefined &&
    !sameArray(coverage.excludePaths, manifest.scan.scope.excludePaths)
  ) {
    throw new ContractValidationError(
      "Coverage exclude paths do not match the manifest scope.",
    );
  }

  const requireText = textValidator(profile);
  const scan = manifest.scan;
  for (const [context, value] of [
    ["manifest.scan.id", scan.id],
    ["manifest.scan.producer.name", scan.producer.name],
    ["manifest.scan.producer.version", scan.producer.version],
    ["scan.target.targetId", scan.target.targetId],
    ["scan.target.displayName", scan.target.displayName],
  ] as const)
    requireText(value, context);
  if (scan.target.kind === "git_revision")
    requireText(scan.target.revision, "scan.target.revision");
  else if (scan.target.snapshotDigest !== undefined)
    requireText(scan.target.snapshotDigest, "scan.target.snapshotDigest");
  if (coverage?.inventoryStrategy !== undefined)
    requireText(coverage.inventoryStrategy, "coverage.inventoryStrategy");
  if (profile === "tracking") {
    for (const [index, artifact] of scan.artifacts.entries()) {
      requireText(
        artifact.mediaType,
        `manifest.scan.artifacts[${index}].mediaType`,
      );
    }
  }
  const remote = manifest.scan.target.remote;
  if (remote !== undefined) {
    const authority = /^[A-Za-z][A-Za-z0-9+.-]*:\/\/([^/?#]+)/.exec(
      profile === "tracking" ? remote.replace(/^ +/u, "") : remote,
    )?.[1];
    if (
      remote.includes("\\") ||
      /[\u0000-\u001f\u007f-\u009f\u2028\u2029]/u.test(remote) ||
      authority === undefined
    ) {
      throw new ContractValidationError(
        "scan.target.remote: expected a sanitized canonical absolute URL.",
      );
    }
    if (authority.includes("@")) {
      throw new ContractValidationError(
        "scan.target.remote: remote URL must not contain credentials, query, or fragment.",
      );
    }
    if (profile === "tracking") {
      if (!isTrackingRemoteAuthority(authority)) {
        throw new ContractValidationError(
          "scan.target.remote: expected a sanitized canonical absolute URL.",
        );
      }
      if (/\?[^#]+|#./u.test(remote)) {
        throw new ContractValidationError(
          "scan.target.remote: remote URL must not contain credentials, query, or fragment.",
        );
      }
    } else {
      let parsed: URL;
      try {
        parsed = new URL(remote);
      } catch (error) {
        throw new ContractValidationError(
          "scan.target.remote: expected a sanitized canonical absolute URL.",
          { cause: error },
        );
      }
      if (parsed.protocol.length === 0 || parsed.host.length === 0) {
        throw new ContractValidationError(
          "scan.target.remote: expected a sanitized canonical absolute URL.",
        );
      }
      if (
        parsed.username.length > 0 ||
        parsed.password.length > 0 ||
        parsed.search.length > 0 ||
        parsed.hash.length > 0
      ) {
        throw new ContractValidationError(
          "scan.target.remote: remote URL must not contain credentials, query, or fragment.",
        );
      }
    }
  }

  for (const field of ["includePaths", "excludePaths"] as const) {
    for (const [index, value] of manifest.scan.scope[field].entries()) {
      try {
        if (profile === "tracking")
          safeRelativePath(value, "manifest scope path", true);
        else safeScopePath(value);
      } catch (error) {
        throw new ContractValidationError(
          `manifest.scan.scope.${field}[${index}]: expected a safe repository-relative POSIX path.`,
          { cause: error },
        );
      }
    }
  }

  const surfaceIds = new Set<string>();
  for (const [index, surface] of (coverage?.surfaces ?? []).entries()) {
    const context = `coverage.surfaces[${index}]`;
    requireText(surface.id, `${context}.id`);
    requireText(surface.label, `${context}.label`);
    if (profile === "tracking" && surfaceIds.has(surface.id)) {
      throw new ContractValidationError(`${context}.id: duplicate surface id.`);
    }
    surfaceIds.add(surface.id);
  }
  const activeDeferredIds = new Set<string>();
  for (const [index, deferred] of (coverage?.deferred ?? []).entries()) {
    activeDeferredIds.add(deferred.id);
    if (typeof deferred["candidateId"] === "string") {
      activeDeferredIds.add(deferred["candidateId"]);
    }
    for (const [pathIndex, path] of (deferred.paths ?? []).entries()) {
      const context = `coverage.deferred[${index}].paths[${pathIndex}]`;
      try {
        safeRelativePath(path, context, true);
      } catch (error) {
        throw new ContractValidationError(
          `${context}: expected a safe repository-relative POSIX path.`,
          { cause: error },
        );
      }
    }
  }
  if (profile === "tracking") {
    const resolvedDeferredIds = new Set<string>();
    for (const [index, resolved] of (
      coverage?.resolvedDeferred ?? []
    ).entries()) {
      const context = `coverage.resolvedDeferred[${index}]`;
      requireText(resolved.id, `${context}.id`);
      requireText(resolved.reason, `${context}.reason`);
      if (resolvedDeferredIds.has(resolved.id)) {
        throw new ContractValidationError(
          `${context}.id: duplicate resolved deferred id.`,
        );
      }
      if (activeDeferredIds.has(resolved.id)) {
        throw new ContractValidationError(
          `${context}.id: deferred work is still active.`,
        );
      }
      resolvedDeferredIds.add(resolved.id);
    }
  }
  validateFindingRows(manifest.scan, findings.findings, profile);
}

function textValidator(profile: AdmissionProfile) {
  const requireText = (value: string | undefined, context: string) => {
    if (profile === "sdk" && value === undefined) return;
    if (!hasRequiredFindingText(value ?? "")) {
      throw new ContractValidationError(
        `${context}: expected a non-empty string.`,
      );
    }
  };
  return requireText;
}

export function validateFindingRows(
  scan: ScanManifest["scan"],
  rows: FindingsDocument["findings"],
  profile: AdmissionProfile,
) {
  const requireText = textValidator(profile);
  const occurrenceIds = new Set<string>();
  for (const [findingIndex, finding] of rows.entries()) {
    const context = `findings.findings[${findingIndex}]`;
    if (occurrenceIds.has(finding.occurrenceId)) {
      throw new ContractValidationError(
        `${context}: duplicate finding occurrence identity; use identity.instance to split siblings.`,
      );
    }
    occurrenceIds.add(finding.occurrenceId);
    for (const [field, value] of [
      ["title", finding.title],
      ["summary", finding.summary],
      ["remediation", finding.remediation],
      ["confidence.rationale", finding.confidence.rationale],
      ["taxonomy.category", finding.taxonomy.category],
      ["provenance.source", finding.provenance.source],
      ...(finding.severity.score === undefined
        ? []
        : [["severity.scoringSystem", finding.severity.scoringSystem ?? ""]]),
    ]) {
      requireText(value, `${context}.${field}`);
    }
    for (const [locationIndex, location] of finding.locations.entries()) {
      const locationContext = `${context}.locations[${locationIndex}]`;
      try {
        safeRelativePath(location.path, `${locationContext}.path`);
      } catch (error) {
        throw new ContractValidationError(
          `${locationContext}.path: expected a safe repository-relative POSIX path.`,
          { cause: error },
        );
      }
      if ((location.endLine ?? location.startLine) < location.startLine) {
        throw new ContractValidationError(
          `${locationContext}.endLine: expected an integer >= startLine.`,
        );
      }
    }
    const evidenceIds = new Set<string>();
    for (const [evidenceIndex, evidence] of (
      finding.codeEvidence ?? []
    ).entries()) {
      const evidenceContext = `${context}.codeEvidence[${evidenceIndex}]`;
      if (profile === "tracking") {
        requireText(evidence.code, `${evidenceContext}.code`);
        if (evidenceIds.has(evidence.id)) {
          throw new ContractValidationError(
            `${evidenceContext}.id: duplicate code-evidence id.`,
          );
        }
        evidenceIds.add(evidence.id);
      }
      try {
        safeRelativePath(evidence.path, `${evidenceContext}.path`);
      } catch (error) {
        throw new ContractValidationError(
          `${evidenceContext}.path: expected a safe repository-relative POSIX path.`,
          { cause: error },
        );
      }
    }

    const { findingId, occurrenceId, fingerprints } = deriveFindingIdentity(
      scan.id,
      scan.target.targetId,
      finding.ruleId,
      finding.identity,
    );
    if (finding.findingId !== findingId) {
      throw new ContractValidationError(
        `${context}.findingId: does not match derived fingerprint identity.`,
      );
    }
    if (finding.occurrenceId !== occurrenceId) {
      throw new ContractValidationError(
        `${context}.occurrenceId: does not match scan occurrence identity.`,
      );
    }
    if (
      profile === "tracking"
        ? !sameArray(finding.fingerprints, fingerprints)
        : finding.fingerprints.primary !== fingerprints.primary
    ) {
      throw new ContractValidationError(
        `${context}.fingerprints: does not match derived fingerprint.`,
      );
    }
  }
}

function portableContractPath(
  value: string,
  context: string,
  profile: AdmissionProfile,
): string {
  return profile === "tracking"
    ? trackingPortableRelativePath(value, context)
    : portableRelativePath(value, context);
}

async function verifyArtifactDigests(
  root: ScanRoot,
  manifest: ScanManifest,
  fileDigests: Map<string, string>,
  signal?: AbortSignal,
) {
  const scan = manifest.scan;
  if (scan.status === "completed" && scan["complete"] === false) {
    throw new ContractValidationError(
      "Cannot validate an incomplete scan as completed.",
    );
  }

  const artifactPaths = new Set<string>();
  const artifactCollisionKeys = new Set<string>();
  for (const [index, artifact] of scan.artifacts.entries()) {
    throwIfAborted(signal);
    const context = `manifest.scan.artifacts[${index}]`;
    const normalized = portableContractPath(
      artifact.path,
      `${context}.path`,
      root.profile,
    );
    const collisionKey = normalized.toLowerCase();
    if (artifactCollisionKeys.has(collisionKey)) {
      throw new ContractValidationError(
        `${context}.path: duplicate artifact path.`,
      );
    }
    artifactPaths.add(normalized);
    artifactCollisionKeys.add(collisionKey);
    const digest =
      fileDigests.get(normalized) ??
      (await sha256ScanFile(root, normalized, context, signal)).sha256;
    if (digest !== artifact.sha256) {
      throw new ContractValidationError(
        `${context}: sealed artifact changed or is missing.`,
        { reason: "artifact_digest_mismatch", location: normalized },
      );
    }
    fileDigests.set(artifact.path, digest);
  }

  return artifactPaths;
}

async function validateSeal(
  root: ScanRoot,
  manifest: ScanManifest,
  findings: FindingsDocument,
  coverage: CoverageDocument | undefined,
  artifactPaths: Set<string>,
  signal?: AbortSignal,
  requireDerivedFiles = false,
): Promise<void> {
  const scan = manifest.scan;
  const requireSealedReference = (reference: unknown, context: string) => {
    throwIfAborted(signal);
    if (typeof reference !== "string") {
      throw new ContractValidationError(`${context}: expected a string.`);
    }
    const normalized = portableContractPath(
      reference,
      context.toLowerCase(),
      root.profile,
    );
    if (!normalized.startsWith("artifacts/")) {
      throw new ContractValidationError(
        `${context} must be under artifacts/: ${reference}`,
      );
    }
    if (!artifactPaths.has(normalized)) {
      throw new ContractValidationError(
        `${context} is missing from sealed artifacts: ${reference}`,
      );
    }
  };
  for (const surface of coverage?.surfaces ?? []) {
    if (root.profile === "tracking" && surface.receiptRefs === undefined)
      continue;
    for (const receipt of surface.receiptRefs) {
      requireSealedReference(receipt, "Coverage receipt");
    }
  }
  const extensions = scan["extensions"];
  const imported = isRecord(extensions) ? extensions["import"] : undefined;
  if (isRecord(imported) && "sourceRef" in imported) {
    requireSealedReference(imported["sourceRef"], "Import source");
  }

  if (root.profile === "tracking" && !requireDerivedFiles) return;
  for (const [index, finding] of findings.findings.entries()) {
    const writeup = finding.writeup;
    if (writeup === undefined) continue;
    await checkScanFile(
      root,
      writeup.reportPath,
      `findings[${index}].writeup.reportPath`,
      signal,
    );
  }
  const hardening = manifest.scan.hardening;
  if (hardening !== undefined) {
    await checkScanFile(
      root,
      hardening.portfolioPath,
      "manifest.scan.hardening.portfolioPath",
      signal,
    );
  }
}

async function withVerifiedScanRoot<T>(
  directory: string,
  signal: AbortSignal | undefined,
  read: (root: ScanRoot) => Promise<T>,
  profile?: ScanRoot["profile"],
): Promise<T> {
  const root = await requireScanRoot(directory, signal, profile);
  try {
    const result = await read(root);
    await verifyScanRoot(root, signal);
    return result;
  } finally {
    root.reader.close();
  }
}

/** Recheck the artifact index before publishing into the scan directory. */
export async function isSealedExport(
  scanDirectory: string,
  relativeOutput: string,
  output: { dev: bigint; ino: bigint } | undefined,
  signal?: AbortSignal,
  unsealedModel = false,
): Promise<boolean> {
  return withVerifiedScanRoot(
    scanDirectory,
    signal,
    async (root) => {
      const name = "scan-manifest.json";
      const bytes = unsealedModel
        ? await readOptional(root, name, signal)
        : await readHeldFile(root, name, name, signal);
      if (!bytes) return false;
      const manifest = parseJson(
        name,
        bytes,
        unsealedModel ? "model-draft" : "findings-export",
      ) as ScanManifest;
      if (unsealedModel && manifest.scan.artifacts == null) return false;
      return matchesSealedOutput(
        root,
        manifest,
        relativeOutput,
        output,
        signal,
      );
    },
    "tracking",
  );
}

export async function requireSealedScanFile(
  scanDirectory: string,
  relativePath: string,
  context: string,
  signal?: AbortSignal,
): Promise<string> {
  return withVerifiedScanRoot(scanDirectory, signal, async (root) => {
    await checkScanFile(root, relativePath, context, signal);
    return join(root.path, portableRelativePath(relativePath, context));
  });
}

export async function readSealedScanFile(
  scanDirectory: string,
  relativePath: string,
  context: string,
  signal?: AbortSignal,
): Promise<Buffer> {
  return withVerifiedScanRoot(scanDirectory, signal, (root) =>
    readHeldFile(root, relativePath, context, signal),
  );
}

async function requireScanRoot(
  scanDirectory: string,
  signal?: AbortSignal,
  profile: AdmissionProfile = "sdk",
): Promise<ScanRoot> {
  throwIfAborted(signal);
  const absolute = resolve(scanDirectory);
  let root: ScanRoot | undefined;
  try {
    const identity = await scanDirectoryIdentity(absolute);
    const path =
      process.platform === "win32"
        ? await realpath(absolute)
        : decodePosixBytes(
            await realpath(encodePosixPath(absolute), { encoding: "buffer" }),
          );
    throwIfAborted(signal);
    root = { path, reader: openScanReadRoot(path), profile };
    const current = await scanDirectoryIdentity(absolute);
    const canonical = await scanDirectoryIdentity(path);
    if (!sameArray(current, identity) || !sameArray(canonical, identity)) {
      throw new Error("scan directory changed while opening");
    }
    if (profile === "sdk") {
      try {
        await requireOwnedScanRoot(path);
      } catch (error) {
        throw new ContractValidationError(
          error instanceof Error
            ? error.message
            : "Scan directory must remain owned by the current user.",
          { cause: error },
        );
      }
    }
    root.reader.verify();
    throwIfAborted(signal);
    return root;
  } catch (error) {
    root?.reader.close();
    throwIfAborted(signal);
    if (error instanceof ContractValidationError) throw error;
    throw new ContractValidationError(
      "Scan directory must be an existing non-symlink directory.",
      { cause: error },
    );
  }
}

export async function matchesSavedArtifact(
  [path, dev, ino]: [string, string, string],
  relativePath: string,
  contents: Uint8Array,
) {
  const name = trackingPortableRelativePath(relativePath, "Saved artifact");
  const root = openScanReadRoot(path, true);
  try {
    const [currentDev, currentIno] = root.restorationIds();
    if (currentDev !== dev || currentIno !== ino) return false;
    return await root.matches(name, contents);
  } finally {
    root.close();
  }
}

async function scanDirectoryIdentity(path: string) {
  const metadata = await lstat(fsPath(path), { bigint: true });
  if (!metadata.isDirectory()) throw new Error("not a directory");
  return { dev: metadata.dev, ino: metadata.ino };
}

async function verifyScanRoot(
  root: ScanRoot,
  signal?: AbortSignal,
): Promise<void> {
  try {
    throwIfAborted(signal);
    if (root.profile === "sdk") await requireOwnedScanRoot(root.path);
    root.reader.verify();
    throwIfAborted(signal);
  } catch (error) {
    throwIfAborted(signal);
    throw new ContractValidationError(
      "Scan directory changed while reading the canonical contract.",
      { cause: error },
    );
  }
}

async function requireOwnedScanRoot(path: string): Promise<void> {
  if (process.platform === "win32") return;
  const effectiveUid = process.geteuid?.();
  const metadata = await lstat(encodePosixPath(path));
  if (effectiveUid !== undefined && metadata.uid !== effectiveUid)
    throw new ContractValidationError(
      `Scan output directory must be owned by the current user: ${path}`,
    );
  let current = dirname(path);
  while (true) {
    const parent = await lstat(encodePosixPath(current));
    const problem = scanParentProblem(parent, effectiveUid);
    if (problem)
      throw new ContractValidationError(
        `Scan output parent ${problem}: ${current}`,
      );
    const next = dirname(current);
    if (next === current) return;
    current = next;
  }
}

function openHeldFile(
  root: ScanRoot,
  relativePath: string,
  context: string,
  signal?: AbortSignal,
) {
  throwIfAborted(signal);
  const normalized = portableContractPath(relativePath, context, root.profile);
  try {
    const file = root.reader.openFile(normalized);
    if (file === null)
      throw Object.assign(new Error("missing file"), { code: "ENOENT" });
    return file;
  } catch (error) {
    if (
      root.profile === "sdk" &&
      nodeErrorCode(error) === "EACCES" &&
      error instanceof Error
    )
      throw new ContractValidationError(
        `${context}: unable to open the checked regular file. ${filesystemErrorMessage(error)}`,
        {
          cause: Object.assign(error, { path: join(root.path, normalized) }),
        },
      );
    throw new ContractValidationError(
      `${context}: expected a file inside the scan directory. ${filesystemErrorMessage(error)}`,
      {
        cause: error,
        ...(nodeErrorCode(error) === "ENOENT"
          ? { reason: "missing_artifact", location: normalized }
          : {}),
      },
    );
  }
}

async function checkScanFile(
  root: ScanRoot,
  relativePath: string,
  context: string,
  signal?: AbortSignal,
): Promise<void> {
  openHeldFile(root, relativePath, context, signal).close();
}

async function readHeldFile(
  root: ScanRoot,
  relativePath: string,
  context: string,
  signal?: AbortSignal,
  // Consume each chunk before its buffer is reused, in place of collecting it.
  consume?: (chunk: Buffer) => void,
): Promise<Buffer> {
  const chunkSize = 64 * 1024;
  const scratch = consume
    ? (root.digestBuffer ??= Buffer.allocUnsafe(chunkSize))
    : undefined;
  const chunks: Buffer[] = [];
  const onChunk = consume ?? ((chunk: Buffer) => chunks.push(chunk));
  const file = openHeldFile(root, relativePath, context, signal);
  try {
    while (true) {
      throwIfAborted(signal);
      const chunk = file.read(scratch ?? Buffer.allocUnsafe(chunkSize));
      if (chunk.length === 0) break;
      onChunk(chunk);
      await setImmediate();
    }
    throwIfAborted(signal);
    root.reader.verify();
  } finally {
    file.close();
  }
  return Buffer.concat(chunks);
}

async function sha256ScanFile(
  root: ScanRoot,
  relativePath: string,
  context: string,
  signal?: AbortSignal,
) {
  const digest = createHash("sha256");
  let bytes = 0;
  await readHeldFile(root, relativePath, context, signal, (chunk) => {
    digest.update(chunk);
    bytes += chunk.byteLength;
  });
  return { path: relativePath, sha256: digest.digest("hex"), bytes };
}

export async function digestSealedScanFiles(
  scanDirectory: string,
  relativePaths: readonly string[],
  expected: ReadonlyMap<string, string>,
) {
  return withVerifiedScanRoot(scanDirectory, undefined, async (root) => {
    const digests = [];
    for (const path of relativePaths) {
      const digest = await sha256ScanFile(root, path, path);
      const seal = expected.get(path);
      if (seal !== undefined && seal !== digest.sha256) {
        throw new ContractValidationError(
          `The sealed file ${path} changed before the hosted receipt was created.`,
        );
      }
      digests.push(digest);
      if (digest.bytes === 0) await setImmediate();
    }
    return digests;
  });
}

async function readJson(
  path: string,
  signal?: AbortSignal,
): Promise<Record<string, unknown>> {
  try {
    return parseJson(path, await readFile(path, { signal }));
  } catch (error) {
    throwIfAborted(signal);
    if (error instanceof ContractValidationError) throw error;
    if (nodeErrorCode(error) === "ENOENT") {
      throw new ContractValidationError(
        `Missing required contract document: ${path}`,
      );
    }
    throw new ContractValidationError(`${path}: unreadable JSON document.`, {
      cause: error,
    });
  }
}

function parseJson(
  path: string,
  bytes: Uint8Array,
  profile: ContractProfile | "findings-export" | "model-draft" = "sdk",
  sarifDecimals?: Map<object, Set<string>>,
): Record<string, unknown> {
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch (error) {
    throw new ContractValidationError(`${path}: unreadable JSON document.`, {
      cause: error,
      reason: "invalid_json",
      location: path,
    });
  }
  let payload: unknown;
  // Tracking rejects decimal line tokens. SARIF needs them for historical
  // evidence and for formatting severity scores (8 versus 8.0).
  const decimals = sarifDecimals ?? new Map<object, Set<string>>();
  function rememberDecimals(
    this: object,
    key: string,
    value: unknown,
    context?: { source?: string },
  ) {
    if (
      typeof value === "number" &&
      (key === "startLine" ||
        key === "endLine" ||
        (sarifDecimals && key === "score")) &&
      /[.eE]/u.test(context?.source ?? "")
    ) {
      const fields = decimals.get(this) ?? new Set<string>();
      decimals.set(this, fields.add(key));
    }
    return value;
  }
  try {
    payload = JSON.parse(
      text,
      profile === "tracking" || sarifDecimals ? rememberDecimals : undefined,
    );
  } catch (error) {
    const message = `${path}: invalid JSON: ${String(error)}`;
    throw new ContractValidationError(
      profile !== "sdk" && error instanceof SyntaxError
        ? escapeControls(message)
        : message,
      { cause: error, reason: "invalid_json", location: path },
    );
  }
  if (!isRecord(payload)) {
    throw new ContractValidationError(`${path}: expected a JSON object.`);
  }
  const trackingFindings =
    profile !== "sdk" && payload["documentType"] === "codex-security.findings";
  validateParsedJson(
    payload,
    path,
    !trackingFindings && profile !== "model-draft",
  );
  const findings = payload["findings"];
  if (!trackingFindings || !decimals.size || !Array.isArray(findings))
    return payload;
  for (const [findingIndex, finding] of findings.entries()) {
    if (!isRecord(finding)) continue;
    for (const field of ["locations", "codeEvidence"]) {
      const rows = finding[field];
      if (!Array.isArray(rows)) continue;
      for (const [rowIndex, row] of rows.entries()) {
        const fields = decimals.get(row);
        if (!fields) continue;
        if (sarifDecimals) {
          // Normalize canonical coordinates, including 41.0 or 41e0.
          decimals.delete(row);
        } else {
          const line = fields.has("startLine") ? "startLine" : "endLine";
          throw new ContractValidationError(
            `${path}.findings[${findingIndex}].${field}[${rowIndex}].${line}: expected an integer JSON number.`,
          );
        }
      }
    }
  }
  return payload;
}

export function validateParsedJson(
  value: unknown,
  context: string,
  validateStrings = true,
): void {
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new ContractValidationError(
        `${context}: non-finite JSON numbers are not supported.`,
      );
    }
    if (Number.isInteger(value) && !Number.isSafeInteger(value)) {
      throw new ContractValidationError(
        `${context}: unsafe integer-valued JSON numbers are not supported.`,
      );
    }
    return;
  }
  if (typeof value === "string") {
    if (validateStrings && !value.isWellFormed()) {
      throw new ContractValidationError(
        `${context}: expected well-formed Unicode JSON strings.`,
      );
    }
    return;
  }
  if (Array.isArray(value)) {
    for (const [index, item] of value.entries()) {
      validateParsedJson(item, `${context}[${index}]`, validateStrings);
    }
    return;
  }
  if (isRecord(value)) {
    for (const [key, item] of Object.entries(value)) {
      if (validateStrings && !key.isWellFormed()) {
        throw new ContractValidationError(
          `${context}: expected well-formed Unicode JSON keys.`,
        );
      }
      validateParsedJson(
        item,
        `${context}[${JSON.stringify(key)}]`,
        validateStrings,
      );
    }
  }
}

async function loadContractValidators(
  pluginRoot: string,
  signal?: AbortSignal,
  profile: ContractProfile = "sdk",
  schemaDirectory = join(pluginRoot, "schemas"),
) {
  // The plugin schemas are the immutable v0 contract. They are valid Draft
  // 2020-12 but intentionally omit redundant local `type` keywords that Ajv's
  // optional strict-schema linter requires.
  const ajv = new Ajv2020({ allErrors: false, strict: false, verbose: true });
  ajv.addFormat("date-time", {
    type: "string",
    validate:
      profile !== "sdk"
        ? (value: string) => isTrackingDateTime(value, validRfc3339DateTime)
        : validRfc3339DateTime,
  });
  const validators = [];
  for (const [filename, schemaName] of Object.entries(DOCUMENTS)) {
    const schema = await readJson(
      join(schemaDirectory, schemaName),
      signal,
    ).catch((error: unknown) => {
      throwIfAborted(signal);
      const message = error instanceof Error ? error.message : String(error);
      throw new ContractSchemaError(
        profile !== "sdk" &&
          error instanceof ContractValidationError &&
          (error.cause instanceof SyntaxError ||
            (error.cause instanceof Error &&
              ("errno" in error.cause || "winerror" in error.cause)))
          ? escapeControls(message)
          : message,
        { cause: error },
      );
    });
    if (profile !== "sdk") adaptTrackingSchema(filename, schema, profile);
    try {
      const validate = ajv.compile(schema);
      if ("$async" in validate && validate.$async === true) {
        throw new Error("asynchronous JSON Schema validation is unsupported");
      }
      validators.push({ filename, schemaName, validate });
    } catch {
      throw new ContractSchemaError(`${schemaName}: invalid JSON Schema.`);
    }
    throwIfAborted(signal);
  }
  return validators;
}

function throwIfAborted(signal?: AbortSignal): void {
  if (!signal?.aborted) return;
  throw (
    signal.reason ??
    new DOMException("The operation was aborted.", "AbortError")
  );
}

const RFC3339_DATE_TIME = new RegExp(
  regexes.datetime({ offset: true }).source,
  "i",
);

function validRfc3339DateTime(value: string): boolean {
  return !value.startsWith("0000") && RFC3339_DATE_TIME.test(value);
}

function schemaError(
  filename: string,
  errors: readonly ErrorObject[],
): ContractValidationError {
  const first = errors[0];
  if (
    filename === "coverage.json" &&
    first?.keyword === "oneOf" &&
    Array.isArray(first.schema) &&
    first.schema.some(
      (rule, index) =>
        isRecord(rule) &&
        rule["$comment"] === SEALED_DEFERRED_PATH_RULE &&
        first.params["passingSchemas"]?.includes(index),
    )
  ) {
    const match = DEFERRED_PATH_LOCATION.exec(first.instancePath);
    if (match)
      return new ContractValidationError(
        `coverage.deferred[${match[1]}].paths[${match[2]}]: expected a safe repository-relative POSIX path.`,
      );
  }
  const location = first?.instancePath
    ? JSON.stringify(first.instancePath)
    : "<root>";
  const keyword = first?.keyword ?? "unknown";
  const count = errors.length;
  return new ContractValidationError(
    `${filename}:${location}: schema validation failed (${keyword}${keyword === "format" && first?.params["format"] === "date-time" ? "; date-time" : ""}; ${count} ${count === 1 ? "error" : "errors"})${first?.message ? `: ${first.message}` : ""}.`,
    keyword === "required" ? { reason: "missing_required_field" } : undefined,
  );
}

function nodeErrorCode(error: unknown): string | undefined {
  return typeof error === "object" && error !== null && "code" in error
    ? String(error.code)
    : undefined;
}

export function matchesSealedOutput(
  root: ScanRoot,
  manifest: ScanManifest,
  relativeOutput: string,
  output: { dev: bigint; ino: bigint } | undefined,
  signal?: AbortSignal,
) {
  for (const { path } of manifest.scan.artifacts) {
    const context = `sealed artifact ${path}`;
    if (portableContractPath(path, context, root.profile) === relativeOutput)
      return true;
    if (!output) continue;
    const file = openHeldFile(root, path, context, signal);
    try {
      const { dev, ino } = file.stat();
      if (output.dev === dev && output.ino === ino) return true;
    } finally {
      file.close();
    }
  }
  return false;
}

export function defaultPluginRoot() {
  return dirname(
    dirname(
      import.meta.url.startsWith("file:")
        ? fileURLToPath(import.meta.url)
        : import.meta.url,
    ),
  );
}
