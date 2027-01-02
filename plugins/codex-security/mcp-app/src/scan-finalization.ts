import { hash } from "node:crypto";
import { lstatSync, realpathSync, statSync } from "node:fs";
import { join, resolve } from "node:path";
import { isDeepStrictEqual, parseArgs } from "node:util";
import {
  findingsWithinScope,
  parseCurrentFindings,
} from "./artifact-scan-draft";
import {
  canonicalManifestBytes,
  canonicalManifestDigest,
  normalizeFindingLines,
  parseContractJson,
} from "./contract-json";
import {
  deriveFindingIdentity,
  portableRelativePath,
  SealedContractError,
} from "./contract-values";
import { exportScanArtifact } from "./artifact-export";
import { findingsSarif } from "./findings-sarif";
import {
  compareCodePoints,
  escapeControls,
  unicodeEscape,
} from "./helpers/json";
import type {
  CoverageDocument,
  FindingsDocument,
  ScanManifest,
} from "./models";
import { asRecord, isRecord } from "./record";
import {
  openScanReadRoot,
  restoreScanArtifact,
  type FileVersions,
} from "./scan-read-root";
import { isReportable, scanReport } from "./scan-report";
import {
  digestSealedScanFiles,
  finalizationContract,
  isSealedExport,
  manifestIsSealed,
  readThreatModelExport,
  matchesSealedOutput,
  scanProvenance,
  reviewSummary,
  trackingReviewState,
} from "./sealed-contract";
import { requireDependencyChainReview } from "./workbench/dependency-chain-review";
import { stripScanText } from "./workbench/scan-text";
import { renderThreatModel } from "./threat-model-render";

export class RecoverableContractError extends SealedContractError {}

type Scan = ScanManifest["scan"];
type Reader = ReturnType<typeof openScanReadRoot>;
export type FindingScope =
  | { includePaths: readonly string[]; filePaths?: readonly string[] }
  | ReadonlySet<string>;
export interface FinalizationOptions {
  expectedCoverageMode?: string;
  completionBinding?: CompletionBinding;
  recoverUnsealed?: boolean;
  requireDependencyChainReview?: boolean;
  allowMissingWriteups?: boolean;
  verifyOwners?: (
    findings: FindingsDocument["findings"],
    warnings: string[],
  ) => Promise<void>;
  draftDocuments?: readonly [unknown, unknown, unknown];
  findingScope?: FindingScope;
  schemaDirectory?: string;
}

export type PreparedScanFinalization = NonNullable<
  Awaited<ReturnType<typeof prepareScanFinalization>>
>;

export type CompletionBinding = Pick<
  Scan,
  "startedAt" | "completedAt" | "producer" | "scope"
> & {
  scanId: Scan["id"];
  status?: Scan["status"];
  allowedTargetKinds: Scan["target"]["kind"][];
  target: Pick<
    Scan["target"],
    | "targetId"
    | "displayName"
    | "revision"
    | "baseRevision"
    | "headRevision"
    | "snapshotDigest"
  >;
  coverageMode: CoverageDocument["mode"];
};

const manifestFile = "scan-manifest.json";
const findingsFile = "findings.json";
const coverageFile = "coverage.json";
const portfolio = "hardening/hardening.md";

function populateManifest(manifest: ScanManifest, binding?: CompletionBinding) {
  manifest.documentType = "codex-security.scan-manifest";
  manifest.schemaVersion = "1.0";
  const scan = manifest.scan;
  delete scan.sealedAt;
  scan.status = binding?.status ?? "completed";
  scan.findingsRef = findingsFile;
  if ("coverageRef" in scan) scan.coverageRef = coverageFile;
  if (!binding) {
    const started = process.env.CODEX_SECURITY_STARTED_AT;
    if (started !== undefined) {
      scan.startedAt = started;
      scan.completedAt = new Date().toISOString();
    }
    return;
  }
  scan.id = binding.scanId;
  scan.startedAt = binding.startedAt;
  scan.completedAt = binding.completedAt;
  scan.producer = structuredClone(binding.producer);
  if (
    ("target" in scan && !isRecord(scan.target)) ||
    ("scope" in scan && !isRecord(scan.scope))
  )
    throw new SealedContractError("Expected target and scope objects.");
  const target = { ...scan.target };
  const required = (kind: string) =>
    kind === "git_revision" ? "revision" : "snapshotDigest";
  const [allowed] = binding.allowedTargetKinds;
  // Only rewrite a conflicting kind when the binding owns its coordinate.
  if (
    binding.allowedTargetKinds.length === 1 &&
    (!("kind" in target) || required(allowed) in binding.target)
  )
    target.kind = allowed;
  for (const field of [
    "revision",
    "baseRevision",
    "headRevision",
    "snapshotDigest",
  ])
    if (!(field in binding.target) && field !== required(target.kind))
      delete target[field];
  scan.target = { ...target, ...binding.target };
  scan.scope = { ...scan.scope, ...binding.scope };
}

function verifyBinding(
  scan: Scan,
  coverage: CoverageDocument,
  binding: CompletionBinding,
) {
  const expected = {
    id: binding.scanId,
    status: binding.status ?? "completed",
    producer: binding.producer,
    startedAt: binding.startedAt,
    completedAt: binding.completedAt,
  };
  for (const [label, actual, fields] of [
    ["manifest.scan", scan, expected],
    ["scan.target", scan.target, binding.target],
    ["manifest.scan.scope", scan.scope, binding.scope],
    ["coverage", coverage, { ...binding.scope, mode: binding.coverageMode }],
  ] as const)
    for (const [key, value] of Object.entries(fields))
      if (!isDeepStrictEqual(actual[key], value))
        throw new SealedContractError(
          `${label}.${key}: must match the workbench scan`,
        );
  if (!binding.allowedTargetKinds.includes(scan.target.kind))
    throw new SealedContractError(
      "scan.target.kind: must match the workbench target",
    );
}

function strip(value: unknown) {
  return typeof value === "string" ? stripScanText(value) : "";
}

function populateArtifactEnvelope(
  scan: Scan,
  findings: FindingsDocument,
  coverage: CoverageDocument,
  binding?: CompletionBinding,
) {
  findings.documentType = "codex-security.findings";
  findings.schemaVersion = "1.0";
  coverage.documentType = "codex-security.coverage";
  coverage.schemaVersion = "1.0";
  if (binding) {
    findings.scanId = coverage.scanId = binding.scanId;
    coverage.mode = binding.coverageMode;
    coverage.includePaths = scan.scope.includePaths;
    coverage.excludePaths = scan.scope.excludePaths;
  }
}

/** Bind an unsealed parent checkpoint, leaving final finding identities to sealing. */
export function bindScanDraft(
  manifest: ScanManifest,
  findings: FindingsDocument,
  coverage: CoverageDocument,
  binding: CompletionBinding,
) {
  const { scan } = manifest;
  if (manifestIsSealed(scan) || !Array.isArray(findings.findings))
    throw new SealedContractError(
      "Expected an unsealed manifest and a findings array.",
    );
  scan.reviewState = checkpointReviewState(coverage);
  delete scan.coverageRef;
  populateManifest(manifest, binding);
  populateArtifactEnvelope(scan, findings, coverage, binding);
  verifyBinding(scan, coverage, binding);
  scan.mode = coverage.mode;
  scan.review = reviewSummary(coverage);
  return {
    scanId: scan.id,
    findings: findings.findings,
    reviewState: coverage,
    scope: scan.scope,
    threatModel: scan.threatModel,
    complete: scan.complete,
  };
}

function populateDocuments(
  scan: Scan,
  findings: FindingsDocument,
  coverage: CoverageDocument,
  binding?: CompletionBinding,
) {
  delete coverage.completeness;
  populateArtifactEnvelope(scan, findings, coverage, binding);
  if (Array.isArray(coverage.openQuestions)) {
    coverage.openQuestions = coverage.openQuestions.flatMap((item: unknown) => {
      const row = asRecord(item);
      const question = strip(row ? row.question : item);
      if (!question) return [];
      if (row && !strip(row.followUpPrompt)) delete row.followUpPrompt;
      return [{ ...row, question }];
    });
  } else delete coverage.openQuestions;
}

function populateReview(scan: Scan, coverage: CoverageDocument) {
  if (!scan.coverageRef) {
    scan.mode = coverage.mode;
    scan.review = {
      ...reviewSummary(coverage),
      deferredCount: coverage.deferred?.length ?? 0,
    };
  }
}

function populateFindingIdentities(scan: Scan, findings: FindingsDocument) {
  try {
    const seen = new Set<string>();
    for (const [index, finding] of findings.findings.entries()) {
      if (!isRecord(finding))
        throw new SealedContractError(
          `findings[${index}]: expected an object.`,
        );
      if (scan.status === "completed") {
        const { findingId, occurrenceId, fingerprints, ...authored } = finding;
        parseCurrentFindings([authored], index);
      }
      if (!isRecord(finding.identity))
        throw new SealedContractError(
          `findings[${index}].identity: expected an object with an anchor.`,
        );
      Object.assign(
        finding,
        deriveFindingIdentity(
          scan.id,
          scan.target.targetId,
          finding.ruleId,
          finding.identity,
        ),
      );
      if (seen.has(finding.occurrenceId))
        throw new SealedContractError(
          `findings[${index}]: Duplicate occurrence identity; use identity.instance to split siblings.`,
        );
      seen.add(finding.occurrenceId);
      normalizeFindingLines(finding);
    }
  } catch (cause) {
    throw new RecoverableContractError(
      "Scan result contains invalid findings; repair the finding records before completion. " +
        (cause instanceof Error ? cause.message : String(cause)),
      { cause },
    );
  }
}

function available(root: Reader, path: string) {
  return root.hasFile(portableRelativePath(path, "scan file"));
}

// The chain verdict covers the advisories the reviewer received. Lookup
// failures need their own warning, even when no chain applies.
async function dependencyWarning(reader: Reader) {
  const name = "dependency-review/index.json";
  const unavailable =
    "Dependency advisory coverage is incomplete. The review index was unavailable.";
  try {
    const bytes = await reader.openFile(name)?.readAndClose();
    const summary = bytes && asRecord(parseContractJson(bytes));
    if (!summary) return unavailable;
    if (
      !Array.isArray(summary.index) ||
      summary.error ||
      (Array.isArray(summary.warnings) && summary.warnings.length) ||
      (Array.isArray(summary.missing) && summary.missing.length) ||
      summary.inconclusive
    )
      return `Dependency advisory coverage is incomplete. See ${name} for details.`;
  } catch {
    return unavailable;
  }
}

function supplementary(scan: Scan, coverage: CoverageDocument) {
  const paths = new Set<string>();
  const include = (value: string) => {
    const path = portableRelativePath(value, "supplementary artifact");
    if (!path.startsWith("artifacts/"))
      throw new SealedContractError("Expected a file under artifacts/.");
    paths.add(path);
    return path;
  };
  for (const row of coverage.surfaces)
    if (row.receiptRefs) row.receiptRefs = row.receiptRefs.map(include);
  const imported = asRecord(asRecord(scan.extensions)?.import);
  if (imported && "sourceRef" in imported)
    include(imported.sourceRef as string);
  if (new Set([...paths].map((path) => path.toLowerCase())).size !== paths.size)
    throw new SealedContractError("Duplicate sealed artifact path.");
  return [...paths].sort(compareCodePoints);
}

function record(path: string, value: unknown) {
  return {
    path,
    mediaType: "application/json",
    sha256: canonicalManifestDigest(value),
  };
}

function assertIdentity(
  reader: Reader,
  expected: { dev: bigint; ino: bigint },
) {
  const { dev, ino } = reader.verify();
  if (dev !== expected.dev || ino !== expected.ino)
    throw new SealedContractError("Scan directory changed during publication.");
}

export async function prepareScanFinalization(
  scanDir: string,
  options: FinalizationOptions = {},
) {
  if (!scanDir.isWellFormed() || resolve(scanDir) !== scanDir) return;
  if (
    !realpathSync
      .native(scanDir, { encoding: "buffer" })
      .equals(Buffer.from(scanDir))
  )
    throw new SealedContractError("Expected a canonical scan directory.");
  const reader = openScanReadRoot(scanDir, true);
  try {
    const identity = reader.verify();
    const inputDigests = new Map<string, string>();
    const warnings: string[] = [];
    const draft =
      options.draftDocuments && structuredClone(options.draftDocuments);
    async function document(index: number, name: string) {
      if (draft) return draft[index];
      const file = reader.openFile(name);
      if (!file)
        throw new SealedContractError(
          `${name}: expected a file inside the scan directory`,
        );
      const bytes = await file.readAndClose();
      inputDigests.set(name, hash("sha256", bytes));
      const value = parseContractJson(bytes);
      if (!isRecord(value))
        throw new SealedContractError(name + ": expected an object.");
      return value;
    }
    const manifest = (await document(0, manifestFile)) as ScanManifest;
    const { scan } = manifest;
    if (!isRecord(scan))
      throw new SealedContractError("manifest.scan: expected an object.");
    const wasSealed = manifestIsSealed(scan);
    if (wasSealed && draft) return;
    const binding = options.completionBinding;
    if (!wasSealed) {
      if (
        !draft &&
        !("review" in scan || "reviewState" in scan) &&
        available(reader, coverageFile)
      )
        scan.coverageRef = coverageFile;
      populateManifest(manifest, binding);
    }
    let findings = (await document(1, findingsFile)) as FindingsDocument;
    if (
      !draft &&
      !scan.coverageRef &&
      ["scope", "reviewState", "review"].some(
        (key) => key in scan && !isRecord(scan[key]),
      )
    )
      throw new SealedContractError("Invalid inline review.");
    const coverage = (
      draft || scan.coverageRef
        ? await document(2, coverageFile)
        : trackingReviewState(scan)
    ) as CoverageDocument;
    if (!wasSealed) {
      populateDocuments(scan, findings, coverage, binding);
      if (options.expectedCoverageMode === "deep_repository")
        coverage.inventoryStrategy = "repository";
      let discarded: string[] = [];
      if (options.recoverUnsealed && scan.status !== "completed") {
        // Recovery uses the workbench database. Standalone helpers also run
        // on Node installations without node:sqlite.
        const { recoverUnsealedFindings } =
          await import("./workbench/retained-findings");
        discarded = await recoverUnsealedFindings(
          scan,
          { document: findings },
          scanDir,
          warnings,
          options,
        );
      } else populateFindingIdentities(scan, findings);
      if (options.recoverUnsealed) {
        const { recoverUnsealedCoverage } =
          await import("./workbench/retained-coverage");
        recoverUnsealedCoverage(coverage, scanDir, warnings, discarded);
      }
      populateReview(scan, coverage);
      if (options.recoverUnsealed || !("hardening" in scan)) {
        const explicit = "hardening" in scan;
        try {
          if (explicit && scan.hardening?.portfolioPath !== portfolio)
            throw new SealedContractError("Expected hardening/hardening.md");
          if (!available(reader, portfolio))
            throw new SealedContractError(
              "Expected a portfolio file inside the scan directory",
            );
          scan.hardening = { portfolioPath: portfolio };
        } catch (error) {
          if (explicit)
            warnings.push(
              "Skipped malformed hardening portfolio: " +
                (error as Error).message +
                ".",
            );
          delete scan.hardening;
        }
      }
      scan.artifacts = [
        record(findingsFile, findings),
        ...(scan.coverageRef ? [record(coverageFile, coverage)] : []),
      ];
    }
    if (
      options.expectedCoverageMode &&
      coverage.mode !== options.expectedCoverageMode
    )
      throw new SealedContractError(
        `coverage.mode: must match selected scan mode ${options.expectedCoverageMode}`,
      );
    if (binding) verifyBinding(scan, coverage, binding);
    const contract = finalizationContract();
    if (wasSealed) {
      const result = await contract.read(scanDir, {
        schemaDirectory: options.schemaDirectory,
        expectedManifestDigest: "sha256:" + inputDigests.get(manifestFile),
      });
      for (const [raw, digest] of result.fileDigests) {
        const path = portableRelativePath(raw, "sealed artifact");
        if (inputDigests.has(path) && inputDigests.get(path) !== digest)
          throw new SealedContractError(
            "Scan input changed during validation.",
          );
        inputDigests.set(path, digest);
      }
      // Render the normalized view while retaining the original sealed bytes.
      findings = result.contract.findings;
    }
    const validate = await contract.validate(
      manifest,
      findings,
      coverage,
      options.schemaDirectory,
    );
    if (scan.hardening && !available(reader, scan.hardening.portfolioPath)) {
      throw new SealedContractError(
        "manifest.scan.hardening.portfolioPath: expected a file inside the scan directory",
      );
    }
    const scope = options.findingScope ?? { includePaths: ["."] };
    const diff = "has" in scope;
    const selected = findingsWithinScope(findings.findings, {
      ...(diff ? { includePaths: scope } : scope),
      excludePaths: binding?.scope.excludePaths,
    });
    if (wasSealed && selected.length !== findings.findings.length)
      throw new SealedContractError(
        "The sealed scan contains findings outside its requested scope; start a new scan to produce scoped results.",
      );
    const groups = [selected];
    if (selected.length !== findings.findings.length) {
      const retained = new Set(selected);
      groups.unshift(
        findings.findings.filter((finding) => !retained.has(finding)),
      );
    }
    const canOmit = !wasSealed && options.allowMissingWriteups;
    const linked = new Set<string>();
    // Check every path. Only retained findings can claim a link or produce a warning.
    for (const group of groups) {
      for (const [index, finding] of group.entries()) {
        if (!finding.writeup) continue;
        const { reportPath } = finding.writeup;
        if (!available(reader, reportPath)) {
          const message = `findings[${index}].writeup.reportPath: expected a file inside the scan directory`;
          if (!canOmit) throw new SealedContractError(message);
          delete finding.writeup;
          if (group === selected)
            warnings.push(
              `Skipped missing writeup for finding ${index + 1}: ${message}.`,
            );
        } else if (canOmit && group === selected && isReportable(finding)) {
          if (linked.has(reportPath)) {
            delete finding.writeup;
            warnings.push(
              `Skipped repeated writeup for findings[${index}] in ${findingsFile}: ${reportPath}.`,
            );
          } else linked.add(reportPath);
        }
      }
    }
    findings.findings = selected;
    if (!wasSealed) {
      // A draft cannot supply verified results. Keep unrelated extension fields.
      for (const { extensions } of selected) {
        const hint = extensions?.["ownerSuggestion"];
        if (extensions && isRecord(hint)) {
          delete hint.suggestions;
          delete hint.revision;
          if (!Object.keys(hint).length) delete extensions["ownerSuggestion"];
        }
      }
      if (
        selected.length &&
        scan.status === "completed" &&
        scan.target.kind === "git_revision"
      )
        await options.verifyOwners?.(selected, warnings);
      const refs = supplementary(scan, coverage);
      if (options.requireDependencyChainReview) {
        scan.extensions = {
          ...asRecord(scan.extensions),
          dependencyChainReview: requireDependencyChainReview(coverage),
        };
        const gap = await dependencyWarning(reader);
        if (gap) {
          warnings.push(gap);
          (scan.scope.limitations ??= []).push(gap);
        }
      }
      if (!scan.coverageRef) delete scan.reviewState;
      scan.artifacts = [
        record(findingsFile, findings),
        ...(scan.coverageRef ? [record(coverageFile, coverage)] : []),
      ];
      for (const { path, sha256 } of await digestSealedScanFiles(
        scanDir,
        refs,
        inputDigests,
      )) {
        inputDigests.set(path, sha256);
        scan.artifacts.push({
          path,
          sha256,
          mediaType: "application/octet-stream",
        });
      }
      validate();
    }
    available(reader, "report.md");
    const reportMarkdownBytes = scanReport(manifest, findings, coverage);
    assertIdentity(reader, identity);
    return {
      scanDir,
      manifest,
      findings,
      coverage,
      wasSealed,
      reportMarkdownBytes,
      warnings,
      identity,
      inputDigests,
      validate,
      readSealed: contract.read,
      schemaDirectory: options.schemaDirectory,
    };
  } finally {
    reader.close();
  }
}

export function checkpointReviewState(state: Record<string, unknown>) {
  const surfaces = state.surfaces ?? [];
  if (!Array.isArray(surfaces) || !surfaces.every(isRecord))
    throw new SealedContractError(
      "coverage.surfaces: expected an array of objects",
    );
  return {
    surfaces: surfaces.map(({ riskArea, ...item }) => item),
    explicitExclusions: state.explicitExclusions ?? [],
    deferred: state.deferred ?? [],
    ...Object.fromEntries(
      ["resolvedDeferred", "openQuestions", "reviews"]
        .filter((key) => key in state)
        .map((key) => [key, state[key]]),
    ),
  };
}

// Legacy seals may bind generated projections directly or through a hard link.
function sealedOutput(
  root: Reader,
  prepared: PreparedScanFinalization,
  name: string,
) {
  if (!prepared.wasSealed) return false;
  const output = lstatSync(join(prepared.scanDir, name), {
    bigint: true,
    throwIfNoEntry: false,
  });
  return matchesSealedOutput(
    { reader: root, path: prepared.scanDir, profile: "tracking" },
    prepared.manifest,
    name,
    output,
  );
}

function warn(warning: string) {
  console.error("codex-security: warning: " + escapeControls(warning));
}

async function publishProjections(
  root: Reader,
  prepared: PreparedScanFinalization,
  sourceRoot?: string,
  warnings?: string[],
) {
  const { scanDir, manifest } = prepared;
  const sarif = "exports/results.sarif";
  try {
    if (!sealedOutput(root, prepared, sarif)) {
      let source;
      if (sourceRoot) {
        source = realpathSync.native(sourceRoot, { encoding: "buffer" });
        if (!statSync(source).isDirectory())
          throw new Error("source root: expected an existing directory");
      }
      const sealed = await prepared.readSealed(scanDir, {
        findingsFormat: "sarif",
        expectedManifestDigest:
          "sha256:" +
          (prepared.wasSealed
            ? prepared.inputDigests.get(manifestFile)
            : canonicalManifestDigest(manifest)),
        schemaDirectory: prepared.schemaDirectory,
      });
      const contents = await findingsSarif(sealed, undefined, source);
      root.verifyOutputs();
      if (!sealedOutput(root, prepared, sarif))
        root.publishFile(sarif, contents);
    }
  } catch (error) {
    warn(
      `automatic SARIF export failed: ${error instanceof Error ? error.message : error}. ` +
        "Run `codex-security export <scan-dir> --export-format sarif` to retry.",
    );
  }
  root.verifyOutputs();
  publishScanModel(root, manifest, warnings);
}

function threatModelWarning(error: unknown) {
  return `Automatic threat model save failed: ${error instanceof Error ? error.message : String(error)}. Saved canonical content can be exported with \`codex-security export <result-dir> --artifact threat-model\`.`;
}

export function publishScanModel(
  root: Reader,
  { scan }: ScanManifest,
  warnings?: string[],
) {
  if (
    !scan.threatModel ||
    scan.artifacts?.some(
      ({ path }) =>
        portableRelativePath(path, "sealed artifact").toLowerCase() ===
        "threatmodel.md",
    )
  )
    return;
  try {
    const markdown = renderThreatModel({
      threatModel: scan.threatModel,
      provenance: scanProvenance(scan, manifestIsSealed(scan)),
    });
    root.publishFile("threatmodel.md", Buffer.from(markdown), true);
  } catch (error) {
    const warning = threatModelWarning(error);
    warn(warning);
    if (warnings && !warnings.includes(warning)) warnings.push(warning);
  }
}

export async function bindFinalizationInputs(
  { scanDir, inputDigests }: PreparedScanFinalization,
  versions: FileVersions = new Map(),
) {
  await digestSealedScanFiles(
    scanDir,
    [...inputDigests.keys()],
    inputDigests,
    versions,
  );
  return versions;
}

export async function writePreparedScanFinalization(
  prepared: PreparedScanFinalization & {
    beforeSeal?: (bytes: Buffer) => void;
    beforeBudgetStop?: (seal: Buffer, checkpoint: string) => void;
  },
  sourceRoot?: string,
  projectionWarnings?: string[],
  versions: FileVersions = new Map(),
) {
  const { scanDir, manifest, findings, coverage } = prepared;
  const { scan } = manifest;
  const reader = openScanReadRoot(
    scanDir,
    true,
    versions,
    prepared.inputDigests,
  );
  try {
    assertIdentity(reader, prepared.identity);
    await bindFinalizationInputs(prepared, versions);
    reader.verifyOutputs();
    if (!prepared.wasSealed) {
      const warnings = [
        ...new Set(
          [
            ...(scan.warnings ?? []),
            ...(projectionWarnings ?? []),
            ...prepared.warnings,
          ].map((message) =>
            message.replace(/[\ud800-\udfff]/gu, unicodeEscape),
          ),
        ),
      ];
      if (warnings.length) scan.warnings = warnings;
      prepared.validate();
      const authored: [string, Buffer][] = [
        [findingsFile, canonicalManifestBytes(findings)],
      ];
      if (scan.coverageRef)
        authored.push([coverageFile, canonicalManifestBytes(coverage)]);
      for (const [path, bytes] of authored)
        if (
          hash("sha256", bytes) !==
          scan.artifacts.find((item) => item.path === path)?.sha256
        )
          throw new SealedContractError(
            "Prepared scan contents changed before publication.",
          );
      if (
        !scan.coverageRef &&
        (prepared.beforeBudgetStop ||
          (!("preservedSources" in scan) &&
            !available(reader, "checkpoint-head.json")))
      ) {
        const checkpoint = canonicalManifestBytes({
          scanId: scan.id,
          complete: scan.status === "completed",
          scope: scan.scope,
          findings: findings.findings,
          reviewState: checkpointReviewState(coverage),
          ...(scan.threatModel ? { threatModel: scan.threatModel } : {}),
        });
        const name = hash("sha256", checkpoint) + ".json";
        if (!versions.has("checkpoint-head.json"))
          versions.set("checkpoint-head.json", undefined);
        reader.publishFile("checkpoints/" + name, checkpoint);
        // Bind a cost stop before replacing any of the accepted parent draft.
        prepared.beforeBudgetStop?.(canonicalManifestBytes(manifest), name);
        reader.publishFile(
          "checkpoint-head.json",
          canonicalManifestBytes({ checkpoint: name }),
        );
      }
      for (const [path, bytes] of authored) reader.publishFile(path, bytes);
      if (!scan.coverageRef) reader.publishFile(coverageFile, null);
    }
    if (!sealedOutput(reader, prepared, "report.md"))
      reader.publishFile("report.md", prepared.reportMarkdownBytes);
    if (!sealedOutput(reader, prepared, "report.html"))
      reader.publishFile("report.html", null);
    if (!prepared.wasSealed) {
      // Publish the manifest last. A failure after this point must never
      // restart the operation or overwrite a committed seal.
      const bytes = canonicalManifestBytes(manifest);
      prepared.beforeSeal?.(bytes);
      reader.publishFile(manifestFile, bytes);
      const seal = new Map(
        scan.artifacts.map(({ path, sha256 }) => [path, sha256]),
      );
      await digestSealedScanFiles(scanDir, [...seal.keys()], seal, versions);
    }
    reader.verifyOutputs();
    await publishProjections(reader, prepared, sourceRoot, projectionWarnings);
    reader.verifyOutputs();
    return versions;
  } finally {
    reader.close();
  }
}

export async function projectSavedModel(
  source: string | readonly [string, string, string],
  signal?: AbortSignal,
  schemaDirectory?: string,
): Promise<string> {
  try {
    signal?.throwIfAborted();
    const scanDir = typeof source === "string" ? source : source[0];
    const model = await readThreatModelExport(
      scanDir,
      signal,
      undefined,
      undefined,
      schemaDirectory,
    );
    // A policy draft is bound before the model turn. A valid manifest in a
    // replacement directory must never authorize publication there.
    const { dev, ino } = model.scanIdentity;
    const identity = [
      resolve(scanDir),
      String(BigInt.asUintN(64, dev)),
      String(BigInt.asUintN(64, ino)),
    ] as const;
    if (
      typeof source !== "string" &&
      (source[1] !== identity[1] || source[2] !== identity[2])
    )
      throw new Error("Policy output directory changed during generation.");
    const name = "threatmodel.md";
    const output = lstatSync(join(scanDir, name), {
      bigint: true,
      throwIfNoEntry: false,
    });
    if (await isSealedExport(scanDir, name, output, signal, model.unsealed))
      return "";
    signal?.throwIfAborted();
    await restoreScanArtifact(identity, name, model.contents, true);
    return "";
  } catch (error) {
    signal?.throwIfAborted();
    if (
      error instanceof Error &&
      error.message === "No saved threat model is available for this result."
    )
      return "";
    return threatModelWarning(error);
  }
}

export async function finalizeScanCommand(args: string[]) {
  const { values } = parseArgs({
    args,
    options: {
      help: { type: "boolean", short: "h" },
      "scan-dir": { type: "string" },
      "schema-dir": { type: "string" },
      "source-root": { type: "string" },
      "sarif-only": { type: "boolean" },
      "sarif-output": { type: "string" },
      "export-artifact": { type: "string" },
      "export-format": { type: "string" },
      "avit-template": { type: "string" },
      "export-output": { type: "string" },
      "saved-deferred-count": { type: "string" },
      "no-clobber": { type: "boolean" },
      "export-metadata": { type: "boolean" },
      "describe-threat-model": { type: "boolean" },
      "write-threat-model": { type: "boolean" },
    },
  });
  if (values.help) {
    console.log(
      "Usage: finalize-scan-contract --scan-dir <directory> [--schema-dir <directory>] [--source-root <directory>]\n" +
        "  [--describe-threat-model | --write-threat-model | --sarif-only [--sarif-output <file>]]\n" +
        "  [--export-artifact findings|threat-model] [--export-format json|sarif|csv|html|servicenow-avit|md]\n" +
        "  [--avit-template <file>] [--export-output <file>] [--no-clobber] [--export-metadata]",
    );
    return;
  }
  const path = values["scan-dir"];
  if (!path) throw new Error("--scan-dir is required.");
  const scanDir = realpathSync.native(path);
  const schemaDirectory = values["schema-dir"];
  if (values["describe-threat-model"]) {
    const { threatModel, provenance, path } = await readThreatModelExport(
      scanDir,
      undefined,
      undefined,
      undefined,
      schemaDirectory,
    );
    process.stdout.write(
      canonicalManifestBytes({ threatModel, provenance, path }),
    );
    return;
  }
  if (values["write-threat-model"]) {
    const warning = await projectSavedModel(
      scanDir,
      undefined,
      schemaDirectory,
    );
    if (warning) warn(warning);
    return;
  }

  const artifact = values["export-artifact"] ?? "findings";
  const format =
    values["export-format"] ?? (artifact === "threat-model" ? "md" : undefined);
  const output = values["export-output"];
  const sarif = values["sarif-only"];
  if (values["export-metadata"] && (artifact !== "threat-model" || !output))
    throw new Error(
      "--export-metadata requires a threat-model export with --export-output",
    );
  if (sarif && format !== undefined)
    throw new Error("--sarif-only cannot be combined with --export-format");
  if (output !== undefined && format === undefined)
    throw new Error("--export-output requires --export-format");
  if (values["sarif-output"] !== undefined && !sarif)
    throw new Error("--sarif-output requires --sarif-only");
  if (values["avit-template"] !== undefined && format !== "servicenow-avit")
    throw new Error(
      "--avit-template is only supported with --export-format servicenow-avit",
    );
  if (artifact !== "threat-model" && artifact !== "findings")
    throw new Error("--export-artifact must be findings or threat-model.");
  const selected = sarif ? "sarif" : format;
  if (selected !== undefined) {
    const saved = values["saved-deferred-count"];
    if (saved !== undefined && !/^-?\d+$/u.test(saved))
      throw new Error("--saved-deferred-count must be an integer");
    const { contents, metadata, stderr } = await exportScanArtifact({
      scanDir,
      schemaDirectory,
      artifact,
      format: selected,
      output: (sarif ? values["sarif-output"] : output) ?? "-",
      savedDeferredCount: saved === undefined ? undefined : Number(saved),
      avitTemplate: values["avit-template"],
      sourceRoot: values["source-root"],
      noClobber: values["no-clobber"],
      includeMetadata: values["export-metadata"],
    });
    if (stderr) process.stderr.write(stderr);
    if (contents) process.stdout.write(contents);
    if (metadata) process.stdout.write(canonicalManifestBytes(metadata));
    return;
  }
  const prepared = await prepareScanFinalization(scanDir, { schemaDirectory });
  if (!prepared) throw new Error("Cannot finalize this scan directory.");
  await writePreparedScanFinalization(prepared, values["source-root"]);
}
