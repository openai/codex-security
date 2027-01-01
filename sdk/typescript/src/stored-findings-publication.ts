import {
  crowdstrikeReportFormat,
  crowdstrikeGitScan,
} from "./crowdstrike-findings.js";
import { isDeepStrictEqual } from "node:util";
import { isCloudImportProvider } from "./external-import-contract.js";
import { CodexSecurityError } from "./errors.js";
import type { Provider } from "./external-import-models.js";
import {
  distinctSourceRepositories,
  recordExternalFindingPublications,
  selectLocalExternalFindings,
  type LocalExternalFindingSelection,
  type LocalFindingReceipt,
  type LocalExternalImportDependencies,
  type StoredExternalFinding,
} from "./external-findings-local.js";
import {
  cloudReviewDigest,
  prepareNormalizedPublication,
  type WorkbenchPublication,
  type ExternalPublicationDependencies,
  type ExternalPublicationPreview,
  type ExternalPublicationResult,
  type PreparedExternalPublication,
} from "./external-findings-publish.js";
import {
  NoPublishableFindingsError,
  externalImportDisposition,
  sourcePositionCounter,
  type ExternalFindings,
  type ExternalSourceRepository,
} from "./external-findings.js";
import { trivySourcePositions } from "./trivy-findings.js";
import { projectStoredFinding } from "./stored-finding-projection.js";

type Dependencies = ExternalPublicationDependencies &
  LocalExternalImportDependencies;
type Reference = Pick<
  StoredExternalFinding,
  "id" | "version" | "provider" | "sourceKey" | "sourceFindingId"
>;
type Metadata = Pick<ExternalFindings, "read" | "excluded" | "report">;

export interface StoredFindingsPublicationGroup {
  /** Prepare this selection again to resume the same reviewed source in another process. */
  selection: LocalExternalFindingSelection;
  preview: ExternalPublicationPreview;
  reviewId: string;
  publish(reviewId: string): Promise<ExternalPublicationResult>;
}

export interface StoredFindingsPublication {
  groups: StoredFindingsPublicationGroup[];
  excluded: (Reference & { reason: string })[];
}

function reference({
  id,
  version,
  provider,
  sourceKey,
  sourceFindingId,
}: StoredExternalFinding): Reference {
  return { id, version, provider, sourceKey, sourceFindingId };
}

function cloudSelection(
  rows: StoredExternalFinding[],
  sourceRepositories: readonly ExternalSourceRepository[],
  inspectorMap: ReadonlyMap<string, string> | undefined,
  metadata?: Metadata,
): ExternalFindings {
  const selected: ExternalFindings = {
    read: metadata?.excluded.length ?? 0,
    findings: [],
    excluded: [...(metadata?.excluded ?? [])],
    report:
      metadata?.report ??
      (rows[0]?.provider === "crowdstrike"
        ? { format: crowdstrikeReportFormat }
        : undefined),
  };
  const nextPosition = sourcePositionCounter(selected.excluded);
  const trivy =
    rows[0]?.provider === "trivy" && metadata
      ? trivySourcePositions(
          metadata,
          rows.map((row) => row.sourceFindingId),
        )
      : undefined;
  for (const row of rows) {
    const projection = projectStoredFinding(
      row,
      sourceRepositories,
      inspectorMap,
    );
    selected.findings.push(...projection.findings);
    if (trivy) {
      const positions = trivy.get(row.sourceFindingId)!;
      for (const item of projection.excluded)
        for (const position of positions)
          selected.excluded.push({ ...item, position });
      continue;
    }
    selected.read += projection.read;
    const positions = Array.from({ length: projection.read }, nextPosition);
    for (const item of projection.excluded)
      selected.excluded.push({
        ...item,
        position: positions[item.position - 1]!,
        source_finding_id: row.sourceFindingId,
        ...(projection.read > 1 && {
          reason: `Retained trace ${item.position} in ${JSON.stringify(row.sourceFindingId)} (position in stored selection order): ${item.reason}`,
        }),
      });
  }
  // A native source may account for additional input observations, and an agent
  // report may count a grouped occurrence once before its traces are expanded.
  selected.read = Math.max(selected.read, metadata?.read ?? 0);
  selected.excluded.sort((a, b) => a.position - b.position);
  return selected;
}

function receiptRecorder(
  rows: StoredExternalFinding[],
  dependencies: Dependencies,
  localId: (cloudId: string) => string,
): WorkbenchPublication["record"] {
  const repository = rows[0]!.repository;
  const pins = new Map(
    rows.map(({ id, version, sourceFindingId }) => [
      sourceFindingId,
      { id, version },
    ]),
  );
  if (pins.size !== rows.length)
    throw new CodexSecurityError(
      "Stored findings from the same source must have unique source finding IDs.",
    );
  function pin(cloudId: string) {
    const version = pins.get(localId(cloudId));
    if (!version)
      throw new CodexSecurityError(
        "The publication receipt refers to a finding outside the stored selection.",
      );
    return version;
  }
  return async (
    { accountId, cloudApiUrl, destination, findings },
    receipts,
    privateJobId,
  ) => {
    const entries: LocalFindingReceipt[] = [];
    if (privateJobId) {
      for (const finding of findings)
        entries.push({
          ...pin(finding.source_finding_id),
          receiptId: privateJobId,
          outcome: "private_job",
        });
    }
    for (const { receipt, saved } of receipts)
      for (const item of saved)
        entries.push({
          ...pin(item.expected.source_finding_id),
          receiptId: receipt.id,
          outcome: item.outcome,
          cloudFindingId: item.canonical_finding_id,
        });
    if (entries.length)
      await recordExternalFindingPublications(
        {
          repository,
          accountId,
          cloudApiUrl,
          destinationId: destination.id,
          entries,
        },
        dependencies,
      );
  };
}

function prepareSource(
  rows: StoredExternalFinding[],
  options: { repository: string; provider: Provider; sourceKey: string },
  dependencies: Dependencies,
  workbench: WorkbenchPublication,
  metadata?: Metadata,
) {
  const references = [...(dependencies.sourceRepositories ?? [])];
  let inspectorProjectMap: Map<string, string> | undefined;
  for (const row of rows) {
    const sources = row.provenance?.sourceRepositories;
    // Separate imports can share a source key. Verify each before pooling their URLs.
    if (
      row.provider === "crowdstrike" &&
      !dependencies.sourceRepositories?.length &&
      !sources?.length &&
      !crowdstrikeGitScan(row.evidence.source_data?.["git_scan"]) &&
      !crowdstrikeGitScan(metadata?.report?.["git_scan"])
    )
      throw new CodexSecurityError(
        "CrowdStrike Cloud imports require a verified source repository URL for each saved finding.",
      );
    references.push(...(sources ?? []));
    for (const [arn, url] of row.provenance?.inspectorProjectMap ?? []) {
      inspectorProjectMap ??= new Map();
      const existing = inspectorProjectMap.get(arn);
      if (existing !== undefined && existing !== url)
        throw new CodexSecurityError(
          "The selected findings disagree on the Inspector project repository.",
        );
      inspectorProjectMap.set(arn, url);
    }
  }
  const sourceRepositories = distinctSourceRepositories(references);
  return prepareNormalizedPublication(
    cloudSelection(rows, sourceRepositories, inspectorProjectMap, metadata),
    { ...options, inspectorProjectMap },
    { ...dependencies, sourceRepositories },
    workbench,
  );
}

/** Preview each source once. Each group's approval can be resumed independently. */
export async function prepareStoredFindingsPublication(
  selection: LocalExternalFindingSelection,
  options: { repository: string },
  dependencies: Dependencies = {},
): Promise<StoredFindingsPublication> {
  return prepareGroups(selection, options, dependencies);
}

/** CLI previews one saved source and needs the original report if all rows are excluded. */
export async function prepareStoredImportPublication(
  selection: { repository: string; importId: string },
  options: { repository: string },
  dependencies: Dependencies,
) {
  const { groups } = await prepareGroups(
    selection,
    options,
    dependencies,
    true,
  );
  return groups[0]!;
}

async function prepareGroups(
  selection: LocalExternalFindingSelection,
  options: { repository: string },
  dependencies: Dependencies,
  requirePublishable = false,
) {
  const { importId } = selection;
  const stored = await selectLocalExternalFindings(selection, dependencies);
  const skipped = new Set(stored.excluded.map((item) => item.position));
  const groups: StoredFindingsPublicationGroup[] = [];
  const excluded: StoredFindingsPublication["excluded"] = [];
  const bySource = Map.groupBy(stored.findings, ({ provider, sourceKey }) =>
    JSON.stringify([provider, sourceKey]),
  );
  if (requirePublishable && bySource.size !== 1)
    throw new CodexSecurityError(
      "A saved import must contain exactly one source.",
    );
  for (const rows of bySource.values()) {
    const { provider, sourceKey, repository } = rows[0]!;
    if (!isCloudImportProvider(provider)) {
      const reason = `The Cloud import contract does not support provider ${JSON.stringify(provider)}.`;
      if (requirePublishable) throw new CodexSecurityError(reason);
      for (const row of rows) excluded.push({ ...reference(row), reason });
      continue;
    }
    const findings = rows.map(({ id, version }) => ({ id, version }));
    const localSourceIds = new Map<string, string>();
    const localId = (id: string) => localSourceIds.get(id) ?? id;
    let prepared: PreparedExternalPublication;
    try {
      prepared = await prepareSource(
        rows,
        { ...options, provider, sourceKey },
        dependencies,
        {
          checkout: repository,
          findings,
          localSourceIds,
          record: receiptRecorder(rows, dependencies, localId),
        },
        importId === undefined ? undefined : stored,
      );
    } catch (error) {
      if (
        requirePublishable ||
        !(error instanceof NoPublishableFindingsError) ||
        externalImportDisposition(error.selection) === "failed"
      )
        throw error;
      appendExclusions(rows, error.selection, localId);
      continue;
    }
    const { preview } = prepared;
    appendExclusions(rows, preview, localId);
    const first = groups[0]?.preview;
    if (
      first &&
      (first.accountId !== preview.accountId ||
        !isDeepStrictEqual(first.destination, preview.destination))
    )
      throw new CodexSecurityError(
        "The Cloud account or repository changed during publication preparation.",
      );
    const reviewId = cloudReviewDigest(preview, repository, findings);
    groups.push({
      selection:
        importId === undefined
          ? { repository, findings }
          : { repository, importId },
      preview,
      reviewId,
      async publish(approvedReviewId) {
        if (approvedReviewId !== reviewId)
          throw new CodexSecurityError(
            "The stored findings publication has changed. Review the new preview before publishing.",
          );
        return prepared.publish();
      },
    });
  }
  return { groups, excluded };

  function appendExclusions(
    rows: StoredExternalFinding[],
    projected: ExternalFindings,
    localId: (cloudId: string) => string,
  ) {
    const accepted = new Set(
      projected.findings.map((f) => localId(f.source_finding_id)),
    );
    // An invalid input row can share an ID with a saved occurrence. Only a
    // new Cloud exclusion explains why that stored version was left out.
    const reasons = new Map<string | null, string>();
    for (const item of projected.excluded)
      if (!skipped.has(item.position))
        reasons.set(item.source_finding_id, item.reason);
    for (const row of rows) {
      if (!accepted.has(row.sourceFindingId))
        excluded.push({
          ...reference(row),
          reason:
            reasons.get(row.sourceFindingId) ??
            "Excluded by the Cloud publisher.",
        });
    }
  }
}
