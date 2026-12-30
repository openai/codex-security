import type { PublicationDelivery } from "./publication.js";
import { loadContractWithScanDirectory } from "./contract.js";
import { CodexSecurityError } from "./errors.js";
import {
  FindingsClient,
  matchesPublishedFindings,
  type FindingsRequest,
} from "./findings-client.js";
import type { Finding } from "./models.js";
import { bundledPluginRoot, type runWorkbench } from "./runtime.js";
import {
  FindingWorkflow,
  scanArtifactDigest,
  workflowDestination,
} from "./finding-workflow.js";
import {
  recordPublication,
  type PublicationTelemetryRecorder,
  type PublicationTelemetry,
  type PublicationTelemetryObserver,
} from "./publication-telemetry.js";

export interface PublishScanToCustomOptions {
  /** Resume publication within the named local findings workflow. */
  workflowId?: string;
  /** Findings API base URL, such as http://localhost:3000. */
  findingsUrl: string;
  /** Validate and preview the upload without making an HTTP request. */
  dryRun?: boolean;
  expectedScanId?: string;
  signal?: AbortSignal;
  /** Best-effort content-free outcome accounting, including preparation failures. */
  onTelemetry?: PublicationTelemetryObserver;
}

export interface CustomPublicationResult {
  scanId: string;
  repositoryId: string;
  findingIds: string[];
  findingCount: number;
  dryRun?: true;
  findings?: Finding[];
  telemetry?: PublicationTelemetry;
}

interface CustomPublicationDependencies {
  fetch?: FindingsRequest;
  environment?: NodeJS.ProcessEnv;
  runWorkbench?: typeof runWorkbench;
}

/** Publish complete, sealed findings to a findings API without changing scan artifacts. */
export async function publishScanToCustom(
  scanDirectory: string,
  options: PublishScanToCustomOptions,
): Promise<CustomPublicationResult> {
  return await publishScanToCustomInternal(scanDirectory, options);
}

/** @internal */
export async function publishScanToCustomInternal(
  scanDirectory: string,
  selection: PublishScanToCustomOptions,
  dependencies: CustomPublicationDependencies = {},
): Promise<CustomPublicationResult> {
  const options = {
    findingsUrl: selection.findingsUrl,
    workflowId: selection.workflowId,
    expectedScanId: selection.expectedScanId,
    dryRun: selection.dryRun,
    signal: selection.signal,
    onTelemetry: selection.onTelemetry,
  };
  return recordPublication("custom", options, (telemetry) =>
    publishScanToCustomAttempt(scanDirectory, options, dependencies, telemetry),
  );
}

async function publishScanToCustomAttempt(
  scanDirectory: string,
  options: PublishScanToCustomOptions,
  dependencies: CustomPublicationDependencies,
  telemetry: PublicationTelemetryRecorder,
): Promise<CustomPublicationResult> {
  const { contract, scanDirectory: canonicalDirectory } =
    await loadContractWithScanDirectory(scanDirectory, {
      pluginRoot: await bundledPluginRoot(),
      signal: options.signal,
      expectedScanId: options.expectedScanId,
    });

  const { scan } = contract.manifest;
  const findings = contract.findings.findings;
  const repositoryId = scan.target.targetId;
  const findingCount = findings.length;
  telemetry.counts.selected = findingCount;
  if (!findingCount && options.workflowId === undefined)
    throw new CodexSecurityError(
      "The completed scan has no findings to publish.",
    );
  const summary = { scanId: scan.id, repositoryId, findingCount };
  if (options.dryRun)
    return {
      ...summary,
      findingIds: findings.map(({ findingId }) => findingId),
      dryRun: true,
      findings,
      telemetry: telemetry.snapshot("preview"),
    } satisfies CustomPublicationResult & PublicationDelivery;

  const publish = async () => {
    const client = new FindingsClient(
      options.findingsUrl,
      options.signal,
      dependencies.fetch,
    );
    options.signal?.throwIfAborted();
    telemetry.attempted = true;
    telemetry.counts.submitted = findingCount;
    // The bulk API acknowledges IDs; it does not distinguish inserts from upserts.
    telemetry.counts.created = null;
    telemetry.counts.reused = null;
    telemetry.counts.acknowledged = null;
    telemetry.counts.failed = null;
    telemetry.outcome = "indeterminate";
    const findingIds = await client.publish(findings, repositoryId);
    telemetry.outcome = "completed";
    telemetry.counts.acknowledged = findingIds.length;
    telemetry.counts.failed = 0;
    return {
      ...summary,
      findingIds,
      telemetry: telemetry.snapshot(),
    } satisfies CustomPublicationResult & PublicationDelivery;
  };
  if (options.workflowId === undefined) return await publish();
  const workflow = new FindingWorkflow(
    options.workflowId,
    dependencies.environment,
    dependencies.runWorkbench,
    { protectedRoot: canonicalDirectory },
  );
  await workflow.protectArtifacts(canonicalDirectory);
  await workflow.bind({
    scanId: scan.id,
    scanDir: canonicalDirectory,
    artifactDigest: scanArtifactDigest(contract),
    destination: workflowDestination(options.findingsUrl),
  });
  await workflow.complete("scan", null);
  const result = await workflow.run("publish", publish);
  if (telemetry.attempted) return result;
  if (
    result?.scanId !== scan.id ||
    result.repositoryId !== repositoryId ||
    result.findingCount !== findingCount ||
    !matchesPublishedFindings(findings, result.findingIds)
  )
    throw new CodexSecurityError(
      "The saved publication receipt does not match the sealed scan.",
    );
  telemetry.counts.reused = findingCount;
  return { ...result, telemetry: telemetry.snapshot("completed") };
}
