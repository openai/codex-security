import { z } from "zod";
import type { ProcessEnvironment } from "./runtime.js";
import type { ValidationProviderSettings } from "./scan-settings.js";
import { tenzaiEndpoint, tenzaiId } from "./tenzai-api.js";
import { compareTimestamps } from "./timestamps.js";
import { assessmentStore } from "./validation-assessment-store.js";
import {
  continuumConclusion,
  saveContinuum,
  readContinuum,
  continuumEvidence,
  workbenchAssessment,
} from "./saved-continuum-assessment.js";
import type { ValidationItemRecord } from "./validation-provider.js";

// Only structured conclusions cross the boundary into remediation. A later
// incomplete poll must also be saved so it can displace an earlier verdict.
const runtime = z.object({
  target: z.url(),
  provider: z.literal("tenzai"),
  itemId: z.string(),
  findingId: z.guid(),
  submittedAt: z.iso.datetime(),
  verdict: z.enum([
    "CONFIRMED",
    "REFUTED",
    "NOT_EXPLOITED",
    "INCONCLUSIVE",
    "UNAVAILABLE",
  ]),
  terminalStatus: z
    .enum(["SUCCESS", "FAILED", "ERROR", "TERMINATED", "CANCELED", "CANCELLED"])
    .optional(),
  freshness: z.object({
    stale: z.boolean(),
    validatedAt: z.iso.datetime({ offset: true }).optional(),
  }),
});

export async function saveValidationAssessments(
  environment: ProcessEnvironment,
  repository: string,
  scanId: string,
  configuration: ValidationProviderSettings,
  records: readonly (ValidationItemRecord | undefined)[],
  requestedAt = performance.timeOrigin + performance.now(),
) {
  if (!records.some((record) => record?.findingId)) return;
  const provider = configuration.provider?.trim().toLowerCase();
  const store = await assessmentStore(environment, scanId, repository);
  if (provider === "continuum")
    return saveContinuum(store, configuration, records, requestedAt);
  const settings = configuration.tenzai;
  if (provider !== "tenzai" || !settings) return;
  const target = new URL(settings.target_url).href;
  const accepted = records.flatMap(
    (record) => runtime.safeParse({ ...record, target }).data ?? [],
  );
  if (!accepted.length) return;
  const destination = JSON.stringify({
    ...tenzaiEndpoint(environment),
    applicationId: tenzaiId(settings.application_id),
    target,
  });
  await store.writeSnapshots(provider, destination, accepted, requestedAt);
}

type RuntimeConclusion = z.infer<typeof runtime>;

function deploymentEvidence({
  target,
  findingId,
  submittedAt,
  ...evidence
}: RuntimeConclusion) {
  const { freshness, terminalStatus, verdict } = evidence;
  if (
    terminalStatus === "SUCCESS" &&
    !freshness.stale &&
    freshness.validatedAt &&
    compareTimestamps(freshness.validatedAt, submittedAt) >= 0 &&
    (verdict === "CONFIRMED" || verdict === "REFUTED")
  )
    return { ...evidence, resultScope: "deployment", claimMatch: "unknown" };
}

export async function savedValidationAssessments(
  environment: ProcessEnvironment,
  scanId: string,
  repository: string,
  ids: readonly string[],
  sealManifestDigest?: string,
) {
  type Evidence =
    | ReturnType<typeof continuumEvidence>
    | NonNullable<ReturnType<typeof deploymentEvidence>>;
  const assessments = new Map<string, Evidence[]>();
  if (!ids.length) return assessments;
  // Each provider is optional. A missing or unreadable cache cannot block a local fix.
  const store = await assessmentStore(environment, scanId, repository).catch(
    () => undefined,
  );
  if (!store) return assessments;
  const requested = new Set(ids);
  const [aws, tests] = await Promise.all([
    readContinuum(store, requested, sealManifestDigest ?? null).catch(
      () => undefined,
    ),
    store.readSnapshots("tenzai", requested).catch(() => undefined),
  ]);
  for (const [id, item] of aws ?? [])
    assessments.set(id, [continuumEvidence(item)]);
  for (const [id, entries] of tests ?? []) {
    const latest = entries?.at(-1);
    // With no deployment selected for remediation, don't choose between targets.
    if (
      !latest ||
      entries?.some((e) => e.environmentId !== latest.environmentId)
    )
      continue;
    const item = runtime.safeParse(latest.record).data;
    const evidence = item && deploymentEvidence(item);
    if (evidence)
      assessments.set(id, [...(assessments.get(id) ?? []), evidence]);
  }
  return assessments;
}

type Snapshot =
  RuntimeConclusion | NonNullable<ReturnType<typeof continuumConclusion>>;

/** Read accepted snapshots, including superseded results. Never submit or poll. */
export async function validationHistory(
  environment: ProcessEnvironment,
  scanId: string,
  repository: string,
  ids: readonly string[],
) {
  const store = await assessmentStore(environment, scanId, repository);
  const workbench = await workbenchAssessment(store);
  if (!workbench)
    throw new Error("Cannot verify the workbench validation history.");
  const requested = new Set(ids);
  const [aws, tests] = await Promise.all([
    store.readSnapshots("continuum", requested),
    store.readSnapshots("tenzai", requested),
  ]);
  return ids.flatMap((itemId) => {
    const history: (Snapshot & {
      source: "plugin" | "cli";
      requestedAt?: string;
    })[] = [];
    function add(
      item: Snapshot | undefined,
      at?: number,
      source: "cli" | "plugin" = "cli",
    ) {
      if (!item) return;
      if (item.provider === "continuum") {
        delete item.siblingOnly;
        delete item.siblingArtifacts;
      }
      history.push({
        ...item,
        source,
        requestedAt: at === undefined ? undefined : new Date(at).toISOString(),
      });
    }
    const source = workbench.lookup(itemId);
    add(source?.plugin, source?.poll?.requestedAt, "plugin");
    const findings = aws.get(itemId);
    const runs = tests.get(itemId);
    if (findings === null || runs === null)
      throw new Error("Cannot verify the saved validation history.");
    for (const { record, environmentId, requestedAt } of findings ?? [])
      add(
        continuumConclusion(record, { environment_id: environmentId }),
        requestedAt,
      );
    for (const { record, requestedAt } of runs ?? [])
      add(runtime.safeParse(record).data, requestedAt);
    const time = (entry: (typeof history)[number]) =>
      entry.requestedAt ?? entry.submittedAt;
    history.sort((a, b) => compareTimestamps(time(a), time(b)));
    return history.length ? [{ itemId, history }] : [];
  });
}
