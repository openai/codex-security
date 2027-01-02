import * as sdk from "@openai/codex-security";
import * as server from "@openai/codex-security/server";
export { sdk, server };

// The smoke runner imports this consumer after compiling it with NodeNext.
// These examples check the installed declaration files.
export async function scan(repository: string, file: string) {
  const input: sdk.ProjectConfigInput = {
    scan: {
      mode: "deep",
      scope: { paths: ["src"] },
      deep: { subagents_per_worker: 0, stop_after_consecutive_errors: 2 },
    },
    limits: { max_cost_usd_per_scan: 5 },
    validation: { scope: { instructions: "Check production workers." } },
    policy: { fail_on_severity: "high" },
  };
  const resolved = sdk.resolveProjectConfig(input);
  resolved.options satisfies sdk.ScanSettings;
  resolved.validation?.scope?.instructions satisfies string | undefined;
  const { config, options } = await sdk.loadProjectConfig(file);
  await using client = new sdk.CodexSecurity(config);
  const selected: sdk.ScanOptions = {
    ...options,
    postScanPromptFile: "follow-up.md",
    workflowId: "workflow",
    target: sdk.DiffTarget.refs({ base: "HEAD~1" }),
    onProgress(progress: sdk.ScanProgress) {
      progress.filesCompleted satisfies number;
    },
    onWorkerEvent(event: sdk.ScanWorkerEvent) {
      event.kind satisfies "observed";
      event.worker satisfies number;
    },
  };
  const result: sdk.ScanResult = await client.run(repository, selected);
  result.repositoryFindings satisfies
    | readonly {
        severity: sdk.Finding["severity"];
        knownSince?: string;
        knownScanIds?: string[];
        matchedFindingIds?: string[];
      }[]
    | undefined;
  result.review.deferredCount satisfies number | undefined;
  if (options.failureSeverity)
    result.hasFindingsAtOrAbove(options.failureSeverity) satisfies boolean;
  sdk.estimateScanCost("gpt-5.6-sol", {
    input_tokens: 10,
    output_tokens: 2,
  }) satisfies sdk.ScanCost | null;
  const { components } = await sdk.planComponents(repository);
  const plan: sdk.ComponentScanOptions = {
    repository,
    components,
    outputDir: "results",
  };
  await sdk.runComponentScans(plan);
  // @ts-expect-error The model client is internal.
  sdk.planComponents(repository, { codex: {} });
  // @ts-expect-error The constructor accepting dependencies is internal.
  new sdk.CodexSecurity({}, undefined as never, undefined as never);
}

// A finding need not have any prior scan history or a numeric severity score.
export function firstOccurrence(finding: sdk.Finding): sdk.RepositoryFinding {
  return {
    ...finding,
    severity: { level: finding.severity.level },
    scanId: "scan",
    targetId: "target",
    status: "open",
    confirmedInLatestScan: true,
  };
}

export async function remediate(
  repositoryPath: string,
  finding:
    | sdk.Finding
    | { id: string; title: string; location: { file: string; line: number } },
) {
  await using client = new sdk.CodexSecurity();
  const options: sdk.ValidationOptions = { repositoryPath, finding };
  client.validate(options) satisfies Promise<sdk.ValidationResult>;
  const patch: sdk.PatchOptions = {
    repositoryPath,
    finding,
    model: "gpt-5.6-sol",
    reasoningEffort: "high",
  };
  const result: sdk.PatchResult = await client.patch(patch);
  result.changedFiles satisfies readonly string[];
  // @ts-expect-error Published patch metadata is immutable.
  result.changedFiles.push("unexpected.ts");
  switch (result.status) {
    case "verified":
    case "no_change":
      result.verificationReport satisfies string;
      break;
    case "blocked":
    case "failed":
      result.reason satisfies string;
      break;
    default:
      result satisfies never;
  }
}

export async function classify(
  findings: sdk.Finding[],
  dir: string,
  scanId: string,
  signal: AbortSignal,
) {
  const classification: sdk.SeverityClassification = await sdk.classifySeverity(
    findings,
    {
      rubricPath: "policy.md",
      knowledgeBasePaths: ["context.md"],
      reasoningEffort: "high",
      signal,
    },
  );
  const saved: sdk.ScanSeverityClassification = await sdk.classifyScanSeverity(
    scanId,
    { signal },
  );
  await sdk.classifyScanDirectorySeverity(dir, {
    expectedScanId: saved.scanId,
    reprocess: true,
    findingIds: findings.map((f) => f.findingId),
    signal,
  });
  await sdk.publishScan(dir, {
    destination: "linear",
    teamId: "team",
    classification,
    findingIds: classification.assessments.map((a) => a.findingId),
    dryRun: true,
    signal,
  });
  const target = {
    workflowId: "workflow",
    findingsUrl: "http://127.0.0.1:3000",
    signal,
  };
  sdk.publishScanToCustom(
    dir,
    target,
  ) satisfies Promise<sdk.CustomPublicationResult>;
  sdk.deduplicateScan(scanId, {
    ...target,
    allRepositories: true,
  }) satisfies Promise<sdk.DeduplicateScanResult>;
}

export function compare(
  input: sdk.DeduplicateRecordsInput,
  signal: AbortSignal,
) {
  const pair: sdk.ScanComparisonInput = {
    before: [],
    after: [],
    knownFindingGroups: [["a", "b"]],
  };
  const options: sdk.ScanComparisonOptions = {
    environment: { CODEX_SECURITY_STATE_DIR: "." },
    model: "test",
    reasoningEffort: "max",
    signal,
    workingDirectory: ".",
    onProgress: ({ phase }) => {
      phase satisfies string;
    },
  };
  sdk.matchScanFindings(
    pair,
    options,
  ) satisfies Promise<sdk.ScanComparisonResult>;
  // @ts-expect-error Historical matching policy is internal.
  sdk.matchScanFindings(pair, { allowHistoricalUncertainty: true });
  const codex = {
    startThread: () => ({ run: async () => ({ finalResponse: "{}" }) }),
  };
  // @ts-expect-error Codex injection is internal.
  sdk.matchScanFindings(pair, { codex });
  const reviewRunner: sdk.DeduplicationReviewRunner = {
    async run(request, options): Promise<unknown> {
      request satisfies sdk.DeduplicationReviewRequest;
      options?.signal satisfies AbortSignal | undefined;
      return {};
    },
  };
  sdk.deduplicateRecords(input, {
    reviewRunner,
    signal,
  }) satisfies Promise<sdk.DeduplicateRecordsResult>;
}

export async function imported(
  file: string,
  options: sdk.ExternalPublicationOptions,
  local: sdk.NormalizedLocalImportOptions,
  input: sdk.ExternalFindings,
  vendor: unknown,
) {
  const { preview } = await sdk.prepareExternalPublication(file, options);
  preview.requests[0]?.source.provider satisfies
    sdk.FindingImportRequest["source"]["provider"] | undefined;
  const publish = async (
    findings: sdk.ExternalFindings,
    options: sdk.NormalizedExternalPublicationOptions,
  ) => {
    const prepared = await sdk.prepareNormalizedExternalPublication(
      findings,
      options,
    );
    prepared.publish() satisfies Promise<sdk.ExternalPublicationResult>;
  };
  await publish(input, { ...options, provider: preview.source.provider });
  const repository = "example/project";
  const destination = {
    sourceKey: "github.com/example/project",
    repository: "https://github.com/example/project",
  };
  const alerts = await sdk.importGitHubCodeScanningAlerts({ repository });
  const advisories = await sdk.importGitHubAdvisories({
    repository,
    source: "global",
    advisoryIds: ["GHSA-2345-6789-cfgh"],
  });
  await publish(sdk.normalizeGitHubCodeScanningAlerts(alerts), {
    ...destination,
    provider: "github",
  });
  await publish(sdk.normalizeGitHubAdvisories(advisories), {
    ...destination,
    provider: "github",
  });
  await publish(input, { ...destination, provider: "endor" });
  await (await sdk.prepareNormalizedLocalImport(input, local)).import();
  (await sdk.listLocalExternalFindings({
    repository: local.repository,
  })) satisfies sdk.StoredExternalFinding[];
  const prepared = await sdk.prepareLocalExternalImport(file, options);
  (await prepared.import()).findings satisfies sdk.StoredExternalFinding[];
  sdk.normalizeSnykFindingsExport(vendor) satisfies sdk.ExternalFindings;
  sdk.normalizeTrivyFindings(
    vendor,
    "local",
    ".",
  ) satisfies sdk.ExternalFindings;
}

export async function owners(repository: string, findings: sdk.OwnerFinding[]) {
  type Owner = sdk.OwnerSuggestion["owner"];
  const email = "alex@example.test";
  [
    { name: "Alex", email },
    { kind: "person", email },
    { kind: "person", provider: "github", handle: "alex" },
    { kind: "group", provider: "github", handle: "example/team" },
    null,
  ] satisfies Owner[];
  const report = await sdk.suggestOwners(repository, findings);
  report.schemaVersion satisfies 2;
  for (const { owner } of report.results) {
    owner satisfies Owner;
    if (owner)
      ("handle" in owner ? owner.handle : owner.email) satisfies string;
  }
}

export function hosted(
  input: sdk.HostedScanInput,
  executor: sdk.ScanExecutor,
  signal: AbortSignal,
) {
  const options: sdk.HostedScanOptions = {
    executor,
    signal,
    ownerCodex: {
      startThread(options) {
        options.model satisfies string | undefined;
        options.modelReasoningEffort satisfies string | undefined;
        return {
          async run(input, options) {
            input satisfies string;
            options.signal satisfies AbortSignal | undefined;
            return { finalResponse: "{}" };
          },
        };
      },
    },
    onEvent(event) {
      event.type satisfies "progress" | "activity";
    },
  };
  sdk.runHostedScan(
    { ...input, ownerSuggestions: true },
    options,
  ) satisfies Promise<sdk.HostedScanResult>;
  // @ts-expect-error Hosted execution uses the standalone API.
  ({ hosted: {} }) satisfies sdk.ScanOptions;
}

export function storage(key: () => Promise<string>) {
  new server.SqliteFindingsStore();
  new server.OpenAiFindingEmbedder(
    key,
    fetch,
    process.env["CODEX_SECURITY_EMBEDDINGS_URL"],
  );
}

export async function reviewEvents(
  batch: sdk.SecurityEventBatch,
  file: string,
): Promise<sdk.SecurityEventReview> {
  const { reviewEvents: settings } = await sdk.loadProjectConfig(file);
  return sdk.reviewSecurityEvents(batch, {
    ...settings,
    decisionsCutoff: 0.98,
    cyberAccessProgram: "daybreak_blue",
  });
}

export function reviewNativeEvents(input: sdk.SecurityEventInput) {
  return sdk.reviewSecurityEvents(input);
}

export function reviewCefRecords(records: string[]) {
  return sdk.reviewSecurityEvents(records);
}

export async function* monitor(
  batches: AsyncIterable<sdk.SecurityEventInput>,
  file: string,
): AsyncGenerator<sdk.LiveSecurityEventReview> {
  const { reviewEvents } = await sdk.loadProjectConfig(file);
  yield* sdk.monitorSecurityEvents(batches, reviewEvents);
}
