import {
  cloudBaseUrl,
  cloudImportTransport,
  type CloudImportFetch,
} from "./cloud-endpoint.js";
import { readCloudCredentials } from "./cloud-publish.js";
import { CodexSecurityError } from "./errors.js";
import {
  checkScannerImportMedia,
  importRows,
  matchesImportRepository,
  scannerImportScope,
  SCANNER_IMPORT_MEDIA_TYPE,
  selectImportRepository,
  sourcePath,
  validateSourceReports,
} from "./external-import-contract.js";
import type { ImportRepository } from "./external-import-models.js";
import { activityContext, jobPage } from "./private-finding-import.js";

function repositorySummary({
  id,
  repo_connector_id: connectorId,
  url,
}: ImportRepository) {
  return { id, connectorId, url };
}

export async function readCloudImportHistory(
  repository: string | undefined,
  environment: NodeJS.ProcessEnv,
  fetch?: CloudImportFetch,
  signal?: AbortSignal,
) {
  const base = cloudBaseUrl(environment);
  const credentials = await readCloudCredentials(environment, signal);
  const { account_id: accountId } = credentials;
  const transport = cloudImportTransport(base, credentials, fetch, signal);
  async function get(path: string, accept = SCANNER_IMPORT_MEDIA_TYPE) {
    const response = await transport(path, accept);
    if (!response.ok) {
      const hint =
        response.status === 403 && !repository
          ? " For a personal account, select --repository URL_OR_ID."
          : "";
      throw new CodexSecurityError(
        `Cloud import history is unavailable (HTTP ${response.status}).${hint}`,
      );
    }
    checkScannerImportMedia(response, accept);
    return response;
  }

  const getJson = async (path: string) => (await get(path)).json();
  let selected: ImportRepository | undefined;
  if (repository !== undefined) {
    let scope: string | undefined;
    selected = await selectImportRepository(repository, async (path) => {
      const response = await get(`/external${path}`);
      scope = scannerImportScope(response, scope);
      return response.json();
    });
    if (scope === "personal") {
      const path = `/external${sourcePath(selected)}?limit=100`;
      const reports = importRows(path, getJson, validateSourceReports);
      const records = [];
      for await (const row of reports) {
        if (!matchesImportRepository(row, selected))
          throw new CodexSecurityError(
            "Cloud returned a report for another repository or connector.",
          );
        records.push({
          id: row.id,
          source: row.source,
          sourceFindingId: row.source_finding_id,
          version: row.version,
          updatedAt: row.updated_at,
        });
      }
      return {
        kind: "repository" as const,
        accountId,
        cloudApiUrl: `${base}/external`,
        repository: repositorySummary(selected),
        records,
      };
    }
  }
  const response = await get(
    "/finding-imports/context?include_native_capabilities=true",
    "application/json",
  );
  const context = activityContext.parse(await response.json());
  if (!context.can_read || !context.native_activity_version)
    throw new CodexSecurityError(
      "This account does not advertise private import history.",
    );
  const query = new URLSearchParams({
    context_version: context.context_version,
    limit: "100",
  });
  const jobs = importRows(
    `/finding-imports/jobs?${query}`,
    getJson,
    jobPage.parse,
  );
  const matching = [];
  for await (const job of jobs) {
    if (
      selected &&
      !job.default_targets.some(
        (target) =>
          target.type === "repository" &&
          matchesImportRepository(target, selected),
      )
    )
      continue;
    const { id, source, status, counts, created_at } = job;
    matching.push({ id, source, status, counts, createdAt: created_at });
  }
  return {
    kind: "inbox" as const,
    accountId,
    cloudApiUrl: `${base}/finding-imports`,
    repository: selected && repositorySummary(selected),
    jobs: matching,
  };
}
