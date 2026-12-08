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
  scannerImportScope,
  SCANNER_IMPORT_MEDIA_TYPE,
  selectImportRepository,
  sourcePath,
  validateSourceReports,
} from "./external-import-contract.js";
import { activityContext, jobPage } from "./private-finding-import.js";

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

  async function page(
    path: string,
    query: Record<string, string>,
    cursor?: string,
  ) {
    const params = new URLSearchParams({ ...query, limit: "100" });
    if (cursor) params.set("page", cursor);
    return (await get(`${path}?${params}`)).json();
  }
  let selected: { id: string; connectorId: string; url: string } | undefined;
  if (repository !== undefined) {
    let scope: string | undefined;
    const destination = await selectImportRepository(
      repository,
      async (path) => {
        const response = await get(`/external${path}`);
        scope = scannerImportScope(response, scope);
        return response.json();
      },
    );
    const { id, repo_connector_id: connectorId, url } = destination;
    selected = { id, connectorId, url };
    if (scope === "personal") {
      const path = `/external${sourcePath(destination)}`;
      const reports = importRows(async (cursor) =>
        validateSourceReports(await page(path, {}, cursor)),
      );
      const records = [];
      for await (const row of reports) {
        if (row.repo_id !== id || row.repo_connector_id !== connectorId)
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
        repository: selected,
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
  const query = { context_version: context.context_version };
  const jobs = importRows(async (cursor) =>
    jobPage.parse(await page("/finding-imports/jobs", query, cursor)),
  );
  const matching = [];
  for await (const job of jobs) {
    if (
      selected &&
      !job.default_targets.some(
        (target) =>
          target.type === "repository" &&
          target.repo_id === selected.id &&
          target.repo_connector_id === selected.connectorId,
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
    repository: selected,
    jobs: matching,
  };
}
