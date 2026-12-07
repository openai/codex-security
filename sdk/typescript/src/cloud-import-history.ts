import { z } from "zod";
import { cloudBaseUrl } from "./cloud-endpoint.js";
import { readCloudCredentials } from "./cloud-publish.js";
import { CodexSecurityError } from "./errors.js";
import {
  checkScannerImportMedia,
  cloudRepositoryUrlKey,
  SCANNER_IMPORT_MEDIA_TYPE,
  validateRepositories,
  validateSourceReports,
} from "./external-import-contract.js";
import { jobSchema } from "./private-finding-import.js";

// Jobs can originate outside the CLI. Do not require a file input, extract
// vendor evidence, or return private target details from the history page.
const jobPage = z.object({
  object: z.literal("page"),
  data: z.array(
    jobSchema
      .pick({
        object: true,
        id: true,
        source: true,
        status: true,
        counts: true,
      })
      .extend({
        created_at: z.int().nonnegative(),
        default_targets: z.array(
          z.object({
            type: z.string(),
            repo_id: z.string().optional(),
            repo_connector_id: z.string().optional(),
          }),
        ),
      }),
  ),
  has_more: z.boolean(),
  next: z.string().min(1).nullable(),
});
const activityContext = z.object({
  object: z.literal("security.finding_import_context"),
  context_version: z.string().min(1),
  can_read: z.boolean(),
  native_activity_version: z.literal(1).optional(),
});

type Page<T> = { data: T[]; has_more: boolean; next: string | null };

async function pages<T>(load: (cursor?: string) => Promise<Page<T>>) {
  const seen = new Set<string>();
  const rows: T[] = [];
  let cursor: string | undefined;
  for (;;) {
    const page = await load(cursor);
    if (
      page.has_more !== (page.next !== null) ||
      (page.next !== null && (!page.next || seen.has(page.next)))
    )
      throw new CodexSecurityError(
        "Cloud returned invalid import history pagination.",
      );
    rows.push(...page.data);
    if (page.next === null) return rows;
    cursor = page.next;
    seen.add(cursor);
  }
}

export async function readCloudImportHistory(
  repository: string | undefined,
  environment: NodeJS.ProcessEnv,
  fetch: (
    url: string,
    init: RequestInit,
  ) => Promise<Response> = globalThis.fetch,
  signal?: AbortSignal,
) {
  const base = cloudBaseUrl(environment);
  const { access_token, account_id: accountId } = await readCloudCredentials(
    environment,
    signal,
  );
  async function get(
    path: string,
    query: Record<string, string>,
    cursor?: string,
    accept = SCANNER_IMPORT_MEDIA_TYPE,
  ) {
    signal?.throwIfAborted();
    const params = new URLSearchParams(query);
    if (cursor) params.set("page", cursor);
    const timeout = AbortSignal.timeout(30_000);
    const response = await fetch(`${base}${path}?${params}`, {
      method: "GET",
      redirect: "error",
      signal: signal ? AbortSignal.any([signal, timeout]) : timeout,
      headers: {
        Authorization: `Bearer ${access_token}`,
        "ChatGPT-Account-ID": accountId,
        Accept: accept,
      },
    });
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

  let selected: { id: string; connectorId: string; url: string } | undefined;
  if (repository !== undefined) {
    let scope: string | undefined;
    const catalog = await pages(async (cursor) => {
      const response = await get(
        "/external/repositories",
        { repository, limit: "100" },
        cursor,
      );
      const current = response.headers.get("Codex-Security-Import-Scope");
      if (
        (current !== "personal" && current !== "workspace") ||
        (scope !== undefined && scope !== current)
      )
        throw new CodexSecurityError(
          "Cloud returned an invalid import scope for this account.",
        );
      scope = current;
      return validateRepositories(await response.json());
    });
    const matches = catalog.filter(
      (row) =>
        row.id === repository ||
        cloudRepositoryUrlKey(row.url) === cloudRepositoryUrlKey(repository),
    );
    if (matches.length !== 1)
      throw new CodexSecurityError(
        "Select one authorized Cloud repository by its unique URL or ID.",
      );
    const { id, repo_connector_id: connectorId, url } = matches[0]!;
    selected = { id, connectorId, url };
    if (scope === "personal") {
      const path = `/external/repository_connectors/${encodeURIComponent(connectorId)}/repositories/${encodeURIComponent(id)}/source_reports`;
      const reports = await pages(async (cursor) =>
        validateSourceReports(
          await (await get(path, { limit: "100" }, cursor)).json(),
        ),
      );
      const records = reports.map((row) => {
        if (row.repo_id !== id || row.repo_connector_id !== connectorId)
          throw new CodexSecurityError(
            "Cloud returned a report for another repository or connector.",
          );
        return {
          id: row.id,
          source: row.source,
          sourceFindingId: row.source_finding_id,
          version: row.version,
          updatedAt: row.updated_at,
        };
      });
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
    "/finding-imports/context",
    { include_native_capabilities: "true" },
    undefined,
    "application/json",
  );
  const context = activityContext.parse(await response.json());
  if (!context.can_read || !context.native_activity_version)
    throw new CodexSecurityError(
      "This account does not advertise private import history.",
    );
  const jobs = await pages(async (cursor) =>
    jobPage.parse(
      await (
        await get(
          "/finding-imports/jobs",
          { context_version: context.context_version, limit: "100" },
          cursor,
        )
      ).json(),
    ),
  );
  const matching = jobs.filter(
    (job) =>
      !selected ||
      job.default_targets.some(
        (target) =>
          target.type === "repository" &&
          target.repo_id === selected.id &&
          target.repo_connector_id === selected.connectorId,
      ),
  );
  return {
    kind: "inbox" as const,
    accountId,
    cloudApiUrl: `${base}/finding-imports`,
    repository: selected,
    jobs: matching.map(({ id, source, status, counts, created_at }) => ({
      id,
      source,
      status,
      counts,
      createdAt: created_at,
    })),
  };
}
