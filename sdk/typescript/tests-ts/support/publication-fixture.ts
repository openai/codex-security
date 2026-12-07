import { afterEach, expect } from "bun:test";
import { createServer, type ServerResponse } from "node:http";
import { hash } from "node:crypto";
import { mkdir, mkdtemp, readdir, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  ExternalPublicationError,
  prepareExternalPublication,
  prepareNormalizedExternalPublication,
  type ExternalPublicationOptions,
  type NormalizedExternalPublicationOptions,
  type PreparedExternalPublication,
} from "../../src/external-findings-publish.js";
import type { ExternalFindings } from "../../src/external-findings.js";
import {
  SCANNER_IMPORT_MEDIA_TYPE,
  validateImportRequest,
} from "../../src/external-import-contract.js";
import type {
  FindingImportReceipt,
  SourceReport,
} from "../../src/external-import-models.js";
import { dependencies, FakeSignals } from "../cli-fixtures.js";

export const options = {
  repository: "repo-example",
  provider: "wiz" as const,
  sourceKey: "tenant-example/vulnerability-finding",
};
export const importScopeHeader = "Codex-Security-Import-Scope";
export const normalized = (id = "vendor-1", severity = "high") => ({
  source_finding_id: id,
  evidence: {
    title: "Example vulnerable package",
    severity,
    source_data: { id },
  },
});

export async function publicationFailure(
  prepared: PreparedExternalPublication,
) {
  try {
    await prepared.publish();
  } catch (error) {
    if (error instanceof ExternalPublicationError) return error;
    throw error;
  }
  throw new Error("Expected publication to fail");
}

type Cleanup = () => Promise<void>;

export function createPublicationFixture(cleanups: Cleanup[] = []) {
  afterEach(async () => {
    for (const cleanup of cleanups.splice(0).reverse()) await cleanup();
  });
  return (records?: unknown, repositoryUrl?: string, connector?: string) =>
    fixture(cleanups, records, repositoryUrl, connector);
}

async function fixture(
  cleanups: Cleanup[],
  records: unknown = [normalized()],
  repositoryUrl = "https://github.com/example/project",
  repoConnectorId = "github",
) {
  const root = await mkdtemp(join(tmpdir(), "external-findings-"));
  cleanups.push(() => rm(root, { recursive: true, force: true }));
  const file = join(root, "selected findings.json");
  await writeFile(file, JSON.stringify(records));
  const environment = {
    ...process.env,

    CODEX_HOME: join(root, "credentials"),
    CODEX_SECURITY_STATE_DIR: join(root, "state"),
  };
  await mkdir(environment.CODEX_HOME, { mode: 0o700 });
  await writeFile(
    join(environment.CODEX_HOME, "config.toml"),
    'cli_auth_credentials_store = "file"\n',
  );
  await writeFile(
    join(environment.CODEX_HOME, "auth.json"),
    JSON.stringify({
      tokens: {
        access_token: "synthetic-token",
        account_id: "synthetic-account",
      },
    }),
  );
  const reports = new Map<string, SourceReport>();
  const receipts = new Map<string, FindingImportReceipt>();
  const posts: string[] = [];
  const state = {
    accountId: "synthetic-account",
    repositoryUrl,
    marker: "generation-1",
    environmentId: "environment-example" as string | null,
    materializeDefaults: false,
    holdReadback: null as (() => void) | null,
    loseResponse: false,
    brokenReadback: false,
    throttle: false,
    catalogReads: 0,
    catalogMediaType: SCANNER_IMPORT_MEDIA_TYPE,
    catalogHeaders: { [importScopeHeader]: "personal" } as Record<
      string,
      string
    >,
    sourceLookups: [] as string[],
    postBudget: Infinity,
    conflictingFindingId: undefined as string | undefined,
    finalError: false,
  };
  const destination = () => ({
    id: options.repository,
    object: "security.repository",
    repo_connector_id: repoConnectorId,
    url: state.repositoryUrl,
    default_branch: "main",
    reset_marker: state.marker,
    import_environment_id: state.environmentId,
  });
  function json(response: ServerResponse, value: unknown, status = 200) {
    if (!response.hasHeader("Content-Type"))
      response.setHeader("Content-Type", "application/json");
    response.writeHead(status);
    response.end(JSON.stringify(value));
  }
  const server = createServer(async (incoming, response) => {
    try {
      if (
        incoming.headers.authorization !== "Bearer synthetic-token" ||
        incoming.headers["chatgpt-account-id"] !== state.accountId
      )
        return json(
          response,
          { error: { message: "Invalid Cloud account or token" } },
          401,
        );
      const url = new URL(incoming.url!, "http://localhost");
      if (url.pathname.endsWith("/repositories")) {
        state.catalogReads++;
        expect(incoming.headers.accept).toBe(
          `${SCANNER_IMPORT_MEDIA_TYPE}, application/json;q=0.9`,
        );
        response.setHeader("Content-Type", state.catalogMediaType);
        for (const [name, value] of Object.entries(state.catalogHeaders))
          response.setHeader(name, value);
        return json(response, {
          object: "page",
          data: [destination()],
          has_more: false,
          next: null,
        });
      }
      expect(incoming.headers.accept).toBe(state.catalogMediaType);
      if (incoming.method === "POST")
        expect(incoming.headers["content-type"]).toBe(state.catalogMediaType);
      response.setHeader("Content-Type", state.catalogMediaType);
      if (url.pathname.endsWith("/source_reports")) {
        const id = url.searchParams.get("source_finding_id")!;
        state.sourceLookups.push(id);
        const report = reports.get(id);
        let summary;
        if (report) {
          const { evidence, last_import: _lastImport, ...rest } = report;
          summary = {
            ...rest,
            object: "security.source_report_summary",
            title: evidence.title,
            severity: evidence.severity,
            source_updated_at: evidence.source_updated_at ?? null,
          };
        }
        return json(response, {
          object: "page",
          data: summary ? [summary] : [],
          has_more: false,
          next: null,
        });
      }
      if (url.pathname.includes("/source_reports/")) {
        if (state.holdReadback) return state.holdReadback();
        if (state.brokenReadback)
          return json(
            response,
            { error: { message: "Readback unavailable" } },
            503,
          );
        const report = [...reports.values()].find(
          (item) =>
            item.id === decodeURIComponent(url.pathname.split("/").at(-1)!),
        );
        if (report && state.materializeDefaults)
          return json(response, {
            ...report,
            evidence: {
              advisory_ids: [],
              locations: [],
              image_digests: [],
              source_data: {},
              ...report.evidence,
              packages: (report.evidence.packages ?? []).map((entry) => ({
                fixed_versions: [],
                ...entry,
              })),
            },
          });
        return json(response, report, report ? 200 : 404);
      }
      if (url.pathname.endsWith("/finding_imports")) {
        let body = "";
        for await (const chunk of incoming) body += chunk;
        posts.push(body);
        const request = validateImportRequest(JSON.parse(body));
        if (state.throttle || state.postBudget === 0) {
          response.setHeader("Retry-After", "1");
          return json(response, { error: { message: "Slow down" } }, 429);
        }
        state.postBudget--;
        if (
          state.conflictingFindingId &&
          request.items.some(
            (item) => item.source_finding_id === state.conflictingFindingId,
          )
        )
          return json(
            response,
            { error: { message: "stale expected version" } },
            409,
          );
        if (request.repository.reset_marker !== state.marker)
          return json(
            response,
            { error: { message: "stale_reset_marker" } },
            409,
          );
        let receipt = receipts.get(request.request_id);
        if (!receipt) {
          receipt = {
            id: request.request_id,
            object: "security.finding_import",
            repository: request.repository,
            source: request.source,
            actor: "synthetic-user",
            created_at: 1,
            item_count: request.items.length,
            counts: { created: 0, updated: 0, unchanged: 0, error: 0 },
            results: [],
          };
          for (const item of request.items) {
            const previous = reports.get(item.source_finding_id);
            const scopeConflict =
              previous !== undefined &&
              previous.environment_id !== request.repository.environment_id;
            if (state.finalError || scopeConflict) {
              receipt.counts.error = (receipt.counts.error ?? 0) + 1;
              receipt.results.push({
                client_id: item.client_id,
                outcome: "error",
                source_report_id: null,
                observation_id: null,
                canonical_finding_id: null,
                version: null,
                error: {
                  code: scopeConflict ? "scope_conflict" : "version_conflict",
                  message: scopeConflict
                    ? "Source report belongs to a different Cloud environment"
                    : "Reload current evidence",
                },
              });
              continue;
            }
            const outcome = previous
              ? JSON.stringify(previous.evidence) ===
                JSON.stringify(item.evidence)
                ? "unchanged"
                : "updated"
              : "created";
            if (outcome === "updated")
              expect(item.expected_version).toBe(previous!.version);
            const version = previous
              ? previous.version + (outcome === "updated" ? 1 : 0)
              : 1;
            const identity = hash("sha256", item.source_finding_id);
            const report: SourceReport = {
              id: `aif_${identity}`,
              object: "security.source_report",
              origin: "imported",
              repo_id: request.repository.id,
              repo_connector_id: request.repository.repo_connector_id,
              environment_id: request.repository.environment_id,
              canonical_finding_id: `acf_${identity.slice(0, 32)}`,
              source: request.source,
              source_finding_id: item.source_finding_id,
              observation_id: `aio_${hash("sha256", `${identity}:${version}`)}`,
              version,
              evidence: item.evidence,
              assessment: { state: "not_assessed" },
              last_import: null,
              created_at: 1,
              updated_at: version,
            };
            reports.set(item.source_finding_id, report);
            receipt.counts[outcome] = (receipt.counts[outcome] ?? 0) + 1;
            receipt.results.push({
              client_id: item.client_id,
              outcome,
              source_report_id: report.id,
              observation_id: report.observation_id,
              canonical_finding_id: report.canonical_finding_id,
              version,
              error: null,
            });
          }
          receipts.set(request.request_id, receipt);
        }
        if (state.loseResponse) {
          state.loseResponse = false;
          response.destroy();
          return;
        }
        return json(response, receipt);
      }
      json(response, { error: { message: "Unexpected fixture route" } }, 404);
    } catch (error) {
      json(response, { error: { message: String(error) } }, 500);
    }
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  cleanups.push(
    () =>
      new Promise<void>((resolve, reject) => {
        server.close((error) => (error ? reject(error) : resolve()));
        server.closeAllConnections();
      }),
  );
  const port = (server.address() as { port: number }).port;
  const transport = (url: string, init: RequestInit) =>
    fetch(
      `http://127.0.0.1:${port}${new URL(url).pathname}${new URL(url).search}`,
      init,
    );
  const deps = { environment, fetch: transport };
  const signals = new FakeSignals();
  const cliDeps = {
    ...dependencies({ signals }),
    environment,
    cloudFetch: transport,
  };
  const commandFor = (provider: ExternalPublicationOptions["provider"]) => [
    "publish",
    "findings",
    file,
    "--to",
    "cloud",
    "--repository",
    options.repository,
    "--provider",
    provider,
    "--source-key",
    options.sourceKey,
    "--format",
    "json",
  ];
  return {
    root,
    file,
    reports,
    receipts,
    posts,
    state,
    destination,
    environment,
    port,
    deps,
    cliDeps,
    signals,
    command: commandFor(options.provider),
    commandFor,
    prepareFile: (selected: ExternalPublicationOptions = options) =>
      prepareExternalPublication(file, selected, deps),
    prepareNormalized: (
      input: ExternalFindings,
      selected: NormalizedExternalPublicationOptions = options,
    ) => prepareNormalizedExternalPublication(input, selected, deps),
    async pendingPath() {
      const directory = join(
        environment.CODEX_SECURITY_STATE_DIR,
        "external-finding-publications",
      );
      const paths = (await readdir(directory)).filter((name) =>
        name.endsWith(".pending.json"),
      );
      expect(paths).toHaveLength(1);
      return join(directory, paths[0]!);
    },
    async failReadback(prepared: PreparedExternalPublication) {
      state.brokenReadback = true;
      const failure = await publicationFailure(prepared);
      expect(failure.message).toContain("Readback unavailable");
      return failure;
    },
    async verifyAcknowledged(prepared: PreparedExternalPublication, count = 1) {
      expect(prepared.preview.resumed).toBe(true);
      state.brokenReadback = false;
      const result = await prepared.publish();
      expect(result.verified).toBe(count);
      expect(posts).toHaveLength(1);
      return result;
    },
    async verifyReplay(prepared: PreparedExternalPublication, count = 1) {
      expect(prepared.preview.resumed).toBe(true);
      expect(posts).toHaveLength(1);
      const result = await prepared.publish();
      expect(posts).toEqual([posts[0]!, posts[0]!]);
      expect(result.status).toBe("complete");
      expect(result.verified).toBe(count);
      return result;
    },
    async loseResponse(prepared: PreparedExternalPublication) {
      state.loseResponse = true;
      const failure = await publicationFailure(prepared);
      expect(failure.message).toContain("resume the saved request");
      return failure.result.savedSubmission!;
    },
  };
}
