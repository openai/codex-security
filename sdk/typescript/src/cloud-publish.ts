import { hash } from "node:crypto";
import {
  checkImportContent,
  CloudImportClient,
  type CloudImportSession,
  type ImportContent,
} from "./cloud-import.js";
import type {
  ImportDestination,
  ImportedScanReceipt,
  ImportArtifactDeclaration,
} from "./cloud-import-models.js";
import {
  requireCloudScanEligibility,
  cloudRepositoryIdentity,
} from "./cloud-scan-eligibility.js";
import type { SavedScan } from "./saved-scan.js";
import { existsSync } from "node:fs";
import { readFile, realpath } from "node:fs/promises";
import { join } from "node:path";
import { z } from "zod";
import { parse as parseToml } from "smol-toml";
import {
  loadContractWithScanDirectory,
  readScanFile,
  validatedFileDigests,
  sha256Text as sha256,
} from "./contract.js";
import {
  AuthenticationRequiredError,
  CodexSecurityError,
  errorMessage,
} from "./errors.js";
import type { Finding, ScanManifest } from "./models.js";
import {
  CSV_TARGET_ID,
  bindImportedFindings,
  csvRowFinding,
  parseFindingsCsv,
} from "./findings-import.js";
import {
  bundledPluginRoot,
  codexSecurityCredentialAllowsAmbientImport,
  codexSecurityCredentialHome,
  codexSecurityHasStoredFileCredentials,
  credentialHomeUsesFileStorage,
  withCredentialHomeLock,
  expandHome,
} from "./runtime.js";
import { canonicalJson, isRecord } from "./record.js";
import { notify } from "./value.js";
import { VERSION } from "./version.js";
import { cloudPublishUrl } from "./cloud-endpoint.js";
const CHATGPT_LOGIN_REQUIRED =
  "Cloud publication requires a ChatGPT login already available to Codex Security and saved to a file. Set cli_auth_credentials_store = \"file\" in ~/.codex/config.toml (or $CODEX_HOME/config.toml), run 'codex-security login', then retry.";

const credentialsSchema = z.object({
  auth_mode: z.literal("chatgpt").optional(),
  OPENAI_API_KEY: z.null().optional(),
  tokens: z.object({
    access_token: z.string().trim().min(1),
    account_id: z.string().trim().min(1),
  }),
});

const receiptSchema = z.object({
  status: z.literal("accepted"),
  finding_ids: z.array(z.string().regex(/\S/u)),
  finding_count: z.number().int().positive(),
});

export interface CloudPublicationResult {
  scanId: string;
  findingIds: string[];
  findingCount: number;
  publication?: ImportedScanReceipt;
  dryRun?: true;
  findings?: Finding[];
}

export type CloudDestination = ImportDestination;
export interface CloudPublicationDependencies {
  session?: CloudImportSession;
  cloudEnvironment?: string;
  /** Request the destination independently of the scan artifacts. */
  selectDestination?: (
    destinations: ImportDestination[],
  ) => Promise<ImportDestination>;
  /** Trusted completed workbench record; never derive this from imported artifacts. */
  savedScan?: SavedScan;

  attemptedPayloads?: Set<string>;
  environment?: NodeJS.ProcessEnv;
  fetch?: (url: string, options: RequestInit) => Promise<Response>;
  signal?: AbortSignal;
  dryRun?: boolean;
}

export async function listCloudDestinations(
  dependencies: CloudPublicationDependencies = {},
): Promise<ImportDestination[]> {
  return new CloudImportClient(
    dependencies,
    readCloudCredentials,
  ).destinations();
}

// Selection must be independent of scan metadata, including a saved Git origin.
export async function selectCloudDestination(
  destinations: CloudDestination[],
  { cloudEnvironment, selectDestination }: CloudPublicationDependencies,
): Promise<CloudDestination> {
  const choices = destinations.filter(
    (item) =>
      cloudEnvironment === undefined ||
      item.environment_id === cloudEnvironment,
  );
  if (!choices.length)
    throw new CodexSecurityError(
      "No existing authorized Cloud destination matches the selected environment.",
    );
  if (cloudEnvironment !== undefined && choices.length === 1)
    return choices[0]!;
  if (!selectDestination)
    throw new CodexSecurityError(
      "Scan publication requires an independently selected Cloud repository. Specify --cloud-environment for an environment with one repository, or use an interactive terminal.",
    );

  const selected = await selectDestination(choices);
  const match = choices.find(
    (item) =>
      item.environment_id === selected.environment_id &&
      item.repository_id === selected.repository_id &&
      item.connector_id === selected.connector_id &&
      cloudRepositoryIdentity(item.repository_remote) ===
        cloudRepositoryIdentity(selected.repository_remote),
  );
  if (!match)
    throw new CodexSecurityError(
      "The selected Cloud repository is not an authorized destination.",
    );
  return match;
}

export async function publishScanToCloud(
  scanDirectory: string,
  dependencies: CloudPublicationDependencies & { expectedScanId?: string } = {},
): Promise<CloudPublicationResult> {
  const saved = dependencies.savedScan;
  const seal = saved?.["sealManifestDigest"];
  if (saved && typeof seal !== "string")
    throw new CodexSecurityError(
      "The saved scan has no sealed manifest digest. Run a new scan before publishing.",
    );
  const { contract, scanDirectory: directory } =
    await loadContractWithScanDirectory(scanDirectory, {
      pluginRoot: await bundledPluginRoot(),
      signal: dependencies.signal,
      expectedScanId: dependencies.expectedScanId,
      expectedManifestDigest: typeof seal === "string" ? seal : undefined,
    });
  const repository = requireCloudScanEligibility(contract);
  const { scan } = contract.manifest;
  if (saved) {
    const provenance = saved["repositoryProvenance"];
    if (
      saved.scanId !== scan.id ||
      !isRecord(saved["progress"]) ||
      saved["progress"]["status"] !== "complete" ||
      (await realpath(saved.scanDir)) !== directory ||
      !isRecord(provenance) ||
      provenance["remote"] !== scan.target.remote ||
      provenance["repositoryPath"] !== scan.target.repositoryPath
    )
      throw new CodexSecurityError(
        "Cloud publication artifacts do not match the completed workbench record and saved repository provenance.",
      );
  }

  // Bind the exact bytes uploaded to the digests checked by the sealed-contract reader.
  const verified = validatedFileDigests.get(contract.manifest)!;
  const names: ImportArtifactDeclaration["name"][] = [
    "scan-manifest.json",
    "findings.json",
  ];
  if (scan.coverageRef) names.push(scan.coverageRef);
  const reportSeal = saved?.["sealReportDigest"];
  if (verified.has("report.md") || typeof reportSeal === "string")
    names.push("report.md");
  const bytes = new Map<ImportArtifactDeclaration["name"], Buffer>();
  const artifacts: ImportArtifactDeclaration[] = [];
  for (const name of names) {
    const contents = await readScanFile(
      directory,
      name,
      "Cloud publication artifact",
      dependencies.signal,
    );
    const digest = hash("sha256", contents);
    const expected = verified.get(name);
    if (
      name === "report.md" &&
      typeof reportSeal === "string" &&
      reportSeal !== "sha256:" + digest
    )
      throw new CodexSecurityError(
        "The saved report.md changed after completion.",
      );
    if ((name !== "report.md" || expected !== undefined) && expected !== digest)
      throw new CodexSecurityError(
        `Scan artifact changed after validation: ${name}.`,
      );
    bytes.set(name, contents);
    artifacts.push({ name, sha256: digest, size_bytes: contents.byteLength });
  }
  const content: ImportContent = {
    protocol_version: 1,
    source_scan_id: scan.id,
    repository_remote: scan.target.remote!,
    repository_path: ".",
    target_kind: scan.target.kind as "git_revision" | "git_worktree",
    coverage_mode: "full_repository",
    base_commit: scan.target.revision!,
    snapshot_digest:
      scan.target.snapshotDigest?.replace(
        /^codex-security-snapshot\/v1:sha256:/u,
        "",
      ) ?? null,
    scan_started_at: scan.startedAt,
    scan_completed_at: scan.completedAt,
    artifacts,
  };

  checkImportContent(content);
  if (dependencies.dryRun)
    return {
      scanId: scan.id,
      findingIds: [],
      findingCount: contract.findings.findings.length,
      dryRun: true,
      findings: contract.findings.findings,
    };

  const client = new CloudImportClient(dependencies, readCloudCredentials);
  const destinations = await client.destinations();
  const destination = await selectCloudDestination(destinations, dependencies);
  if (cloudRepositoryIdentity(destination.repository_remote) !== repository)
    throw new CodexSecurityError(
      "The scan repository does not match the independently selected Cloud destination. No artifacts were uploaded.",
    );

  const publication = await client.publish(content, destination, bytes);
  return {
    scanId: scan.id,
    findingIds: [],
    findingCount: contract.findings.findings.length,
    publication,
  };
}

export async function publishFindingsCsvToCloud(
  csvPath: string,
  dependencies: CloudPublicationDependencies & {
    onRetryHint?: (hint: string) => void;
  } = {},
): Promise<CloudPublicationResult> {
  dependencies.signal?.throwIfAborted();
  let source: string;
  try {
    source = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(
      await readFile(csvPath),
    );
  } catch (error) {
    throw new CodexSecurityError(
      `Could not read findings CSV. ${errorMessage(error)}`,
      { cause: error },
    );
  }
  dependencies.signal?.throwIfAborted();
  const rows = parseFindingsCsv(source);
  if (rows.length === 0) {
    throw new CodexSecurityError(
      "Findings CSV must contain at least one finding.",
    );
  }
  const digest = sha256(source);
  const scanId = `scan_csv_${sha256(
    ["codex-security-csv-import/v1", VERSION, source].join("\0"),
  ).slice(0, 24)}`;
  const findings = bindImportedFindings(
    rows.map(csvRowFinding),
    "csv",
    scanId,
    CSV_TARGET_ID,
  );
  const timestamp = "1970-01-01T00:00:00.000Z";
  const findingsDocument = JSON.stringify({
    documentType: "codex-security.findings",
    schemaVersion: "1.0",
    scanId,
    findings,
  });
  const scan: ScanManifest["scan"] = {
    id: scanId,
    producer: { name: "codex-security-cli", version: VERSION },
    status: "completed",
    startedAt: timestamp,
    completedAt: timestamp,
    target: {
      kind: "directory_snapshot",
      targetId: CSV_TARGET_ID,
      displayName: "findings.csv",
      snapshotDigest: `codex-security-snapshot/v1:sha256:${digest}`,
    },
    scope: {
      includePaths: ["."],
      excludePaths: [],
      summary: "Findings imported from a Codex Security CSV export.",
    },
    mode: "repository",
    review: { excludedPaths: [] },
    findingsRef: "findings.json",
    artifacts: [
      {
        path: "findings.json",
        sha256: sha256(findingsDocument),
        mediaType: "application/json",
      },
      {
        path: "findings.csv",
        sha256: digest,
        mediaType: "text/csv",
      },
    ],
  };
  const retryHint = ` CSV scan ${scanId}. To keep the same scan ID on retry, use the unchanged CSV and Codex Security ${VERSION}.`;
  notify(() => dependencies.onRetryHint?.(retryHint));
  return publishCloudPayload(scan, findings, dependencies, retryHint);
}

async function publishCloudPayload(
  scan: ScanManifest["scan"],
  findings: Finding[],
  dependencies: CloudPublicationDependencies,
  retryHint = "",
): Promise<CloudPublicationResult> {
  dependencies.signal?.throwIfAborted();
  if (dependencies.dryRun) {
    return {
      scanId: scan.id,
      findingIds: [],
      findingCount: findings.length,
      dryRun: true,
      findings,
    };
  }
  const environment = dependencies.environment ?? process.env;
  const publishUrl = cloudPublishUrl(environment);
  const credentials = await readCloudCredentials(
    environment,
    dependencies.signal,
  );
  const payload = {
    schemaVersion: "1.0",
    // The v1 publication endpoint includes this legacy member in its payload identity.
    scan: { ...scan, sealedAt: scan.completedAt },
    findings,
  };
  // Different directories can contain copies of the same sealed report.
  // A lost response is still an attempt, so record it before sending.
  if (dependencies.attemptedPayloads) {
    const digest = sha256(canonicalJson(payload));
    if (dependencies.attemptedPayloads.has(digest)) {
      throw new CodexSecurityError(
        `Skipped a duplicate upload for scan ${scan.id}. Check the earlier attempt in this batch before retrying.`,
      );
    }
    dependencies.attemptedPayloads.add(digest);
  }
  const timeout = AbortSignal.timeout(30_000);
  const signal = dependencies.signal
    ? AbortSignal.any([dependencies.signal, timeout])
    : timeout;
  let response: Response;
  try {
    response = await (dependencies.fetch ?? globalThis.fetch)(publishUrl, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${credentials.access_token}`,
        "ChatGPT-Account-ID": credentials.account_id,
        "Content-Type": "application/json",
        Accept: "application/json",
      },
      body: JSON.stringify(payload),
      redirect: "error",
      signal,
    });
  } catch (error) {
    dependencies.signal?.throwIfAborted();
    // A lost response does not establish whether the server accepted the POST.
    throw new CodexSecurityError(
      `Cloud publication was not confirmed: ${errorMessage(error)}. The request was not retried; check whether it was accepted before submitting again.${retryHint}`,
      { cause: error },
    );
  }
  if (!response.ok) {
    await response.body?.cancel().catch(() => undefined);
    const detail =
      response.status === 401
        ? "Sign in with ChatGPT again before retrying."
        : response.status === 403
          ? "The signed-in account is not authorized to publish to Cloud."
          : response.status === 404
            ? "Cloud publication is not available for this account or deployment."
            : response.status >= 500
              ? "The request was not retried. Check whether it was accepted before submitting again."
              : "The request was not retried.";
    throw new CodexSecurityError(
      `Cloud publication failed (HTTP ${response.status}). ${detail}${retryHint}`,
    );
  }
  const receipt = receiptSchema.safeParse(
    await response.json().catch(() => {
      dependencies.signal?.throwIfAborted();
      return undefined;
    }),
  );
  // Cloud assigns opaque IDs in request order, so they cannot be compared to
  // local finding IDs. The authenticated response must still preserve the
  // submitted count and return one distinct observation for each finding.
  if (
    (response.status !== 200 && response.status !== 201) ||
    !receipt.success ||
    receipt.data.finding_count !== findings.length ||
    receipt.data.finding_ids.length !== findings.length ||
    new Set(receipt.data.finding_ids).size !== receipt.data.finding_ids.length
  ) {
    throw new CodexSecurityError(
      `Cloud publication returned an invalid acceptance receipt. Check whether the request was accepted before submitting again.${retryHint}`,
    );
  }
  return {
    scanId: scan.id,
    findingIds: receipt.data.finding_ids,
    findingCount: receipt.data.finding_count,
  };
}

/** @internal Shared sign-in for local Cloud publishers. */
export async function readCloudCredentials(
  environment: NodeJS.ProcessEnv,
  signal?: AbortSignal,
) {
  const dedicatedHome = codexSecurityCredentialHome(environment);
  if (existsSync(dedicatedHome)) {
    const dedicated = await withCredentialHomeLock(
      dedicatedHome,
      async () => {
        if (
          !(await codexSecurityCredentialAllowsAmbientImport(dedicatedHome))
        ) {
          throw new AuthenticationRequiredError(CHATGPT_LOGIN_REQUIRED);
        }
        if (await codexSecurityHasStoredFileCredentials(dedicatedHome)) {
          if (await credentialHomeUsesFileStorage(dedicatedHome))
            return readCloudLoginFile(dedicatedHome);
          throw new AuthenticationRequiredError(CHATGPT_LOGIN_REQUIRED);
        }
        // A dedicated configuration may point to a different account in the keyring.
        if (existsSync(join(dedicatedHome, "config.toml")))
          throw new AuthenticationRequiredError(CHATGPT_LOGIN_REQUIRED);
      },
      signal,
    );
    if (dedicated) return dedicated;
  }
  const configuredHome = environment["CODEX_HOME"];
  const home = expandHome(
    configuredHome?.trim() ? configuredHome : "~/.codex",
    environment,
  );
  let credentialStorage: unknown;
  try {
    credentialStorage = parseToml(
      await readFile(join(home, "config.toml"), "utf8"),
      { integersAsBigInt: "asNeeded" },
    )["cli_auth_credentials_store"];
  } catch {
    throw new AuthenticationRequiredError(CHATGPT_LOGIN_REQUIRED);
  }
  // Ambient auto storage can leave a file for another account.
  if (credentialStorage !== "file")
    throw new AuthenticationRequiredError(CHATGPT_LOGIN_REQUIRED);
  return readCloudLoginFile(home);
}

async function readCloudLoginFile(home: string) {
  try {
    const credentials = credentialsSchema.safeParse(
      JSON.parse(await readFile(join(home, "auth.json"), "utf8")),
    );
    if (credentials.success) return credentials.data.tokens;
  } catch {
    // Parsing and filesystem diagnostics must not reflect credential contents.
  }
  throw new AuthenticationRequiredError(CHATGPT_LOGIN_REQUIRED);
}
