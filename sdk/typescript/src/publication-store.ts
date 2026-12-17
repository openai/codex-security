import { z } from "zod";
import { stat } from "node:fs/promises";
import { join } from "node:path";
import { isRecord } from "./record.js";
import { CodexSecurityError } from "./errors.js";
import { isLinearIssueIdentifier, linearIssueReference } from "./linear.js";
import type { PreparedScanPublication } from "./publication.js";
import type { PublishedScanIssue } from "./publish.js";
import {
  codexSecurityStateDirectory,
  resolveWorkbenchRuntime,
  runWorkbench,
  tryBundledScanHistory,
} from "./runtime.js";

type StoredIssue = PublishedScanIssue & {
  scanId: string;
  handoffOnly?: boolean;
};

export async function inspectPublicationStore(
  publication: PreparedScanPublication,
  environment: NodeJS.ProcessEnv,
  signal?: AbortSignal,
  handoffKeys?: Set<string>,
): Promise<PublishedScanIssue[]> {
  const receipts = await findingIssues("inspect", publication, environment, {
    signal,
  });
  // Tracking also returns other scans. Keep the first receipt for each
  // selected occurrence, in publication order.
  const first = new Map<string, StoredIssue>();
  for (const receipt of receipts) {
    if (receipt.scanId === publication.scanId && !first.has(receipt.findingId))
      first.set(receipt.findingId, receipt);
  }
  return publication.issues.flatMap(({ findingId }) => {
    const receipt = first.get(findingId);
    if (receipt?.handoffOnly) handoffKeys?.add(receipt.issueIdentifier);
    return receipt === undefined ? [] : [publishedIssue(receipt)];
  });
}

export async function preparePublicationStore(
  publication: PreparedScanPublication,
  environment: NodeJS.ProcessEnv,
): Promise<void> {
  await findingIssues("prepare", publication, environment);
}

export async function recordPublishedIssues(
  publication: PreparedScanPublication,
  issues: readonly PublishedScanIssue[],
  environment: NodeJS.ProcessEnv,
  handoffKeys?: ReadonlySet<string>,
): Promise<PublishedScanIssue[]> {
  const receipts = await findingIssues("record", publication, environment, {
    issues,
    handoffKeys,
  });
  if (receipts.length !== issues.length) {
    throw invalidPublicationRecords();
  }
  const recorded = new Map<string, StoredIssue>();
  for (const [index, receipt] of receipts.entries()) {
    const expectedIssue = issues[index]!;
    if (
      receipt.scanId !== publication.scanId ||
      receipt.findingId !== expectedIssue.findingId ||
      receipt.occurrenceId !== expectedIssue.occurrenceId ||
      receipt.issueIdentifier !== expectedIssue.issueIdentifier ||
      (expectedIssue.url !== undefined && receipt.url !== expectedIssue.url) ||
      recorded.has(receipt.findingId)
    ) {
      throw invalidPublicationRecords();
    }
    recorded.set(receipt.findingId, receipt);
  }
  const ordered = publication.issues.flatMap(({ findingId }) => {
    const receipt = recorded.get(findingId);
    return receipt === undefined ? [] : [publishedIssue(receipt)];
  });
  if (ordered.length !== issues.length) throw invalidPublicationRecords();
  return ordered;
}

async function findingIssues(
  action: "inspect" | "prepare" | "record",
  publication: PreparedScanPublication,
  environment: NodeJS.ProcessEnv,
  {
    signal,
    issues,
    handoffKeys,
  }: {
    signal?: AbortSignal;
    issues?: readonly PublishedScanIssue[];
    handoffKeys?: ReadonlySet<string>;
  } = {},
): Promise<StoredIssue[]> {
  signal?.throwIfAborted();
  const stateDirectory = codexSecurityStateDirectory(environment);
  const database = join(stateDirectory, "workbench.sqlite3");
  const metadata = await stat(database).catch((error: unknown) => {
    if (!isRecord(error) || error["code"] !== "ENOENT") throw error;
    throw new CodexSecurityError(
      "Cannot publish findings because the local Codex Security scan-history database does not exist. Use the state directory where this scan was completed.",
      { cause: error },
    );
  });
  if (!metadata.isFile()) {
    throw new CodexSecurityError(
      "Cannot publish findings because the local Codex Security scan-history database is not a regular file.",
    );
  }
  const options = {
    environment,
    protectedRoot: publication.scanDirectory,
    signal,
    failureMessage:
      action === "record"
        ? "Could not persist created Linear issues in the local Codex Security scan history"
        : "Cannot publish findings without their existing local Codex Security scan history",
  };
  const args = ["finding-issues"];
  const input = JSON.stringify({
    action,
    scanDirectory: publication.scanDirectory,
    expectedScanId: publication.scanId,
    destination: publication.destination,
    findingIds: publication.issues.map(({ findingId }) => findingId),
    requireHistory: true,
    receipts: issues?.map((issue) => ({
      ...issue,
      operation: "create",
      handoffOnly: handoffKeys?.has(issue.issueIdentifier),
    })),
  });
  let result = await tryBundledScanHistory(options, args, input);
  if (result === undefined) {
    const [python, pluginRoot] = await resolveWorkbenchRuntime(options);
    signal?.throwIfAborted();
    result = await runWorkbench(
      { ...options, python, pluginRoot },
      args,
      input,
    );
  }
  const receipts = publicationRecordsSchema.safeParse(result["receipts"]);
  if (
    !matchesPublication(result, publication) ||
    result["findingCount"] !== publication.issues.length ||
    !receipts.success
  ) {
    throw invalidPublicationRecords();
  }
  const selected = new Map(
    publication.issues.map(({ findingId, occurrenceId }) => [
      findingId,
      occurrenceId,
    ]),
  );
  for (const receipt of receipts.data) {
    if (
      !selected.has(receipt.findingId) ||
      (receipt.scanId === publication.scanId &&
        selected.get(receipt.findingId) !== receipt.occurrenceId)
    ) {
      throw invalidPublicationRecords();
    }
  }
  return receipts.data;
}

function validIssueIdentity({ issueIdentifier, url }: StoredIssue): boolean {
  if (!isLinearIssueIdentifier(issueIdentifier)) return false;
  if (url === undefined) return true;
  const link = URL.parse(url);
  if (!link || link.username || link.password || !/^https?:\/\//iu.test(url))
    return false;
  // The CLI accepts app subdomains. Parse the issue path with the same
  // rules as a direct Linear link without changing the stored URL.
  if (link.hostname.endsWith(".linear.app")) link.hostname = "linear.app";
  try {
    return linearIssueReference(link.href).id === issueIdentifier;
  } catch {
    return false;
  }
}

function publishedIssue(issue: StoredIssue): PublishedScanIssue {
  if (!validIssueIdentity(issue)) throw invalidPublicationRecords();
  return {
    findingId: issue.findingId,
    occurrenceId: issue.occurrenceId,
    issueIdentifier: issue.issueIdentifier,
    ...(issue.url === undefined ? {} : { url: issue.url }),
  };
}

function matchesPublication(
  result: Record<string, unknown>,
  publication: PreparedScanPublication,
): boolean {
  const destination = result["destination"];
  return (
    result["scanId"] === publication.scanId &&
    isRecord(destination) &&
    destination["type"] === publication.destination.type &&
    destination["teamId"] === publication.destination.teamId &&
    destination["projectId"] === publication.destination.projectId
  );
}

const publicationRecordsSchema = z
  .object({
    scanId: z.string(),
    handoffOnly: z.boolean().optional(),
    findingId: z.string(),
    occurrenceId: z.string(),
    issueIdentifier: z.string().refine((value) => Boolean(value.trim())),
    url: z.string().optional(),
  })
  .array();

function invalidPublicationRecords(): CodexSecurityError {
  return new CodexSecurityError(
    "The workbench returned invalid persisted Linear publication records.",
  );
}
