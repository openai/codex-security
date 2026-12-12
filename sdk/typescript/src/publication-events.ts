import { isDeepStrictEqual } from "node:util";
import { parseJson } from "./value.js";
import { isLinearIssueIdentifier, linearIssuePath } from "./linear.js";
import { isRecord } from "./record.js";
import type { PlannedLinearIssue } from "./publication.js";

export const MISSING_PUBLICATION_IDENTIFIER_ERROR =
  "The connected Linear app did not return a created issue identifier.";

export interface PublicationClaim {
  kind: "identifier" | "entityId" | "url";
  value: string;
}

export type ClaimResolution =
  | { state: "absent"; claims: PublicationClaim[] }
  | { state: "conflicting"; claims: PublicationClaim[] }
  | {
      state: "resolved";
      claims: PublicationClaim[];
      issueIdentifier: string;
      url?: string;
    };

interface CreateEvidence {
  source: "event";
  rawLine: string;
  ownerFindingId?: string;
  argumentsValid: boolean;
  resolution: ClaimResolution;
}

export interface CompletedCreateEvidence extends CreateEvidence {
  status: "completed";
}

export interface FailedCreateEvidence extends CreateEvidence {
  status: "failed";
  error: string;
}

export type PublicationEventEvidence =
  CompletedCreateEvidence | FailedCreateEvidence;

export function collectPublicationEvents(
  output: string,
  issues: readonly PlannedLinearIssue[],
  failureMessage: string,
): PublicationEventEvidence[] {
  if (!output) return [];
  const byDescription = Map.groupBy(
    issues,
    (issue) => issue.arguments.description,
  );

  function matchIssue(actual: unknown) {
    const description = isRecord(actual) ? actual["description"] : undefined;
    if (typeof description !== "string") return undefined;
    const exact = (byDescription.get(description) ?? []).filter((issue) =>
      isDeepStrictEqual(actual, issue.arguments),
    );
    const matches =
      exact.length === 1
        ? exact
        : issues.filter(
            (issue) =>
              containsIdentifier(description, issue.findingId) &&
              containsIdentifier(description, issue.occurrenceId),
          );
    if (matches.length !== 1) return undefined;
    const owner = matches[0]!;
    return {
      ownerFindingId: owner.findingId,
      argumentsValid: exact.includes(owner),
    };
  }

  const evidence: PublicationEventEvidence[] = [];

  for (const rawLine of output.split(/\r?\n/)) {
    if (rawLine.trim().length === 0) continue;
    const event = parseJson(() => rawLine);
    if (!isRecord(event) || event["type"] !== "item.completed") continue;
    const item = event["item"];
    if (!isLinearCreateCall(item)) continue;

    const completed: CompletedCreateEvidence = {
      source: "event",
      status: "completed",
      rawLine,
      ...(matchIssue(item["arguments"]) ?? { argumentsValid: false }),
      resolution: resolvePublicationClaims(item["result"]),
    };
    if (item["status"] === "completed") {
      evidence.push(completed);
    } else {
      const error = item["error"];
      evidence.push({
        ...completed,
        status: "failed",
        error:
          isRecord(error) && typeof error["message"] === "string"
            ? error["message"]
            : failureMessage,
      });
    }
  }

  return evidence;
}

export function resolvePublicationClaims(value: unknown): ClaimResolution {
  return resolveClaims(collectPublicationClaims(value));
}

export function resolveClaims(
  claims: Iterable<PublicationClaim>,
): ClaimResolution {
  const byKind = {
    identifier: new Set<string>(),
    entityId: new Set<string>(),
    url: new Set<string>(),
  };
  for (const { kind, value } of claims) byKind[kind].add(value);
  const retained: PublicationClaim[] = [];
  function collect(kind: PublicationClaim["kind"]) {
    const values = [...byKind[kind]].sort();
    for (const value of values) retained.push({ kind, value });
    return values;
  }
  const identifiers = collect("identifier");
  const entityIds = collect("entityId");
  const urls = collect("url");
  const identifier = identifiers[0];
  const conflicting = { state: "conflicting" as const, claims: retained };
  if (
    identifiers.length > 1 ||
    entityIds.length > 1 ||
    (identifier !== undefined && identifier === entityIds[0])
  )
    return conflicting;
  const absent = { state: "absent" as const, claims: retained };
  let first: ReturnType<typeof linearIssuePath>;
  for (const value of urls) {
    const reference = linearIssueReferenceFromUrl(value);
    if (!reference) return urls.length > 1 ? conflicting : absent;
    if (
      (identifier && reference.id !== identifier) ||
      (first && !isDeepStrictEqual(first, reference))
    )
      return conflicting;
    first ??= reference;
  }
  if (!identifier || !isLinearIssueIdentifier(identifier)) return absent;
  const url = urls.find((value) => /^https:\/\//iu.test(value)) ?? urls[0];
  return {
    state: "resolved",
    claims: retained,
    issueIdentifier: identifier,
    ...(url === undefined ? {} : { url }),
  };
}

function isLinearCreateCall(item: unknown): item is Record<string, unknown> {
  return (
    isRecord(item) &&
    item["type"] === "mcp_tool_call" &&
    item["server"] === "codex_apps" &&
    (item["tool"] === "linear.save_issue" ||
      item["tool"] === "linear_save_issue")
  );
}

function* collectPublicationClaims(value: unknown) {
  const pending = isRecord(value) ? [value] : [];
  while (pending.length > 0) {
    const candidate = pending.pop()!;
    yield* directPublicationClaims(candidate);

    const data = candidate["data"];
    const nested: unknown[] = [
      candidate["structured_content"],
      candidate["structuredContent"],
      candidate["issue"],
      isRecord(data) ? data["issue"] : undefined,
    ];
    if (Array.isArray(candidate["content"])) {
      for (const content of candidate["content"]) {
        if (!isRecord(content) || typeof content["text"] !== "string") {
          continue;
        }
        const parsed = parseJson(() => content["text"] as string);
        if (isRecord(parsed)) nested.push(parsed);
      }
    }
    for (const child of nested.reverse()) {
      if (isRecord(child)) pending.push(child);
    }
  }
}

export const publicationClaimFields = [
  "identifier",
  "issueIdentifier",
  "key",
  "id",
  "url",
] as const;

export function directPublicationClaims(
  candidate: Record<string, unknown>,
): PublicationClaim[] {
  const claims: PublicationClaim[] = [];
  for (const field of publicationClaimFields) {
    const raw = candidate[field];
    if (typeof raw !== "string") continue;
    const trimmed = raw.trim();
    if (!trimmed) continue;
    const uuid = isCanonicalUuid(trimmed);
    const value = uuid ? trimmed.toLowerCase() : trimmed;
    if (field === "url") claims.push({ kind: "url", value });
    else if (uuid) claims.push({ kind: "entityId", value });
    else if (
      field === "identifier" ||
      field === "issueIdentifier" ||
      isLinearIssueIdentifier(value)
    )
      claims.push({ kind: "identifier", value });
    else if (field === "id") claims.push({ kind: "entityId", value });
  }
  return claims;
}

export function isCanonicalUuid(value: string): boolean {
  return /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/iu.test(
    value,
  );
}

function linearIssueReferenceFromUrl(value: string) {
  if (!/^https?:\/\//iu.test(value)) return undefined;
  const url = URL.parse(value);
  if (!url || url.username || url.password) return undefined;
  // Publication also accepts app subdomains displayed by the CLI.
  if (url.hostname !== "linear.app" && !url.hostname.endsWith(".linear.app"))
    return undefined;
  return linearIssuePath(url);
}

export function publicationClaimAliases(
  claim: PublicationClaim,
): PublicationClaim[] {
  if (claim.kind !== "url") return [claim];
  const reference = linearIssueReferenceFromUrl(claim.value);
  return reference === undefined
    ? [claim]
    : [claim, { kind: "identifier", value: reference.id }];
}

function containsIdentifier(value: string, identifier: string): boolean {
  const escaped = identifier.replace(/[.*+?^${}()|[\]\\]/gu, "\\$&");
  return new RegExp(`(?<![\\w-])${escaped}(?![\\w-])`, "u").test(value);
}
