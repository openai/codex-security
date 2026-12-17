import { loadLinearSdk } from "./integration-clients.js";
import { parseJson } from "./value.js";
import type { webcrypto } from "node:crypto";
import type { Connection, LinearClient } from "@linear/sdk";
import type { JsonObject } from "./config.js";
import { CodexSecurityError, errorMessage } from "./errors.js";

// Linear's DPoP declarations use these global types even for Node-only clients.
type NodeOnlyWebCrypto<T> = typeof globalThis extends { onmessage: unknown }
  ? {}
  : T;

declare global {
  interface JsonWebKey extends NodeOnlyWebCrypto<webcrypto.JsonWebKey> {}
  interface CryptoKeyPair extends NodeOnlyWebCrypto<webcrypto.CryptoKeyPair> {}
}

export type LinearClientFactory<
  Method extends keyof LinearClient = "issue" | "projects",
> = (
  options: ConstructorParameters<typeof LinearClient>[0],
) => Pick<LinearClient, Method>;

export function resolveLinearApiKey(
  environment: NodeJS.ProcessEnv,
  explicit?: string,
): string | undefined {
  return (
    explicit?.trim() ||
    environment["CODEX_SECURITY_LINEAR_API_KEY"]?.trim() ||
    undefined
  );
}

export async function createLinearClient<Method extends keyof LinearClient>(
  options: ConstructorParameters<typeof LinearClient>[0],
  factory?: LinearClientFactory<Method>,
): Promise<Pick<LinearClient, Method>> {
  const configuration = { ...options, redirect: "error" as const };
  if (factory) return factory(configuration);
  const { LinearClient: Client } = await loadLinearSdk();
  return new Client(configuration);
}

export interface ImportedIssue {
  source: "linear";
  id: string;
  url: string;
  text: string;
}

async function fetchRemainingPages(page: Connection<unknown>) {
  const cursors = new Set<string>();
  while (page.pageInfo.hasNextPage) {
    const { startCursor, endCursor } = page.pageInfo;
    if (!endCursor || cursors.has(endCursor))
      throw new CodexSecurityError("Linear pagination did not advance.");
    cursors.add(endCursor);
    // The SDK reuses the initial start cursor when a later end cursor is missing.
    if (startCursor) cursors.add(startCursor);
    await page.fetchNext();
  }
}

export async function importLinearIssues(options: {
  issues: readonly string[];
  project?: string;
  filter?: string;
  apiKey?: string;
  environment: NodeJS.ProcessEnv;
  linearClient?: LinearClientFactory;
}): Promise<ImportedIssue[]> {
  const apiKey =
    resolveLinearApiKey(options.environment, options.apiKey) ||
    options.environment["LINEAR_API_KEY"]?.trim();
  const accessToken = options.environment["LINEAR_ACCESS_TOKEN"]?.trim();
  const credential = apiKey || accessToken;
  if (!credential) {
    throw new CodexSecurityError(
      "Linear access requires CODEX_SECURITY_LINEAR_API_KEY, LINEAR_API_KEY, or LINEAR_ACCESS_TOKEN.",
    );
  }

  const client = await createLinearClient(
    apiKey ? { apiKey } : { accessToken },
    options.linearClient,
  );

  try {
    const issues: Awaited<ReturnType<LinearClient["issue"]>>[] = [];
    if (options.project !== undefined) {
      const suppliedFilter = linearIssueFilter(options.filter);
      const filter = Object.hasOwn(suppliedFilter, "state")
        ? suppliedFilter
        : {
            state: { type: { nin: ["completed", "canceled"] } },
            ...suppliedFilter,
          };
      const projects = await client.projects({
        filter: { name: { eqIgnoreCase: options.project } },
        first: 2,
      });
      if (projects.nodes.length !== 1) {
        throw new CodexSecurityError(
          `Linear project "${options.project}" ${projects.nodes.length === 0 ? "was not found or is not accessible" : "is ambiguous"}.`,
        );
      }

      const page = await projects.nodes[0]!.issues({ first: 50, filter });
      await fetchRemainingPages(page);
      issues.push(...page.nodes);
      if (issues.length === 0) {
        throw new CodexSecurityError(
          `No open Linear issues matched project "${options.project}" and its filter.`,
        );
      }
    } else {
      for (const input of options.issues) {
        const { id, workspace } = linearIssueReference(input);
        const issue = await client.issue(id);
        if (!issue) {
          throw new CodexSecurityError(
            `Linear issue "${id}" was not found or is not accessible.`,
          );
        }
        if (
          workspace !== undefined &&
          linearIssueReference(issue.url).workspace !== workspace
        ) {
          throw new CodexSecurityError(
            "Fetched Linear issue does not match the workspace in the selected URL.",
          );
        }
        issues.push(issue);
      }
    }

    const imports: ImportedIssue[] = [];
    for (const issue of issues) {
      const comments = await issue.comments({ first: 50 });
      await fetchRemainingPages(comments);
      imports.push({
        source: "linear",
        id: issue.identifier,
        url: issue.url,
        text: [
          `Title: ${issue.title}`,
          `<description>\n${issue.description ?? ""}\n</description>`,
          ...comments.nodes.map(
            ({ url, body }) => `<comment>\nURL: ${url}\n\n${body}\n</comment>`,
          ),
        ].join("\n\n"),
      });
    }
    return imports;
  } catch (error) {
    if (error instanceof CodexSecurityError) throw error;
    const linear = await loadLinearSdk();
    if (
      error instanceof linear.AuthenticationLinearError ||
      error instanceof linear.ForbiddenLinearError
    ) {
      throw new CodexSecurityError("Linear authentication failed.");
    }
    if (error instanceof linear.RatelimitedLinearError) {
      throw new CodexSecurityError(
        "Linear request was rate limited. Wait and retry.",
      );
    }
    throw new CodexSecurityError(
      `Linear request failed: ${errorMessage(error)}`,
    );
  }
}

function linearIssueFilter(input: string | undefined): JsonObject {
  if (input === undefined) return {};
  const filter = parseJson(() => input);
  if (typeof filter === "object" && filter !== null && !Array.isArray(filter)) {
    return filter as JsonObject;
  }
  throw new CodexSecurityError(
    "--linear-filter must be a JSON Linear issue filter.",
  );
}

export function isLinearIssueIdentifier(input: string): boolean {
  return /^[A-Za-z][A-Za-z0-9_-]*-\d+$/u.test(input);
}

export function linearIssueReference(input: string): {
  id: string;
  workspace?: string;
} {
  if (!/^https?:\/\//iu.test(input)) return { id: input };
  const url = new URL(input);
  const reference = linearIssuePath(url);
  if (url.hostname !== "linear.app" || !reference)
    throw new CodexSecurityError("Linear issue URL is invalid.");
  return reference;
}

export function linearIssuePath(url: URL) {
  const match = /^\/([^/]+)\/issue\/([^/]+)(?:\/|$)/iu.exec(url.pathname);
  if (!match || !isLinearIssueIdentifier(match[2]!)) return undefined;
  return { id: match[2]!, workspace: match[1]!.toLowerCase() };
}
