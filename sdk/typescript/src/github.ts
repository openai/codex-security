import { asRecord } from "./record.js";
import { loadGitHubSdk } from "./integration-clients.js";
import { execFile as execFileCallback } from "node:child_process";
import { promisify } from "node:util";
import type { Octokit } from "@octokit/core";
import {
  checkCodeScanningApiUrl,
  codeScanningLink,
  githubApiBase,
  githubRepositoryParts,
} from "./github-identifiers.js";
import { CodexSecurityError, errorMessage } from "./errors.js";
import { resolveTrustedExecutable } from "./trusted-executable.js";
import { qualifiedBranch } from "./git-remote.js";

const execFile = promisify(execFileCallback);
type GitHubAlert = Awaited<ReturnType<typeof fetchGitHubAlert>>;

export const GITHUB_ALERT_STATES = [
  "open",
  "closed",
  "dismissed",
  "fixed",
  "all",
] as const;

export interface GitHubImportConnectionOptions {
  /** Defaults to GH_HOST or github.com. */
  githubHost?: string;
  /** Omit to use the authenticated GitHub CLI, including its token environment. */
  githubToken?: string;
  signal?: AbortSignal;
}

export interface GitHubCodeScanningImportOptions extends GitHubImportConnectionOptions {
  /** GitHub repository in OWNER/REPO form. */
  repository: string;
  /** Exact alert numbers, regardless of state. Omit to list matching alerts. */
  alertNumbers?: readonly number[];
  /** State used when listing alerts (default: open). */
  state?: (typeof GITHUB_ALERT_STATES)[number];
  /** Git reference to inspect; omitted lists the default branch. */
  ref?: string;
}

export interface ImportedGitHubCodeScanningAlert {
  source: "github-code-scanning";
  /** Selected collector host. Older local exports may omit it. */
  githubHost?: string;
  repository: string;
  number: number;
  url: string;
  /** Upstream evidence, not a validated or sealed Codex Security finding. */
  alert: GitHubAlert;
}

export interface GitHubImportDependencies {
  environment?: NodeJS.ProcessEnv;
  currentDirectory?: string;
  createGitHub?: (host: string, signal?: AbortSignal) => Promise<Octokit>;
}

export async function createAuthenticatedGitHub(
  host: string,
  options: {
    environment?: NodeJS.ProcessEnv;
    currentDirectory?: string;
    token?: string;
    signal?: AbortSignal;
  } = {},
): Promise<Octokit> {
  options.signal?.throwIfAborted();
  host = host.toLowerCase();
  let token = options.token;
  if (token === undefined) {
    const trusted = await resolveTrustedExecutable(
      "gh",
      options.environment ?? process.env,
      options.currentDirectory ?? process.cwd(),
    );
    if (trusted === null) {
      throw new CodexSecurityError(
        "GitHub CLI is required. Install gh and sign in first.",
      );
    }
    try {
      const { stdout } = await execFile(
        trusted.executable,
        ["auth", "token", "--hostname", host],
        { env: trusted.environment, signal: options.signal },
      );
      token = stdout.trim();
    } catch {
      options.signal?.throwIfAborted();
      throw new CodexSecurityError(
        "GitHub sign-in is required. Run 'gh auth login' first.",
      );
    }
  }
  if (token.trim().length === 0) {
    throw new CodexSecurityError("GitHub access token must not be empty.");
  }
  const { Octokit } = await loadGitHubSdk();
  return new Octokit({
    auth: token,
    baseUrl: githubApiBase(host),
  });
}

function repositoryParams(owner: string, repo: string, signal?: AbortSignal) {
  return { owner, repo, request: { signal, redirect: "error" as const } };
}

export function githubImportRepository(options: {
  repository: string;
  signal?: AbortSignal;
}) {
  const repository = options.repository.trim();
  const parts = githubRepositoryParts(repository);
  if (!parts)
    throw new CodexSecurityError("GitHub repository must be OWNER/REPO.");
  const [owner, repo] = parts;
  return {
    repository,
    requestParams: () => repositoryParams(owner, repo, options.signal),
  };
}

export type GitHubRepositoryParams = ReturnType<typeof repositoryParams>;

export async function connectGitHubImport(
  options: GitHubImportConnectionOptions,
  dependencies: GitHubImportDependencies,
) {
  const environment = dependencies.environment ?? process.env;
  const host =
    options.githubHost?.trim() ??
    (environment["GH_HOST"]?.trim() || "github.com");
  if (!host) throw new CodexSecurityError("GitHub host must not be empty.");
  const github = dependencies.createGitHub
    ? await dependencies.createGitHub(host, options.signal)
    : await createAuthenticatedGitHub(host, {
        token: options.githubToken,
        environment,
        currentDirectory: dependencies.currentDirectory,
        signal: options.signal,
      });
  return { host, github };
}

export function githubImportError(
  error: unknown,
  signal: AbortSignal | undefined,
  messages: { operation: string; denied: string; notFound: string },
): CodexSecurityError {
  signal?.throwIfAborted();
  if (error instanceof CodexSecurityError) return error;
  const failure = asRecord(error);
  const status = failure?.["status"];
  const response = asRecord(failure?.["response"]);
  const headers = asRecord(response?.["headers"]);
  const message = asRecord(response?.["data"])?.["message"];
  const retry = headers?.["retry-after"];
  if (
    status === 429 ||
    (status === 403 &&
      (headers?.["x-ratelimit-remaining"] === "0" ||
        (typeof message === "string" &&
          /\bsecondary rate limit\b/iu.test(message)) ||
        (typeof retry === "string" && /^\d+$/u.test(retry))))
  )
    return new CodexSecurityError(
      "GitHub request was rate limited. Wait and retry.",
    );
  switch (status) {
    case 401:
      return new CodexSecurityError("GitHub authentication failed.");
    case 403:
      return new CodexSecurityError(messages.denied);
    case 404:
      return new CodexSecurityError(messages.notFound);
    default:
      return new CodexSecurityError(
        `GitHub ${messages.operation} request failed${typeof status === "number" ? ` (HTTP ${status})` : ""}: ${errorMessage(error)}`,
      );
  }
}

export async function importGitHubCodeScanningAlerts(
  options: GitHubCodeScanningImportOptions,
  dependencies: GitHubImportDependencies = {},
): Promise<ImportedGitHubCodeScanningAlert[]> {
  options.signal?.throwIfAborted();
  const { repository, requestParams } = githubImportRepository(options);
  const numbers = new Set(options.alertNumbers ?? []);
  for (const number of numbers) {
    if (!Number.isSafeInteger(number) || number < 1)
      throw new CodexSecurityError(
        "GitHub alert numbers must be positive integers.",
      );
  }
  const state = options.state ?? "open";
  if (!GITHUB_ALERT_STATES.includes(state)) {
    throw new CodexSecurityError("GitHub alert state is invalid.");
  }
  if (numbers.size > 0 && state !== "open") {
    throw new CodexSecurityError(
      "--github-state only filters lists; use it without --github-alert.",
    );
  }
  const ref = options.ref?.trim();
  if (ref === "") {
    throw new CodexSecurityError("GitHub reference must not be empty.");
  }
  const fullRef = ref && qualifiedBranch(ref);
  try {
    const { host, github } = await connectGitHubImport(options, dependencies);
    const selected = new Map<number, GitHubAlert["most_recent_instance"]>();
    if (numbers.size === 0 || ref !== undefined) {
      let page = 1;
      while (true) {
        options.signal?.throwIfAborted();
        // Octokit's list route omits GitHub's "closed" state.
        const response = await github.request<
          Pick<
            GitHubAlert,
            "number" | "url" | "html_url" | "most_recent_instance"
          >[]
        >({
          method: "GET",
          url: "/repos/{owner}/{repo}/code-scanning/alerts",
          ...requestParams(),
          per_page: 100,
          page,
          ref,
          state: numbers.size > 0 || state === "all" ? undefined : state,
        });
        if (!Array.isArray(response.data))
          throw new CodexSecurityError(
            "GitHub returned an invalid code scanning alert list.",
          );
        for (const alert of response.data) {
          if (!Number.isSafeInteger(alert?.number) || alert.number < 1)
            throw new CodexSecurityError(
              "GitHub returned an invalid code scanning alert number.",
            );
          if (numbers.size && !numbers.has(alert.number)) continue;
          const instance = alert.most_recent_instance;
          // Check the list URL before retaining only its instance for the detail request.
          checkCodeScanningApiUrl(alert.url, host, repository, alert.number);
          if (alert.html_url !== undefined)
            codeScanningLink(alert.html_url, host, repository, alert.number);
          if (ref && instance?.ref !== ref && instance?.ref !== fullRef)
            throw new CodexSecurityError(
              "GitHub returned an alert without a matching instance on the requested reference.",
            );
          selected.set(alert.number, instance);
        }
        if (
          !response.headers.link?.includes('rel="next"') ||
          (numbers.size > 0 && selected.size === numbers.size)
        )
          break;
        page += 1;
      }
      if (selected.size < numbers.size) {
        throw new CodexSecurityError(
          "One or more selected GitHub alerts were not found on the requested reference.",
        );
      }
    }
    const alerts: ImportedGitHubCodeScanningAlert[] = [];
    for (const number of numbers.size > 0 ? numbers : selected.keys()) {
      options.signal?.throwIfAborted();
      const alert = await fetchGitHubAlert(github, requestParams(), number);
      // Detail requests use the default branch; retain the listed ref's evidence.
      const instance = selected.get(number);
      if (instance !== undefined) {
        codeScanningLink(alert.html_url, host, repository, number);
        checkCodeScanningApiUrl(alert.url, host, repository, number);
      }
      alerts.push({
        source: "github-code-scanning",
        githubHost: host,
        repository,
        number,
        url: alert.html_url,
        alert:
          instance === undefined
            ? alert
            : { ...alert, most_recent_instance: instance },
      });
    }
    return alerts;
  } catch (error) {
    throw githubImportError(error, options.signal, {
      operation: "code scanning",
      denied:
        "GitHub denied code scanning access. Check repository permissions, code scanning availability, and API rate limits.",
      notFound:
        "GitHub repository or code scanning alert was not found or is not accessible.",
    });
  }
}

async function fetchGitHubAlert(
  github: Octokit,
  params: GitHubRepositoryParams,
  alertNumber: number,
) {
  const response = await github.request(
    "GET /repos/{owner}/{repo}/code-scanning/alerts/{alert_number}",
    { ...params, alert_number: alertNumber },
  );
  if (response.data?.number !== alertNumber)
    throw new CodexSecurityError(
      "GitHub returned a different code scanning alert number.",
    );
  return response.data;
}
