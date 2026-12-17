import type { Octokit } from "@octokit/core";
import { CANONICAL_GHSA_ID, GHSA_ID } from "./github-identifiers.js";
import { CodexSecurityError } from "./errors.js";
import {
  connectGitHubImport,
  githubImportRepository,
  type GitHubRepositoryParams,
  githubImportError,
  type GitHubImportConnectionOptions,
  type GitHubImportDependencies,
} from "./github.js";

export const GITHUB_ADVISORY_STATES = [
  "published",
  "draft",
  "triage",
  "closed",
] as const;

export interface GitHubAdvisoryImportOptions extends GitHubImportConnectionOptions {
  /** Source repository, or the selected target for explicit global advisory IDs. */
  repository: string;
  /** Exact GHSA IDs. Required for the global advisory API. */
  advisoryIds?: readonly string[];
  /** Repository advisories by default; global never enumerates the database. */
  source?: "repository" | "global";
  /** Repository list state (default: published). Exact IDs ignore state. */
  state?: (typeof GITHUB_ADVISORY_STATES)[number];
}

type Advisory = Awaited<ReturnType<typeof fetchAdvisory>>;

export interface ImportedGitHubAdvisory {
  source: "github-security-advisory";
  selection: "repository" | "global";
  repository: string;
  githubHost: string;
  ghsaId: string;
  url: string;
  /** Upstream disclosure, not proof that the selected repository is affected. */
  advisory: Advisory;
}

/** Read repository disclosures or explicitly selected public GHSA records. */
export async function importGitHubAdvisories(
  options: GitHubAdvisoryImportOptions,
  dependencies: GitHubImportDependencies = {},
): Promise<ImportedGitHubAdvisory[]> {
  options.signal?.throwIfAborted();
  const { repository, requestParams } = githubImportRepository(options);
  const ids = [
    ...new Set(
      (options.advisoryIds ?? []).map((id) =>
        id
          .trim()
          .toLowerCase()
          .replace(/^ghsa-/u, "GHSA-"),
      ),
    ),
  ];
  if (ids.some((id) => !CANONICAL_GHSA_ID.test(id)))
    throw new CodexSecurityError(
      "GitHub advisory IDs must use GHSA-xxxx-xxxx-xxxx form.",
    );
  const source = options.source ?? "repository";
  const state = options.state ?? "published";
  if (source !== "repository" && source !== "global")
    throw new CodexSecurityError(
      "GitHub advisory source must be repository or global.",
    );
  if (!GITHUB_ADVISORY_STATES.includes(state))
    throw new CodexSecurityError("GitHub advisory state is invalid.");
  if (source === "global" && ids.length === 0)
    throw new CodexSecurityError(
      "Select explicit GHSA IDs for global advisories; database-wide import is not supported.",
    );
  if (ids.length > 0 && state !== "published")
    throw new CodexSecurityError(
      "--github-state only filters repository lists; omit it when selecting exact GHSA IDs.",
    );
  try {
    const { host, github } = await connectGitHubImport(options, dependencies);
    const advisories: Advisory[] = [];
    if (ids.length > 0) {
      for (const id of ids) {
        options.signal?.throwIfAborted();
        advisories.push(
          await fetchAdvisory(github, requestParams(), source, id),
        );
      }
    } else {
      let after: string | undefined;
      const cursors = new Set<string>();
      while (true) {
        options.signal?.throwIfAborted();
        const response = await github.request(
          "GET /repos/{owner}/{repo}/security-advisories",
          {
            ...requestParams(),
            state,
            per_page: 100,
            after,
          },
        );
        if (!Array.isArray(response.data))
          throw new CodexSecurityError(
            "GitHub returned an invalid advisory list.",
          );
        for (const advisory of response.data) {
          if (
            typeof advisory?.ghsa_id !== "string" ||
            !GHSA_ID.test(advisory.ghsa_id)
          )
            throw new CodexSecurityError(
              "GitHub returned an invalid advisory ID.",
            );
          advisories.push(advisory);
        }
        // Commas inside a link target or a quoted parameter belong to that link.
        const next = response.headers.link
          ?.match(/(?:<[^<>]*>|"(?:\\.|[^"\\])*"|[^,<"])+/gu)
          ?.find((link) => /;\s*rel="next"/u.test(link));
        if (!next) break;
        // Keep the authenticated route and take only the cursor from the target.
        const target = /^\s*<([^<>]+)>/u.exec(next)?.[1];
        const cursor = target && new URL(target).searchParams.get("after");
        if (!cursor || cursors.has(cursor))
          throw new CodexSecurityError(
            "GitHub returned invalid advisory pagination.",
          );
        cursors.add(cursor);
        after = cursor;
      }
    }
    return advisories.map((advisory) => ({
      source: "github-security-advisory",
      selection: source,
      repository,
      githubHost: host,
      ghsaId: advisory.ghsa_id,
      url: advisory.html_url,
      advisory,
    }));
  } catch (error) {
    throw githubImportError(error, options.signal, {
      operation: "security advisory",
      denied:
        "GitHub denied security advisory access. Check repository advisory permissions and API rate limits.",
      notFound:
        "GitHub repository or security advisory was not found or is not accessible.",
    });
  }
}

async function fetchAdvisory(
  github: Octokit,
  params: GitHubRepositoryParams,
  source: "repository" | "global",
  ghsaId: string,
) {
  const response =
    source === "global"
      ? await github.request("GET /advisories/{ghsa_id}", {
          ghsa_id: ghsaId,
          request: params.request,
        })
      : await github.request(
          "GET /repos/{owner}/{repo}/security-advisories/{ghsa_id}",
          { ...params, ghsa_id: ghsaId },
        );
  if (
    typeof response.data?.ghsa_id !== "string" ||
    response.data.ghsa_id.toLowerCase() !== ghsaId.toLowerCase()
  )
    throw new CodexSecurityError("GitHub returned a different advisory ID.");
  return response.data;
}
