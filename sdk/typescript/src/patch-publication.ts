import { isRecord } from "./record.js";
import {
  isGitHubSshOverHttps,
  isGitSsh,
  parseGitRemote,
} from "./git-remote.js";

export interface PatchReviewRequest {
  branch: string;
  title: string;
  body: string;
}

/** Internal provider operations; Git transport is supplied separately. */
export interface PatchReviewPublisher {
  readonly label: string;
  /** Return the existing review URL, or an empty string when none exists. */
  findExisting(branch: string, commit: string): Promise<string>;
  createDraft(request: PatchReviewRequest): Promise<string>;
}

export type RunPatchReviewCommand = (
  command: "gh" | "glab",
  args: readonly string[],
) => Promise<string>;

export async function publishPatchReview({
  publisher,
  commit,
  pushBranch,
  ...request
}: PatchReviewRequest & {
  publisher: PatchReviewPublisher;
  commit: string;
  pushBranch(branch: string): Promise<void>;
}): Promise<string> {
  const existing = await publisher.findExisting(request.branch, commit);
  if (existing) return existing;
  await pushBranch(request.branch);
  return publisher.createDraft(request);
}

/** Resolve both provider operations from the same push destination. */
export function resolvePatchReviewPublisher(
  remote: string,
  environment: NodeJS.ProcessEnv,
  run: RunPatchReviewCommand,
  fetchRemote?: string,
): PatchReviewPublisher {
  if (!remote || /[\r\n]/u.test(remote))
    throw new Error("Expected a single push URL for origin.");
  const host = remoteHost(remote);
  const gitlabHost =
    environment["GITLAB_HOST"] ||
    environment["GITLAB_URI"] ||
    environment["GL_HOST"];
  const gitlab =
    host === "gitlab.com" ||
    (host !== undefined &&
      gitlabHost !== undefined &&
      host ===
        remoteHost(
          gitlabHost.includes("://") ? gitlabHost : `https://${gitlabHost}`,
        ));
  if (gitlab) return createGitLabPatchPublisher({ project: remote, run });
  const push = githubRepository(remote);
  const override = environment["GH_REPO"]?.toLowerCase();
  const matches = (repo: ReturnType<typeof githubRepository>) =>
    override === repo.qualified.toLowerCase() ||
    override === repo.project.toLowerCase();
  if (!override || matches(push)) {
    // gh authenticates during lookup. A push URL alone cannot select its API host.
    if (
      environment["GH_HOST"]?.toLowerCase() !== push.host &&
      override !== push.qualified.toLowerCase() &&
      (!fetchRemote || githubRepository(fetchRemote).host !== push.host)
    )
      throw new Error(
        "The GitHub API host must match the origin fetch URL, GH_HOST, or a host-qualified GH_REPO.",
      );
    return createGitHubPatchPublisher(run, push.qualified);
  }

  // An explicit upstream must match the selected fetch URL. A changed gh
  // default or an unrelated GH_REPO must never redirect the review.
  const upstream = fetchRemote && githubRepository(fetchRemote);
  if (upstream && upstream.host === push.host && matches(upstream))
    return createGitHubPatchPublisher(run, upstream.qualified, push.project);
  throw new Error(
    "GH_REPO conflicts with the origin push and fetch destinations.",
  );
}

function githubRepository(remote: string) {
  const parsed = parseGitRemote(remote);
  const project = parsed?.path.replace(/\/$/u, "").replace(/\.git$/iu, "");
  if (
    !parsed ||
    !project ||
    !/^[\w-]+\/[\w.-]+$/u.test(project) ||
    parsed.url.search ||
    parsed.url.hash ||
    !(isGitSsh(parsed.url.protocol) || parsed.url.protocol === "https:")
  )
    throw new Error("Expected a GitHub or GitLab repository URL for origin.");
  // Only HTTPS ports select the API endpoint. SSH ports select Git transport.
  const { url } = parsed;
  const host = isGitHubSshOverHttps(url)
    ? "github.com"
    : (url.protocol === "https:" ? url.host : url.hostname).toLowerCase();
  return { host, project, qualified: host + "/" + project };
}

// A branch name can outlive a review. Recover a lost create response only
// when the provider confirms that the review contains this exact commit.
function existingReview(
  raw: string,
  commit: string,
  gitlab: boolean,
  fork?: string,
): string {
  if (!raw) return "";
  const reviews: unknown = JSON.parse(raw);
  if (!Array.isArray(reviews))
    throw new Error("Expected a list of reviews with commit metadata.");
  let branchInUse = false;
  for (const review of reviews) {
    if (!isRecord(review)) continue;
    const owner = review["headRepositoryOwner"];
    const source = review["headRepository"];
    const sameProject = gitlab
      ? review["source_project_id"] != null &&
        review["source_project_id"] === review["target_project_id"]
      : fork
        ? isRecord(owner) &&
          isRecord(source) &&
          typeof owner["login"] === "string" &&
          typeof source["name"] === "string" &&
          (owner["login"] + "/" + source["name"]).toLowerCase() ===
            fork.toLowerCase()
        : review["isCrossRepository"] === false;
    const head = review[gitlab ? "sha" : "headRefOid"];
    const url = review[gitlab ? "web_url" : "url"];
    if (sameProject && head === commit && typeof url === "string") return url;
    // A push would update an open review even if creating a new draft fails.
    if (sameProject && review["state"] === (gitlab ? "opened" : "OPEN"))
      branchInUse = true;
  }
  if (branchInUse)
    throw new Error(
      "An open review uses this branch with a different commit. Review it before publishing.",
    );
  return "";
}

function createGitHubPatchPublisher(
  run: RunPatchReviewCommand,
  repository: string,
  fork?: string,
): PatchReviewPublisher {
  return {
    label: "Pull request",
    findExisting: async (branch, commit) =>
      existingReview(
        await run("gh", [
          "pr",
          "list",
          "--head",
          branch,
          "--state",
          "all",
          "--json",
          fork
            ? "url,headRefOid,headRepositoryOwner,headRepository,state"
            : "url,headRefOid,isCrossRepository,state",
          "--repo",
          repository,
        ]),
        commit,
        false,
        fork,
      ),
    createDraft: ({ branch, title, body }) =>
      run("gh", [
        "pr",
        "create",
        "--draft",
        "--head",
        fork ? fork.split("/")[0] + ":" + branch : branch,
        "--title",
        title,
        "--body",
        body,
        "--repo",
        repository,
      ]),
  };
}

export function createGitLabPatchPublisher({
  project,
  run,
}: {
  /** Review project URL, independent of the Git push destination. */
  project: string;
  run: RunPatchReviewCommand;
}): PatchReviewPublisher {
  const remote = parseGitRemote(project);
  const repository = remote?.scpStyle
    ? `${remote.url}/${remote.path}`
    : project;
  return {
    label: "Merge request",
    findExisting: async (branch, commit) =>
      existingReview(
        await run("glab", [
          "mr",
          "list",
          "--all",
          "--source-branch",
          branch,
          "--output",
          "json",
          "--repo",
          repository,
        ]),
        commit,
        true,
      ),
    createDraft: ({ branch, title, body }) =>
      run("glab", [
        "mr",
        "create",
        "--draft",
        "--head",
        repository,
        "--source-branch",
        branch,
        "--title",
        title,
        "--description",
        gitlabPatchDescription(body),
        "--yes",
        "--repo",
        repository,
      ]),
  };
}

function gitlabPatchDescription(body: string): string {
  // GitLab ignores quick actions inside its native fenced blockquotes. Choose
  // a fence the report cannot close after quick-action CR removal; preserve its
  // original bytes and end the outer quote at EOF.
  let fenceLength = 3;
  for (const match of body.replaceAll("\r", "").matchAll(/^[ \t]*(>+)/gmu))
    fenceLength = Math.max(fenceLength, match[1]!.length + 1);
  return `${">".repeat(fenceLength)}\n${body}`;
}

function remoteHost(remote: string): string | undefined {
  const parsed = parseGitRemote(remote);
  if (parsed?.scpStyle && parsed.path.startsWith("/")) return undefined;
  return parsed?.url.hostname.toLowerCase();
}
