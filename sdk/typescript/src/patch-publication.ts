import { asRecord } from "./record.js";
import {
  type GitRemote,
  isGitHubCloudHost,
  isGitHubSshOverHttps,
  isGitSsh,
  parseGitRemote,
} from "./git-remote.js";
import {
  ambiguousGitIpHost,
  ambiguousHostedHttpPath,
  gitTransportBytes,
  isWindowsGitDrive,
} from "./hosted-git-repository.js";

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
  const destination = parsePublicationRemote(remote);
  if (isGitLabRepository(destination, environment))
    return createGitLabPatchPublisher(run, destination);
  const push = githubRepository(destination);
  const fetchRepository = () =>
    fetchRemote
      ? githubRepository(parsePublicationRemote(fetchRemote))
      : undefined;
  if (push.host.startsWith("www."))
    throw new Error(
      "gh removes www. from the GitHub API host. Select the intended host without www. in origin.",
    );
  // --repo overrides gh's host selection, even during the pre-push lookup.
  const ghHost = normalizeGitHubSelection(environment["GH_HOST"]);
  if (ghHost && ghHost !== push.host && ghHost !== push.transportHost)
    throw new Error("The GitHub API host for origin must match GH_HOST.");
  const override = normalizeGitHubSelection(environment["GH_REPO"]);
  // Saved overrides may name ssh.github.com when the remote uses that alias.
  const qualified = (repo: GitHubRepository) =>
    override === repo.qualified.toLowerCase() ||
    override === repo.transportHost + "/" + repo.project.toLowerCase();
  const matches = (repo: GitHubRepository) =>
    qualified(repo) || override === repo.project.toLowerCase();
  let upstream: GitHubRepository | undefined;
  if (override && !matches(push)) {
    // An explicit upstream must match the fetch URL on the push host.
    upstream = fetchRepository();
    if (!upstream || upstream.host !== push.host || !matches(upstream))
      throw new Error(
        "GH_REPO conflicts with the origin push and fetch destinations.",
      );
  }
  const review = upstream ?? push;
  if (!ghHost && !qualified(review)) {
    if (!upstream && fetchRepository()?.host !== push.host)
      throw new Error(
        "The GitHub API host must match the origin fetch URL, GH_HOST, or a host-qualified GH_REPO.",
      );
    // Unlike a saved login, an enterprise environment token is not host-bound.
    if (
      !isGitHubCloudHost(review.host) &&
      (environment["GH_ENTERPRISE_TOKEN"] ||
        environment["GITHUB_ENTERPRISE_TOKEN"])
    )
      throw new Error(
        "Set GH_HOST to the origin push host and HTTPS port to use an enterprise token. On retry, leave GH_REPO unchanged.",
      );
  }
  return createGitHubPatchPublisher(run, review.qualified, upstream && push);
}

type GitHubRepository = ReturnType<typeof githubRepository>;
const githubProject = /^[\w-]+\/[\w.-]+$/u;

// URL.host omits the default HTTPS port. Match it for HOST and HOST/OWNER/REPO.
function normalizeGitHubSelection(value: string | undefined) {
  return value
    ?.toLowerCase()
    .replace(/^([^:/]+|\[[^\]]+\]):443(?=$|\/[^/]+\/[^/]+$)/u, "$1");
}

// Check the literal transport spelling before using URL's normalized host or path.
function parsePublicationRemote(remote: string): GitRemote {
  const parsed = parseGitRemote(remote);
  if (!parsed)
    throw new Error("Expected a GitHub or GitLab repository URL for origin.");
  const invalid = "Expected an unambiguous repository URL for origin.";
  if (/[\x00-\x1f\x7f]/u.test(remote)) throw new Error(invalid);
  if (parsed.scpStyle) {
    // Git treats a leading bracketed login as the host. A bare IPv6
    // host also starts with "[" but has no username. SCP path bytes
    // are literal and must keep their meaning when passed as a URL.
    if (
      (remote.startsWith("[") && parsed.url.username !== "") ||
      isWindowsGitDrive(remote) ||
      parsed.path.startsWith(":") ||
      /[%?#\\]/u.test(parsed.path) ||
      /(?:^|\/)\.{1,2}(?:\/|$)/u.test(parsed.path)
    )
      throw new Error(invalid);
    return parsed;
  }
  const address =
    /^[a-z][a-z\d+.-]*:\/\/(?:([^/@?#]*)@)?([^/@?#]+)\/([^?#]*)$/u.exec(remote);
  if (!address || /[\\ ]/u.test(remote)) throw new Error(invalid);
  const [, user, host, path] = address;
  if (isGitSsh(parsed.url.protocol) || parsed.url.protocol === "git:") {
    // Git decodes the authority before splitting it into login, host and path.
    const login = gitTransportBytes(user ?? "", false);
    if (
      /[/\\@:#?\x00-\x20\x7f]/u.test(login) ||
      login.startsWith("[") ||
      host!.includes("%") ||
      path !== parsed.path
    )
      throw new Error(invalid);
  } else if (
    (parsed.url.protocol !== "https:" && parsed.url.protocol !== "http:") ||
    ambiguousGitIpHost(remote) ||
    ambiguousHostedHttpPath(remote)
  )
    throw new Error(invalid);
  return parsed;
}

function githubRepository(parsed: GitRemote) {
  const project = parsed.path.replace(/\/$/u, "").replace(/\.git$/iu, "");
  if (
    !githubProject.test(project) ||
    parsed.url.search ||
    parsed.url.hash ||
    !(isGitSsh(parsed.url.protocol) || parsed.url.protocol === "https:")
  )
    throw new Error("Expected a GitHub or GitLab repository URL for origin.");
  // Only HTTPS ports select the API endpoint. SSH ports select Git transport.
  const { url } = parsed;
  const transportHost = (
    url.protocol === "https:" ? url.host : url.hostname
  ).toLowerCase();
  // A remote without an explicit SSH port can select 443 through SSH config.
  const host =
    isGitHubSshOverHttps(url) ||
    (isGitSsh(url.protocol) && !url.port && transportHost === "ssh.github.com")
      ? "github.com"
      : transportHost;
  const owner = project.slice(0, project.indexOf("/"));
  return {
    host,
    transportHost,
    owner,
    project,
    qualified: host + "/" + project,
  };
}

function sameGitHubProject(
  review: Record<string, unknown>,
  fork?: GitHubRepository,
) {
  if (!fork) {
    const cross = review["isCrossRepository"];
    return typeof cross === "boolean" ? !cross : undefined;
  }
  const owner = asRecord(review["headRepositoryOwner"])?.["login"];
  const name = asRecord(review["headRepository"])?.["name"];
  if (typeof owner !== "string" || typeof name !== "string") return undefined;
  const project = owner + "/" + name;
  return githubProject.test(project)
    ? project.toLowerCase() === fork.project.toLowerCase()
    : undefined;
}

function sameGitLabProject(review: Record<string, unknown>) {
  const source = review["source_project_id"];
  const target = review["target_project_id"];
  const valid = (id: unknown) =>
    typeof id === "number" && Number.isSafeInteger(id) && id > 0;
  return valid(source) && valid(target) ? source === target : undefined;
}

// Request a full API page. Neither CLI's JSON list includes a next-page marker.
const reviewPageSize = 100;

// A branch name can outlive a review. Recover a lost create response only
// when the provider confirms that the review contains this exact commit.
function existingReview(
  raw: string,
  commit: string,
  gitlab: boolean,
  fork?: GitHubRepository,
): string {
  if (!raw.trim())
    throw new Error(
      "Review lookup returned no output. Cannot confirm that this branch is safe to push.",
    );
  const reviews: unknown = JSON.parse(raw);
  if (!Array.isArray(reviews))
    throw new Error("Expected a list of reviews with commit metadata.");
  // Keep looking for an exact match: recovery does not require a push.
  let pushBlockReason: string | undefined;
  for (const row of reviews) {
    const review = asRecord(row) ?? {};
    const sameProject = gitlab
      ? sameGitLabProject(review)
      : sameGitHubProject(review, fork);
    if (sameProject === false) continue;
    const head = review[gitlab ? "sha" : "headRefOid"];
    const url = review[gitlab ? "web_url" : "url"];
    if (sameProject && head === commit && typeof url === "string" && url.trim())
      return url;
    // A push would update an open review even if creating a new draft fails.
    const state = review["state"];
    if (
      state === (gitlab ? "closed" : "CLOSED") ||
      state === (gitlab ? "merged" : "MERGED")
    )
      continue;
    if (
      sameProject &&
      state === (gitlab ? "opened" : "OPEN") &&
      typeof head === "string" &&
      head &&
      head !== commit
    )
      pushBlockReason =
        "An open review uses this branch with a different commit. Review it before publishing.";
    else
      pushBlockReason ??=
        "Incomplete review metadata. Cannot confirm that this branch is safe to push.";
  }
  if (pushBlockReason) throw new Error(pushBlockReason);
  if (reviews.length >= reviewPageSize)
    throw new Error(
      "Review lookup reached the page limit. Check for open reviews on this branch before publishing manually.",
    );
  return "";
}

function createGitHubPatchPublisher(
  run: RunPatchReviewCommand,
  repository: string,
  fork?: GitHubRepository,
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
          "--limit",
          String(reviewPageSize),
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
        fork ? fork.owner + ":" + branch : branch,
        "--title",
        title,
        "--body",
        body,
        "--repo",
        repository,
      ]),
  };
}

function createGitLabPatchPublisher(
  run: RunPatchReviewCommand,
  destination: GitRemote,
): PatchReviewPublisher {
  // glab authenticates separately. Never put HTTP userinfo in its argv.
  const { url } = destination;
  const project =
    url.protocol === "https:" || url.protocol === "http:"
      ? url.origin + url.pathname
      : url.href;
  const repository = destination.scpStyle
    ? `${destination.url}/${destination.path}`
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
          "--per-page",
          String(reviewPageSize),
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

export function isGitLabRemote(remote: string, environment: NodeJS.ProcessEnv) {
  return isGitLabRepository(parseGitRemote(remote), environment);
}

function isGitLabRepository(
  parsed: GitRemote | undefined,
  environment: NodeJS.ProcessEnv,
) {
  if (parsed?.scpStyle && parsed.path.startsWith("/")) return false;
  const host = parsed?.url.hostname.toLowerCase();
  const gitlabHost =
    environment["GITLAB_HOST"] ||
    environment["GITLAB_URI"] ||
    environment["GL_HOST"];
  return (
    host === "gitlab.com" ||
    (host !== undefined &&
      gitlabHost !== undefined &&
      host ===
        parseGitRemote(
          gitlabHost.includes("://") ? gitlabHost : `https://${gitlabHost}`,
        )?.url.hostname.toLowerCase())
  );
}
