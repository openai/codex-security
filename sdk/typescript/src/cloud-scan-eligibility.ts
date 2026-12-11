import type { LoadedContract } from "./contract.js";
import { CodexSecurityError } from "./errors.js";

/** Identity captured in sealed provenance; never consult the current checkout. */
export function cloudRepositoryIdentity(remote: string): string {
  // Check the original path before URL parsing can collapse dot segments.
  const match =
    /^(?:https|ssh):\/\/(?:\[[^\]]+\]|[^:@/?#\\]+)\/([^/?#\\]+)\/([^/?#\\]+)\/?$/iu.exec(
      remote,
    );
  const url = URL.parse(remote);
  if (!match || !url || /[\s\\]/u.test(remote) || url.username || url.password)
    throw new CodexSecurityError(
      "Cloud publication requires a credential-free HTTPS or SSH SCM repository identity without an explicit port.",
    );
  const owner = match[1]!;
  const repository = match[2]!.replace(/\.git$/u, "");
  for (const component of [owner, repository]) {
    if (
      !component ||
      /^(?:\.|%2e){1,2}$/iu.test(component) ||
      /%(?:2f|5c)/iu.test(component)
    )
      throw new CodexSecurityError("Invalid Cloud repository path.");
  }
  const path = owner + "/" + repository;
  const host = url.hostname.toLowerCase();
  return host + "/" + (host === "github.com" ? path.toLowerCase() : path);
}

export function requireCloudScanEligibility({
  manifest,
  mode,
  review,
}: LoadedContract): string {
  if (manifest.scan.status !== "completed")
    throw new CodexSecurityError(
      `Cloud publication requires a completed scan; this scan is ${manifest.scan.status}.`,
    );
  const { target, scope } = manifest.scan;
  if (
    !["git_revision", "git_worktree"].includes(target.kind) ||
    !["repository", "deep_repository"].includes(mode) ||
    scope.includePaths.length !== 1 ||
    scope.includePaths[0] !== "." ||
    scope.excludePaths.length !== 0 ||
    target.repositoryPath !== "." ||
    review.excludedPaths.length !== 0
  ) {
    throw new CodexSecurityError(
      "Cloud publication accepts full-repository SCM scans only; diff, scoped, and non-SCM imports are unsupported.",
    );
  }
  if (
    !target.remote ||
    !target.revision ||
    (target.kind === "git_worktree" && !target.snapshotDigest)
  ) {
    throw new CodexSecurityError(
      "This scan has no complete saved SCM provenance. Run a new full-repository scan to capture its remote, base commit, and snapshot identity.",
    );
  }
  return cloudRepositoryIdentity(target.remote);
}
