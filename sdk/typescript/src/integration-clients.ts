type GitHubSdk = typeof import("@octokit/core");
type LinearSdk = typeof import("@linear/sdk");

let github: Promise<GitHubSdk> | undefined;
let linear: Promise<LinearSdk> | undefined;

export function bindIntegrationClients(
  githubSdk: GitHubSdk,
  linearSdk: LinearSdk,
) {
  github ??= Promise.resolve(githubSdk);
  linear ??= Promise.resolve(linearSdk);
}

export function loadGitHubSdk() {
  return (github ??= import("@octokit/core"));
}

export function loadLinearSdk() {
  return (linear ??= import("@linear/sdk"));
}

// A writable workspace may contain this installation. Bind both modules before
// execution so later authenticated calls reuse the original code.
export async function preloadIntegrationClients() {
  await Promise.all([loadGitHubSdk(), loadLinearSdk()]);
}
