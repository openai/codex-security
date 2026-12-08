let github: Promise<typeof import("@octokit/core")> | undefined;
let linear: Promise<typeof import("@linear/sdk")> | undefined;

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
