function retainedImport<T>(load: () => Promise<T>) {
  let loaded: Promise<T> | undefined;
  return (namespace?: T) =>
    (loaded ??= namespace === undefined ? load() : Promise.resolve(namespace));
}

export const loadGitHubSdk = retainedImport(() => import("@octokit/core"));
export const loadLinearSdk = retainedImport(() => import("@linear/sdk"));

// A writable workspace may contain this installation. Bind both modules before
// execution so later authenticated calls reuse the original code.
export async function preloadIntegrationClients() {
  await Promise.all([loadGitHubSdk(), loadLinearSdk()]);
}
