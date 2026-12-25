function retainedImport<T>(load: () => Promise<T>) {
  let loaded: Promise<T> | undefined;
  return {
    load: () => (loaded ??= load()),
    bind(namespace: T): void {
      loaded ??= Promise.resolve(namespace);
    },
  };
}

export const { load: loadGitHubSdk, bind: bindGitHubSdk } = retainedImport(
  () => import("@octokit/core"),
);
export const { load: loadLinearSdk, bind: bindLinearSdk } = retainedImport(
  () => import("@linear/sdk"),
);

// A writable workspace may contain this installation. Bind both modules before
// execution so later authenticated calls reuse the original code.
export async function preloadIntegrationClients() {
  await Promise.all([loadGitHubSdk(), loadLinearSdk()]);
}
