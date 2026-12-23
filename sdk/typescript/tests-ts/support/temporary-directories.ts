import { mkdtempSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { setTimeout } from "node:timers/promises";
import { join } from "node:path";
import { mkdir, rm } from "node:fs/promises";
import {
  createTemporaryDirectories,
  temporaryDirectory as createPluginTemporaryDirectory,
} from "../../../../plugins/codex-security/mcp-app/tests/support/temporary-directories.ts";

export async function removeTemporaryDirectory(path: string): Promise<void> {
  // Bun 1.3.14 ignores fs.rm's retry options.
  for (let attempt = 0; ; attempt++) {
    try {
      await rm(path, { recursive: true, force: true });
      return;
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "EBUSY" || attempt === 10)
        throw error;
      await setTimeout(100 * (attempt + 1));
    }
  }
}

export { createTemporaryDirectories };

async function prepareRepositoryDirectories(root: string) {
  const repository = join(root, "repository");
  await mkdir(repository);
  return { root, repository };
}

async function prepareRuntimeDirectories(root: string) {
  const { repository } = await prepareRepositoryDirectories(root);
  const codexHome = join(root, "codex-home");
  await mkdir(codexHome, { mode: 0o700 });
  return { root, repository, codexHome };
}

export async function prepareScanDirectories(root: string) {
  const directories = await prepareRuntimeDirectories(root);
  const scanDir = join(directories.root, "scan");
  await mkdir(scanDir, { mode: 0o700 });
  return { ...directories, scanDir };
}

export function createApiTestFixtures(
  prefix = "codex-security-api-",
  canonicalize = true,
) {
  const temporaryDirectories = createTemporaryDirectories(
    canonicalize,
    removeTemporaryDirectory,
  );
  function temporaryDirectory(directoryPrefix = prefix): Promise<string> {
    return temporaryDirectories.create(directoryPrefix);
  }

  return {
    temporaryDirectories,
    cleanup: temporaryDirectories.cleanup,
    temporaryDirectory,
    repositoryDirectories: async () =>
      prepareRepositoryDirectories(await temporaryDirectory()),
    runtimeDirectories: async () =>
      prepareRuntimeDirectories(await temporaryDirectory()),
    scanDirectories: async () =>
      prepareScanDirectories(await temporaryDirectory()),
  };
}

export function useTestDirectory(
  afterEach: (cleanup: () => Promise<void>) => void,
  ...options: Parameters<typeof createApiTestFixtures>
) {
  const { temporaryDirectory, cleanup } = createApiTestFixtures(...options);
  afterEach(cleanup);
  return temporaryDirectory;
}

export function temporaryDirectory(
  prefix: string,
  canonicalize = true,
): Promise<string> {
  return createPluginTemporaryDirectory(prefix, canonicalize);
}

export async function scopedTemporaryDirectory(
  prefix: string,
  canonicalize = true,
) {
  const path = await temporaryDirectory(prefix, canonicalize);
  return {
    path,
    [Symbol.asyncDispose]: () => removeTemporaryDirectory(path),
  };
}

export function createTemporaryDirectoriesSync(canonicalize = false) {
  const roots: string[] = [];
  return {
    create(prefix: string): string {
      const directory = mkdtempSync(join(tmpdir(), prefix));
      const root = canonicalize ? realpathSync(directory) : directory;
      roots.push(root);
      return root;
    },
    cleanup(): void {
      for (const root of roots.splice(0)) {
        rmSync(root, { recursive: true, force: true });
      }
    },
  };
}
