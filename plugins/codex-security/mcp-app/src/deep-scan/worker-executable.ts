import { createHash } from "node:crypto";
import {
  type BigIntStats,
  createReadStream,
  existsSync,
  promises as fs,
  readdirSync,
  statSync,
} from "node:fs";
import { createRequire } from "node:module";
import {
  delimiter,
  dirname,
  isAbsolute,
  join,
  resolve,
  sep,
  win32,
} from "node:path";
import {
  configuredExecutableValue,
  isExecutableFile,
} from "../executable-path.js";
import { DeepScanNonRetryableError } from "./errors.js";

export interface BoundCodexExecutable {
  readonly path: string;
  readonly identity: BigIntStats;
  readonly sha256?: string;
}

/** Keep the first successful executable binding for one coordinator. */
export function createCodexExecutableLookup() {
  let binding: Promise<BoundCodexExecutable | undefined> | undefined;
  return async (
    environment: NodeJS.ProcessEnv,
    cwd: string,
    signal: AbortSignal,
  ) => {
    while (true) {
      signal.throwIfAborted();
      binding ??= bindCodexExecutable(environment, cwd, signal).catch(
        (error) => {
          binding = undefined;
          if (!signal.aborted) throw error;
          // A waiting worker can restart the canceled lookup with its own settings.
          return undefined;
        },
      );
      const executable = await awaitExecutableCheck(binding, signal);
      signal.throwIfAborted();
      if (executable) return executable;
    }
  };
}

export async function bindCodexExecutable(
  env: NodeJS.ProcessEnv,
  originalCwd: string,
  signal?: AbortSignal,
): Promise<BoundCodexExecutable> {
  signal?.throwIfAborted();
  const path = resolveCodexPath(
    env,
    process.platform,
    process.arch,
    originalCwd,
  );
  return awaitExecutableCheck(pinExecutable(path, signal), signal);
}

async function pinExecutable(path: string, signal?: AbortSignal) {
  const identity = await codexExecutableIdentity(path);
  signal?.throwIfAborted();
  if (process.platform !== "win32") return { path, identity };
  const sha256 = await codexExecutableDigest(path, signal);
  signal?.throwIfAborted();
  const after = await codexExecutableIdentity(path);
  signal?.throwIfAborted();
  if (
    !sameCodexExecutableFile(after, identity) ||
    after.ctimeNs !== identity.ctimeNs
  )
    throw codexExecutableChangedError(path);
  return { path, identity, sha256 };
}

export async function verifyBoundCodexExecutable(
  executable: BoundCodexExecutable,
  signal?: AbortSignal,
): Promise<void> {
  try {
    const matches = await awaitExecutableCheck(
      matchesPinnedExecutable(executable, signal),
      signal,
    );
    if (matches) return;
  } catch (error) {
    signal?.throwIfAborted();
    throw codexExecutableChangedError(executable.path, error);
  }
  throw codexExecutableChangedError(executable.path);
}

async function matchesPinnedExecutable(
  executable: BoundCodexExecutable,
  signal?: AbortSignal,
) {
  const { path, identity, sha256 } = executable;
  let observedTime = identity.ctimeNs;
  let digest = sha256;
  while (true) {
    signal?.throwIfAborted();
    const current = await codexExecutableIdentity(path);
    signal?.throwIfAborted();
    if (!sameCodexExecutableFile(current, identity) || digest !== sha256)
      return false;
    if (current.ctimeNs === observedTime) return true;
    if (sha256 === undefined) return false;
    // Windows can advance change time on first execution without changing bytes.
    // Require the pinned digest and stable metadata on both sides of the read.
    observedTime = current.ctimeNs;
    digest = await codexExecutableDigest(path, signal);
  }
}

async function codexExecutableDigest(
  path: string,
  signal?: AbortSignal,
): Promise<string> {
  signal?.throwIfAborted();
  const digest = createHash("sha256");
  for await (const bytes of createReadStream(path, { signal })) {
    signal?.throwIfAborted();
    digest.update(bytes);
  }
  return digest.digest("hex");
}

function sameCodexExecutableFile(
  actual: BigIntStats,
  expected: BigIntStats,
): boolean {
  return (
    actual.dev === expected.dev &&
    actual.ino === expected.ino &&
    actual.size === expected.size &&
    actual.mtimeNs === expected.mtimeNs
  );
}

// Both stat and a canceled digest stream can wait for a pending filesystem call.
async function awaitExecutableCheck<T>(
  check: Promise<T>,
  signal?: AbortSignal,
): Promise<T> {
  if (!signal) return check;
  const aborted = Promise.withResolvers<never>();
  const onAbort = () => aborted.reject(signal.reason);
  signal.addEventListener("abort", onAbort, { once: true });
  if (signal.aborted) onAbort();
  try {
    return await Promise.race([check, aborted.promise]);
  } finally {
    signal.removeEventListener("abort", onAbort);
  }
}

async function codexExecutableIdentity(path: string): Promise<BigIntStats> {
  const metadata = await fs.stat(path, { bigint: true });
  if (!metadata.isFile() || metadata.size === 0n) {
    throw new Error("Codex executable is not a non-empty file.");
  }
  return metadata;
}

function codexExecutableChangedError(path: string, cause?: unknown): Error {
  return new DeepScanNonRetryableError(
    "Deep Scan cannot start this worker because the Codex executable " +
      `"${path}" changed after this Deep Scan started or is no longer available. ` +
      "This usually means Codex updated while the scan was running. Retry after the update " +
      "finishes; completed work remains in the retained partial scan.",
    { cause },
  );
}

export async function snapshotWorkerEnvironment(): Promise<
  Record<string, string>
> {
  const environment = Object.fromEntries(
    Object.entries(process.env).filter(
      (entry): entry is [string, string] => entry[1] !== undefined,
    ),
  ) as Record<string, string>;
  if (process.platform === "win32") {
    // process.env is case-insensitive on Windows; a plain object is not.
    // Keep its selected values while giving the child one spelling per key.
    for (const name of [
      "CODEX_CLI_PATH",
      "CODEX_HOME",
      "CODEX_MANAGED_PACKAGE_ROOT",
      "LOCALAPPDATA",
    ]) {
      const value = process.env[name];
      for (const key of Object.keys(environment)) {
        if (key.toUpperCase() === name) delete environment[key];
      }
      if (value !== undefined) environment[name] = value;
    }
  }
  const codexHome = environment.CODEX_HOME;
  if (
    codexHome !== undefined &&
    codexHome.length > 0 &&
    (!isAbsolute(codexHome) || isNativeWindowsRootRelativePath(codexHome))
  ) {
    // Keep the original home and credentials; only make the same path stable
    // after the worker switches cwd. Never create, copy, or mutate a home.
    // This runs before a worker cwd is passed to either child. realpath must
    // receive the original spelling; lexical resolve() would change
    // symlink/.. meaning.
    environment.CODEX_HOME = await fs.realpath(codexHome);
  }
  return environment;
}

export function resolveCodexPath(
  env: NodeJS.ProcessEnv = process.env,
  platform: NodeJS.Platform = process.platform,
  architecture: NodeJS.Architecture = process.arch,
  originalCwd: string = process.cwd(),
): string {
  const searchPath = searchPathForPlatform(env, platform);
  const configured = configuredExecutableValue(
    environmentVariable(env, "CODEX_CLI_PATH", platform),
    platform,
    (value) =>
      isExecutableFile(absoluteCodexPath(value, platform, originalCwd)),
  );
  if (configured && (platform !== "win32" || !isWindowsAppsPath(configured))) {
    if (isBareCommandName(configured)) {
      const fromSearchPath =
        platform === "win32"
          ? resolveWindowsFromSearchPath(
              searchPath,
              configured,
              architecture,
              originalCwd,
            )
          : resolveFromSearchPath(searchPath, configured, originalCwd);
      if (fromSearchPath) return fromSearchPath;
    }
    const configuredPath = absoluteCodexPath(configured, platform, originalCwd);
    if (platform === "win32") {
      // Match Node's spawn lookup before binding the actual file's identity.
      const suffixBase = configuredPath.endsWith(".")
        ? configuredPath
        : `${configuredPath}.`;
      const hasExtension = /\.[^.]+$/u.test(win32.basename(configuredPath));
      const candidates = [
        ...(hasExtension ? [configuredPath] : []),
        `${suffixBase}com`,
        `${suffixBase}exe`,
      ];
      return candidates.find(isExecutableFile) ?? configuredPath;
    }
    return configuredPath;
  }

  if (platform !== "win32") {
    return (
      resolveFromSearchPath(searchPath, "codex", originalCwd) ??
      resolve(originalCwd, "codex")
    );
  }

  const managedPackageRoot = environmentVariable(
    env,
    "CODEX_MANAGED_PACKAGE_ROOT",
    platform,
  )?.trim();
  if (managedPackageRoot) {
    const managedBinary = resolveWindowsPackageBinary(
      absoluteCodexPath(managedPackageRoot, platform, originalCwd),
      architecture,
    );
    if (managedBinary) return managedBinary;
  }

  const pathBinary = resolveWindowsFromSearchPath(
    searchPath,
    "codex",
    architecture,
    originalCwd,
  );
  if (pathBinary) return pathBinary;

  const localAppData = environmentVariable(
    env,
    "LOCALAPPDATA",
    platform,
  )?.trim();
  return (
    resolveWindowsCachedBinary(
      localAppData
        ? absoluteCodexPath(localAppData, platform, originalCwd)
        : undefined,
    ) ?? resolve(originalCwd, "codex.exe")
  );
}

function searchPathForPlatform(
  env: NodeJS.ProcessEnv,
  platform: NodeJS.Platform,
): string | undefined {
  if (platform !== "win32") return env.PATH?.trim() ? env.PATH : undefined;
  return Object.entries(env).find(
    ([name, value]) => name.toLowerCase() === "path" && value?.trim(),
  )?.[1];
}

export function environmentVariable(
  env: NodeJS.ProcessEnv,
  name: string,
  platform: NodeJS.Platform = process.platform,
): string | undefined {
  const value = env[name];
  if (value !== undefined || platform !== "win32") return value;
  return Object.entries(env).find(([key]) => key.toUpperCase() === name)?.[1];
}

function isBareCommandName(value: string): boolean {
  return (
    !value.includes("/") && !value.includes("\\") && !/^[A-Za-z]:/.test(value)
  );
}

function resolveFromSearchPath(
  searchPath: string | undefined,
  executableName: string,
  originalCwd: string,
): string | undefined {
  for (const directory of searchPath?.split(delimiter) ?? []) {
    const candidate = `${absoluteCodexPath(directory, process.platform, originalCwd)}${sep}${executableName}`;
    if (isExecutableFile(candidate)) return candidate;
  }
  return undefined;
}

function resolveWindowsFromSearchPath(
  searchPath: string | undefined,
  command: string,
  architecture: NodeJS.Architecture,
  originalCwd: string,
): string | undefined {
  const name = command.toLowerCase().endsWith(".exe")
    ? command
    : command + ".exe";
  const searchPackages = name.toLowerCase() === "codex.exe";
  for (const directory of searchPath?.split(delimiter) ?? []) {
    const absoluteDirectory = resolve(originalCwd, directory);
    const directBinary = join(absoluteDirectory, name);
    if (windowsBinaryMetadata(directBinary)) return directBinary;
    if (!searchPackages) continue;

    const packageRoot = join(
      absoluteDirectory,
      "node_modules",
      "@openai",
      "codex",
    );
    const nativeBinary = resolveWindowsPackageBinary(packageRoot, architecture);
    if (nativeBinary) return nativeBinary;
  }
  return undefined;
}

function isWindowsAppsPath(candidate: string): boolean {
  return /(?:^|[\\/])windowsapps(?:[\\/]|$)/iu.test(candidate);
}

function windowsBinaryMetadata(candidate: string) {
  if (isWindowsAppsPath(candidate)) return;
  try {
    const file = statSync(candidate);
    if (file.isFile() && file.size > 0) return file;
  } catch {
    // An absent or inaccessible candidate leaves the search open.
  }
}

function resolveWindowsCachedBinary(
  localAppData: string | undefined,
): string | undefined {
  const root = localAppData?.trim();
  if (!root) return undefined;

  const cacheRoot = join(root, "OpenAI", "Codex", "bin");
  let selected: { path: string; modifiedAt: number } | undefined;
  try {
    for (const entry of readdirSync(cacheRoot, { withFileTypes: true })) {
      if (!entry.isDirectory() || !/^[a-f0-9]{8,128}$/iu.test(entry.name))
        continue;
      const candidate = join(cacheRoot, entry.name, "codex.exe");
      const metadata = windowsBinaryMetadata(candidate);
      if (!metadata) continue;
      if (
        !selected ||
        metadata.mtimeMs > selected.modifiedAt ||
        (metadata.mtimeMs === selected.modifiedAt && candidate > selected.path)
      ) {
        selected = { path: candidate, modifiedAt: metadata.mtimeMs };
      }
    }
  } catch {
    return undefined;
  }
  return selected?.path;
}

function absoluteCodexPath(
  value: string,
  platform: NodeJS.Platform,
  originalCwd: string,
): string {
  if (platform === "win32" && isNativeWindowsRootRelativePath(value)) {
    // A rooted Windows path still depends on the original drive.
    return win32.resolve(originalCwd, value);
  }
  if (isAbsolute(value) || (platform === "win32" && win32.isAbsolute(value))) {
    return value;
  }
  return platform === "win32"
    ? resolve(originalCwd, value)
    : `${originalCwd}${sep}${value}`;
}

function isNativeWindowsRootRelativePath(value: string): boolean {
  if (process.platform !== "win32") return false;
  const root = win32.parse(value).root;
  return root === "\\" || root === "/";
}

function resolveWindowsPackageBinary(
  packageRoot: string,
  architecture: NodeJS.Architecture,
): string | undefined {
  const packageJson = join(packageRoot, "package.json");
  if (!existsSync(packageJson)) return undefined;

  const targetTriple =
    architecture === "arm64"
      ? "aarch64-pc-windows-msvc"
      : architecture === "x64"
        ? "x86_64-pc-windows-msvc"
        : undefined;
  if (!targetTriple) return undefined;

  try {
    const platformPackageJson = createRequire(packageJson).resolve(
      `@openai/codex-win32-${architecture}/package.json`,
    );
    const nativeBinary = join(
      dirname(platformPackageJson),
      "vendor",
      targetTriple,
      "bin",
      "codex.exe",
    );
    return windowsBinaryMetadata(nativeBinary) ? nativeBinary : undefined;
  } catch {
    return undefined;
  }
}
