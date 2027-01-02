import { z } from "zod";
import {
  configuredExecutableValue,
  isExplicitPathWithTrailingWhitespace,
  executablePathForSpawn,
  isExecutableFile,
} from "./executable-path.js";
import { retryWindowsRename as retryWindowsDirectoryOperation } from "./retry-windows-rename.js";
export { executablePathForSpawn } from "./executable-path.js";
import {
  contractHelper,
  bundledPluginRoot,
  findBundledPluginRoot,
  hasPluginManifest,
} from "./bundled-plugin.js";
export {
  bundledPluginCandidates,
  bundledPluginRoot,
} from "./bundled-plugin.js";
import {
  definedEnvironment,
  localToolEnvironment,
  resolveBundledCodexExecutable,
} from "./codex-sdk-environment.js";
import {
  abortable,
  gitProtectionRoots,
  nullIfMissingFile,
  nullIfMissingPath,
  pathAncestors,
  resolveTargetPath,
} from "./targets.js";
import type { AbsolutePath } from "./config-path.js";
import { isNonEmptyString, notify } from "./value.js";
import {
  spawn,
  type ChildProcessWithoutNullStreams,
  type SpawnOptionsWithoutStdio,
} from "node:child_process";
import { isUtf8 } from "node:buffer";
import { readPathUtf8 } from "./utf8.js";
import { createHash, randomUUID, type Hash } from "node:crypto";
import { shortArchivePrefix } from "./scan-archive-path.js";
import {
  chmodSync,
  close as closeCallback,
  constants,
  createWriteStream,
  fstat as fstatCallback,
  open as openCallback,
  read as readCallback,
  type BigIntStats,
  type Stats,
} from "node:fs";
import {
  access,
  chmod,
  cp,
  copyFile,
  link,
  lstat,
  mkdir,
  mkdtemp,
  open,
  readFile,
  readdir,
  readlink,
  realpath,
  rename,
  rm,
  rmdir,
  stat,
  symlink,
  utimes,
  writeFile,
} from "node:fs/promises";
import { homedir, tmpdir } from "node:os";
import { privateLaunchRoot } from "./launch-profile-files.js";
import { openSqliteDatabase, sqliteBusy } from "./sqlite.js";
import {
  unsupportedWorkbenchResponse,
  workbenchArgs,
} from "./workbench-arguments.js";
import {
  basename,
  dirname,
  extname,
  isAbsolute,
  join,
  relative,
  resolve,
  sep,
  win32,
} from "node:path";
import { promisify } from "node:util";
import { createInterface } from "node:readline";
import type { Duplex } from "node:stream";
import { pipeline } from "node:stream/promises";
import { crc32 } from "node:zlib";
import { setTimeout as delay } from "node:timers/promises";
import { fromFdPromise, type ZipFile } from "yauzl";
import { parse, type TomlTable } from "smol-toml";
import {
  CodexSecurityError,
  InvalidTargetError,
  OutputDirectoryError,
  OutputDirectoryNotEmptyError,
  ConfigurationError,
  OutputInsideProtectedRootError,
  PluginBootstrapError,
  LocalPluginBootstrapError,
  PluginPythonUnavailableError,
  type ProtectedScanPathKind,
  SandboxUnavailableError,
  errorMessage,
  throwIfAborted,
} from "./errors.js";
import {
  writeCodexConfig,
  writePrivateConfig,
  parseCodexSettings,
  type NativeCodexConfig,
  type JsonObject,
} from "./config.js";
import type { RestorationIdentity } from "./contract-helpers.js";
import { asRecord, isArray, isRecord, nodeErrorCode } from "./record.js";
import {
  campaignExecutable,
  inspectTrustedExecutable,
  isWithin,
  resolveTrustedExecutable,
  type InspectedExecutable,
} from "./trusted-executable.js";
import {
  isWindowsUnsafePathComponent,
  windowsUnsafePathComponent,
} from "./windows-path.js";

export type StartCodex = (
  command: string,
  args: readonly string[],
  options: SpawnOptionsWithoutStdio & { stdio: ["pipe", "pipe", "pipe"] },
) => ChildProcessWithoutNullStreams;

export const MARKETPLACE_NAME = "codex-security-sdk";
export const PLUGIN_NAME = "codex-security";
const MARKETPLACE_MANIFEST = `${JSON.stringify(
  {
    name: MARKETPLACE_NAME,
    interface: { displayName: "Codex Security SDK" },
    plugins: [
      {
        name: PLUGIN_NAME,
        source: { source: "local", path: `./plugins/${PLUGIN_NAME}` },
        policy: { installation: "AVAILABLE", authentication: "ON_INSTALL" },
        category: "Security",
      },
    ],
  },
  null,
  2,
)}\n`;

const MAX_ZIP_ENTRIES = 4_096;
const MAX_ZIP_CENTRAL_DIRECTORY = 16 * 1024 * 1024;
export const MAX_ZIP_ENTRY_SIZE = 128 * 1024 * 1024;
export const MAX_ZIP_EXPANDED_SIZE = 512 * 1024 * 1024;
const MODEL_UNSAFE_PATH = /[\u0000-\u001f\u007f-\u009f\u2028\u2029]/u;
const CREDENTIAL_LOCK_NAME = ".codex-security-scan.lock";
const CREDENTIAL_LOCK_DATABASE = ".codex-security-scan.sqlite3";
const CREDENTIAL_LOGOUT_MARKER = ".codex-security-logged-out";
const KEYRING_LOGIN = ".codex-security-keyring-login";
const SHARED_LOGIN_COPY = ".codex-security-shared-login.json";
const CREDENTIAL_LOCK_HEARTBEAT_MILLISECONDS = 5_000;
const CREDENTIAL_LOCK_POLL_MILLISECONDS = 25;
const INCOMPLETE_CREDENTIAL_LOCK_MILLISECONDS = 30_000;
const MAX_PROCESS_ID = 2_147_483_647;
const SANDBOX_PROBE_TIMEOUT_MILLISECONDS = 10_000;

export interface PluginInstall {
  pluginRoot: string;
  marketplaceRoot: string;
  installedRoot: string;
  marketplaceName: typeof MARKETPLACE_NAME;
  name: typeof PLUGIN_NAME;
  version: string;
}

export interface CodexCommand {
  command: string;
  args?: readonly string[];
}

interface CodexCommandResult {
  success: boolean;
  exitCode: number | null;
  stdout: string;
  stderr: string;
}

export type ProcessEnvironment = Record<string, string | undefined>;

/** @deprecated Only used by the legacy resolvePluginPython helper. */
export interface PluginPythonOptions {
  configuredPath?: string;
  environment?: ProcessEnvironment;
  /** @deprecated Ignored. No managed runtime is searched. */
  homeDirectory?: string;
  /** @deprecated Ignored. No managed runtime is searched. */
  managedRuntimeRoots?: readonly string[];
  protectedRoot?: string | readonly string[];
  /** @internal Additional roots excluded only from ambient interpreter discovery. */
  discoveryProtectedRoots?: readonly string[];
  /** @internal Ambient PATH lookup requires a known boundary for saved Git targets. */
  allowPathLookup?: boolean;
  currentDirectory?: string;
  signal?: AbortSignal;
}

export interface WorkbenchCommandOptions {
  instructionRoot?: string;
  /** @internal Claim the bulk checkout when registration can first reach the helper. */
  onRegistrationStart?: () => void;
  /** @internal Recheck the selected checkout while SQLite still holds the import transaction. */
  verifyImport?: () => Promise<void>;
  pluginRoot: string;
  environment: ProcessEnvironment;
  stateDirectory?: string;
  protectedRoot?: string | readonly string[];
  allowPathLookup?: boolean;
  currentDirectory?: string;
  signal?: AbortSignal;
  failureMessage?: string;
}

export interface ScanArtifactRestorer {
  restore(relativePath: string, contents: Uint8Array): Promise<void>;
}

function environmentValue(
  environment: ProcessEnvironment,
  requested: string,
  preserveWhitespace = false,
): string | undefined {
  const exact = environment[requested];
  const value = exact?.trim()
    ? exact
    : Object.entries(environment).find(
        ([name, value]) => name.toUpperCase() === requested && value?.trim(),
      )?.[1];
  return preserveWhitespace ? value : value?.trim();
}

export function codexSecurityStateDirectory(
  environment: ProcessEnvironment = process.env,
): string {
  const configured = environmentValue(
    environment,
    "CODEX_SECURITY_STATE_DIR",
    process.platform !== "win32",
  );
  const path =
    configured !== undefined
      ? resolve(expandHome(configured, environment))
      : resolve(
          expandHome(
            environmentValue(environment, "CODEX_HOME", true) ??
              join(homedir(), ".codex"),
            environment,
          ),
          "state",
          "plugins",
          "codex-security",
        );
  requireModelSafeOutputDir(path);
  return path;
}

export function codexSecurityCredentialHome(
  environment: ProcessEnvironment = process.env,
): string {
  return join(codexSecurityStateDirectory(environment), "codex-home");
}

export async function prepareCodexSecurityCredentialHome(
  environment: ProcessEnvironment = process.env,
  validateLocation?: (path: string) => void,
): Promise<string> {
  const path = codexSecurityCredentialHome(environment);
  try {
    try {
      await mkdir(path, { recursive: true, mode: 0o700 });
    } catch (error) {
      if (nodeErrorCode(error) === "EEXIST") {
        if ((await lstat(path).catch(() => null))?.isDirectory() === false) {
          throw new OutputDirectoryError(
            `Codex Security credential home is not a directory: ${path}`,
            { cause: error },
          );
        }
      }
      throw error;
    }
    if ((process.umask() & 0o700) !== 0) await chmod(path, 0o700);
    const metadata = await lstat(path, { bigint: true });
    if (!metadata.isDirectory()) {
      throw new OutputDirectoryError(
        `Codex Security credential home is not a directory: ${path}`,
      );
    }
    const canonical = await realOutputPath(path);
    requireModelSafeOutputDir(canonical);
    validateLocation?.(canonical);
    await requireSecureCredentialHome(canonical, {
      metadata,
    });
    return canonical;
  } catch (error) {
    if (error instanceof OutputDirectoryError) throw error;
    const code = nodeErrorCode(error);
    const recovery =
      code === "EACCES" || code === "EPERM" || code === "EROFS"
        ? "\nCheck permissions or set CODEX_SECURITY_STATE_DIR to a private, writable directory outside the repository."
        : "";
    throw new OutputDirectoryError(
      `Unable to prepare the Codex Security credential home: ${path}\n${errorMessage(error)}${recovery}`,
      { cause: error },
    );
  }
}

/** Check the selected home and preserve its identity during lock operations. */
export async function requireSecureCredentialHome(
  path: string,
  options: {
    metadata?: BigIntStats;
    expected?: BigIntStats;
  } = {},
): Promise<BigIntStats> {
  let metadata = options.metadata;
  if (metadata === undefined) {
    try {
      metadata = await lstat(path, { bigint: true });
    } catch (error) {
      throw new OutputDirectoryError(
        `Unable to inspect the Codex Security credential home: ${path}`,
        { cause: error },
      );
    }
  }
  if (!metadata.isDirectory() || metadata.isSymbolicLink()) {
    throw new OutputDirectoryError(
      `Codex Security credential home is not a directory: ${path}`,
    );
  }
  const canonical = await realOutputPath(path);
  requireModelSafeOutputDir(canonical);
  const canonicalMetadata = await lstat(canonical, { bigint: true });
  if (!sameInode(canonicalMetadata, metadata)) {
    throw new OutputDirectoryError(
      `Codex Security credential home was replaced: ${canonical}`,
    );
  }
  metadata = canonicalMetadata;
  if (!metadata.isDirectory()) {
    throw new OutputDirectoryError(
      `Codex Security credential home is not a directory: ${path}`,
    );
  }
  if (options.expected && !sameInode(metadata, options.expected)) {
    throw new OutputDirectoryError(
      `Codex Security credential home was replaced: ${canonical}`,
    );
  }
  requirePrivateOutputDirectory(
    { mode: Number(metadata.mode), uid: Number(metadata.uid) },
    canonical,
  );
  await requireSecureOutputAncestry(canonical);
  return metadata;
}

export async function preparePolicyOutputDirectory(
  path: string,
): Promise<void> {
  requireOutputDirectoryOwnership(await lstat(path), path);
}

export async function acquireScanExecutionLock(
  stateDirectory: string,
  scanDirectory: string,
): Promise<() => void> {
  const directory = join(stateDirectory, "scan-locks");
  await mkdir(directory, { recursive: true, mode: 0o700 });
  requirePrivateOutputDirectory(await stat(directory), directory);
  const identity = createHash("sha256").update(scanDirectory).digest("hex");
  return acquireSqliteExecutionLock(
    join(directory, `${identity}.sqlite3`),
    "This scan is already running in another CLI or SDK call.",
  );
}

export async function acquireSqliteExecutionLock(
  path: string,
  busyMessage: string,
): Promise<() => void> {
  const database = openSqliteDatabase(path);
  try {
    if (process.platform !== "win32") await chmod(path, 0o600);
    database.exec("PRAGMA busy_timeout = 0");
    // The lock stores no data. Avoid leaving a journal after a crash.
    database.exec("PRAGMA journal_mode = MEMORY");
    database.exec("BEGIN EXCLUSIVE");
  } catch (error) {
    database.close();
    if (sqliteBusy(error)) throw new CodexSecurityError(busyMessage);
    throw error;
  }
  return () => database.close();
}

export async function withCredentialHomeLock<T>(
  codexHome: string,
  operation: () => Promise<T>,
  signal?: AbortSignal,
): Promise<T> {
  const release = await acquireCodexSecurityCredentialHomeLock(
    codexHome,
    signal,
  );
  try {
    return await operation();
  } finally {
    await release();
  }
}

export async function acquireCodexSecurityCredentialHomeLock(
  codexHome: string,
  signal?: AbortSignal,
): Promise<() => Promise<void>> {
  throwIfAborted(signal);
  const homeMetadata = await requireSecureCredentialHome(codexHome);
  const checkHome = () =>
    requireSecureCredentialHome(codexHome, { expected: homeMetadata });
  const poll = () =>
    delay(CREDENTIAL_LOCK_POLL_MILLISECONDS, undefined, {
      signal,
    });
  const lock = join(codexHome, CREDENTIAL_LOCK_NAME);
  const ownerPath = join(lock, "owner.json");
  const token = randomUUID();
  const databasePath = join(codexHome, CREDENTIAL_LOCK_DATABASE);
  const existingDatabaseMetadata =
    await lstat(databasePath).catch(nullIfMissingFile);
  if (existingDatabaseMetadata !== null) {
    requireCredentialLockDatabaseFile(existingDatabaseMetadata, databasePath);
  }
  // Let SQLite create a missing guard so no separate descriptor can close after
  // another connection acquires its process-owned POSIX lock. Keep the guard
  // across releases so every contender locks the same inode.
  const database = openSqliteDatabase(databasePath);

  try {
    // SQLite creates new databases with the process umask. Tighten or repair
    // the guard synchronously before yielding so concurrent first-time callers
    // cannot reject its transient mode. The credential home is already private,
    // and the pre-open check above rejects linked existing files.
    if (process.platform !== "win32") chmodSync(databasePath, 0o600);
    const databaseMetadata = await lstat(databasePath);
    requireCredentialLockDatabaseFile(databaseMetadata, databasePath);
    if (
      existingDatabaseMetadata !== null &&
      !sameInode(databaseMetadata, existingDatabaseMetadata)
    ) {
      throw new OutputDirectoryError(
        `Codex Security credential-home lock changed while opening it: ${databasePath}`,
      );
    }
    requirePrivateCredentialFile(databaseMetadata, databasePath);

    database.exec("PRAGMA busy_timeout = 0");
    while (true) {
      throwIfAborted(signal);
      await checkHome();
      try {
        database.exec("BEGIN EXCLUSIVE");
        break;
      } catch (error) {
        if (!sqliteBusy(error)) throw error;
        await poll();
      }
    }
    if (!sameInode(await lstat(databasePath), databaseMetadata))
      throw new OutputDirectoryError(
        `Codex Security credential-home lock changed while acquiring it: ${databasePath}`,
      );

    // Hold the SQLite transaction while acquiring the directory lease used by older clients.
    while (true) {
      if ((await lstat(lock).catch(nullIfMissingFile)) === null) {
        await checkHome();
        try {
          await mkdir(lock, { mode: 0o700 });
          break;
        } catch (error) {
          if (nodeErrorCode(error) !== "EEXIST") throw error;
        }
      }
      if (!(await recoverStaleCredentialHomeLock(lock))) await poll();
      throwIfAborted(signal);
      await checkHome();
    }

    try {
      await writeFile(
        ownerPath,
        `${JSON.stringify({ pid: process.pid, token, protocol: "sqlite" })}\n`,
        { encoding: "utf8", flag: "wx", mode: 0o600 },
      );
    } catch (error) {
      await rm(lock, { recursive: true, force: true }).catch(() => undefined);
      throw error;
    }

    const heartbeat = setInterval(() => {
      const now = new Date();
      utimes(lock, now, now).catch(() => {});
    }, CREDENTIAL_LOCK_HEARTBEAT_MILLISECONDS);
    heartbeat.unref();

    let released = false;
    return async () => {
      if (released) return;
      released = true;
      try {
        await checkHome();
        const owner: unknown = JSON.parse(await readFile(ownerPath, "utf8"));
        if (!isRecord(owner) || owner["token"] !== token) {
          throw new PluginBootstrapError(
            "The Codex Security credential-home lock is no longer owned by this scan.",
          );
        }
        await rm(lock, { recursive: true, force: true });
      } finally {
        clearInterval(heartbeat);
        database.close();
      }
    };
  } catch (error) {
    database.close();
    throw error;
  }
}

function requireCredentialLockDatabaseFile(
  metadata: Stats,
  path: string,
): void {
  if (!metadata.isFile() || metadata.nlink !== 1) {
    throw new OutputDirectoryError(
      `Codex Security credential-home lock must be a regular file, not a symlink or hard link: ${path}`,
    );
  }
}

async function recoverStaleCredentialHomeLock(lock: string): Promise<boolean> {
  const metadata = await lstat(lock).catch(nullIfMissingFile);
  if (metadata === null) return true;
  if (!metadata.isDirectory()) {
    throw new OutputDirectoryError(
      `Codex Security credential-home lock is not a directory: ${lock}`,
    );
  }

  let owner: unknown;
  try {
    owner = JSON.parse(await readFile(join(lock, "owner.json"), "utf8"));
  } catch (error) {
    if (nodeErrorCode(error) !== "ENOENT" && !(error instanceof SyntaxError)) {
      throw error;
    }
  }

  // We hold the SQLite transaction, so a record from that protocol is orphaned.
  // Older clients only record a PID: a live one must be respected at any age.
  if (!isRecord(owner) || owner["protocol"] !== "sqlite") {
    // Only positive signed-32-bit PIDs identify an owner. Other values can name
    // process groups or fail argument validation, so use the stale-age check.
    const ownerPid = isRecord(owner) ? owner["pid"] : undefined;
    if (
      typeof ownerPid === "number" &&
      Number.isInteger(ownerPid) &&
      ownerPid > 0 &&
      ownerPid <= MAX_PROCESS_ID
    ) {
      try {
        process.kill(ownerPid, 0);
        return false;
      } catch (error) {
        if (nodeErrorCode(error) === "EPERM") return false;
        if (nodeErrorCode(error) !== "ESRCH") throw error;
      }
    } else if (
      Date.now() - metadata.mtimeMs <
      INCOMPLETE_CREDENTIAL_LOCK_MILLISECONDS
    ) {
      return false;
    }
  }

  const quarantine = `${lock}.stale-${randomUUID()}`;
  try {
    await rename(lock, quarantine);
  } catch (error) {
    if (nodeErrorCode(error) === "ENOENT") return true;
    throw error;
  }
  await rm(quarantine, { recursive: true, force: true });
  return true;
}

/** @internal */
export function sameInode(
  left: Stats | BigIntStats,
  right: Stats | BigIntStats,
): boolean {
  return left.dev === right.dev && left.ino === right.ino;
}

/** Distinguish two hard links from two paths to the same directory entry. */
async function hasSeparateAmbientLink(
  localPath: string,
  ambientHome: string,
): Promise<boolean> {
  try {
    const local = await lstat(localPath, { bigint: true });
    if (!local.isFile() || local.nlink < 2n || local.ino === 0n) return false;
    const ambient = await lstat(join(ambientHome, "auth.json"), {
      bigint: true,
    });
    if (!ambient.isFile() || !sameInode(local, ambient)) return false;
    const [localDir, ambientDir] = await Promise.all([
      stat(dirname(localPath), { bigint: true }),
      stat(ambientHome, { bigint: true }),
    ]);
    return (
      localDir.ino !== 0n &&
      ambientDir.ino !== 0n &&
      !sameInode(localDir, ambientDir)
    );
  } catch {
    // Without a verified second link, leave logout to the configured native store.
    return false;
  }
}

/** Read a ChatGPT login that Codex can renew. API keys have no refresh token. */
async function readRenewableLogin(path: string) {
  try {
    if (!(await stat(path)).isFile()) return undefined;
    const contents = await readFile(path, "utf8");
    const login = asRecord(JSON.parse(contents));
    const tokens = asRecord(login?.["tokens"]);
    const token = tokens?.["refresh_token"];
    if (!isNonEmptyString(token)) return undefined;
    return {
      contents,
      token,
      account: tokens?.["account_id"],
      refreshed: Date.parse(String(login?.["last_refresh"])) || 0,
      subject: loginSubject(tokens?.["id_token"]),
    };
  } catch {
    return undefined;
  }
}

// A workspace ID alone does not distinguish the people signed in to it.
function loginSubject(idToken: unknown): string | undefined {
  if (typeof idToken !== "string") return undefined;
  try {
    const payload = idToken.split(".")[1] ?? "";
    const claims = JSON.parse(
      Buffer.from(payload, "base64url").toString("utf8"),
    );
    const subject = asRecord(claims)?.["sub"];
    return isNonEmptyString(subject) ? subject : undefined;
  } catch {
    return undefined;
  }
}

// Only migrate exact copies. Revocation affects every copy of the refresh token.
async function matchingLogin(
  first: string,
  second: string,
  match: "contents" | "token",
) {
  if (!(await lstat(first).catch(nullIfMissingFile))?.isFile()) return;
  const login = await readRenewableLogin(first);
  if (
    login &&
    login[match] === (await readRenewableLogin(second))?.[match] &&
    (await realCredentialPath(first)) !== (await realCredentialPath(second))
  )
    return login;
}

/** Return the verified path Codex can replace when renewing a login. */
async function renewableTarget(path: string, links = 1) {
  try {
    const file = await realCredentialPath(path);
    const [metadata, directory] = await Promise.all([
      stat(file),
      stat(dirname(file)),
      access(dirname(file), constants.W_OK),
    ]);
    requirePrivateCredentialFile(metadata, file);
    // Native Codex cannot replace a read-only file, hard link or mounted file.
    if (
      metadata.mode & 0o200 &&
      metadata.nlink <= links &&
      metadata.dev === directory.dev
    )
      return file;
  } catch {
    return undefined;
  }
}

/** @internal Is the login in this home a link made by shareAmbientLogin? */
export async function hasSharedLogin(home: string, file?: Stats | null) {
  if (file === undefined)
    file = await lstat(join(home, "auth.json")).catch(nullIfMissingFile);
  if (!file?.isSymbolicLink()) return false;
  const copy = await lstat(join(home, SHARED_LOGIN_COPY)).catch(
    nullIfMissingFile,
  );
  return copy?.isFile() === true;
}

/** Include linked credentials and files that may not inherit directory permissions. */
export async function credentialDenials(
  homes: readonly string[],
  roots: readonly string[],
  profile?: unknown,
) {
  const paths = [...roots];
  for (const home of homes) {
    for (const target of await credentialFilePaths(home, profile)) {
      // A second mask inside a denied directory fails on Linux. Windows
      // files moved into the home can retain their original permissions.
      const covered =
        process.platform === "win32"
          ? paths.includes(target)
          : paths.some((path) => isWithin(path, target));
      if (!covered) paths.push(target);
    }
  }
  return paths;
}

/** A scoped "." keeps native permission paths literal, including glob characters. */
export function literalPathRules(
  paths: readonly string[],
  access: "read" | "deny",
) {
  return Object.fromEntries(paths.map((path) => [path, { ".": access }]));
}

export const WINDOWS_DENIALS = "windows-denials";

/** Elevated ACL refreshes reconcile the entire sandbox group. Each client,
 * worker and reviewer must retain the other active clients' protected paths. */
export function credentialPathRules(paths: readonly string[]): JsonObject {
  const rules: JsonObject = literalPathRules(paths, "deny");
  if (process.platform === "win32" && paths.length) {
    const root = privateLaunchRoot().replace(/[*?[\]{}]/gu, "[$&]");
    rules[join(root, WINDOWS_DENIALS, "*", "*")] = "deny";
  }
  return rules;
}

/** Signing out of this login would also sign Codex out. */
async function sharesAmbientLogin(
  home: string,
  ambientHome: string,
): Promise<boolean> {
  const login = join(home, "auth.json");
  return (
    (await refreshSharedLogin(home)) ||
    (await hasSeparateAmbientLink(login, ambientHome)) ||
    Boolean(await matchingLogin(login, join(ambientHome, "auth.json"), "token"))
  );
}

/** Go back to a separate login, using the last copy of the shared one. */
function separateSharedLogin(home: string) {
  return rename(join(home, SHARED_LOGIN_COPY), join(home, "auth.json"));
}

/**
 * @internal Call under the credential-home lock.
 * A refresh token works once, so a copied ChatGPT login fails in one client after the
 * other renews it. While both homes hold the same login, link to the Codex file instead.
 * Native Codex saves and locks the file behind the link.
 */
export async function shareAmbientLogin(
  ambientHome: string,
  home: string,
): Promise<void> {
  // Keyring renewal removes the file. Detach instead of losing the last login.
  const ambientUsesFile = () =>
    credentialHomeUsesFileStorage(ambientHome).catch(() => false);
  if (await refreshSharedLogin(home)) {
    if (!(await ambientUsesFile())) await separateSharedLogin(home);
    return;
  }
  const login = join(home, "auth.json");
  const source = join(ambientHome, "auth.json");
  const saved = await matchingLogin(login, source, "contents");
  if (!saved || !(await ambientUsesFile())) return;
  if (!(await credentialHomeUsesFileStorage(home))) return;
  const linked = await hasSeparateAmbientLink(login, ambientHome);
  const target = await renewableTarget(source, linked ? 2 : 1);
  if (!target) return;

  const temporary = join(home, `.auth-${randomUUID()}.tmp`);
  // A relative link still works when a container mounts the Codex home elsewhere.
  try {
    await symlink(relative(await realCredentialPath(home), target), temporary);
  } catch (error) {
    // Windows needs extra rights to create a link. Keep the copy there.
    if (["EPERM", "ENOTSUP", "EOPNOTSUPP"].includes(nodeErrorCode(error) ?? ""))
      return;
    throw error;
  }
  try {
    await writePrivateConfig(join(home, SHARED_LOGIN_COPY), saved.contents);
    const config = await credentialHomeConfig(home);
    if (config["cli_auth_credentials_store"] === "auto") {
      config["cli_auth_credentials_store"] = "file";
      await writeCredentialHomeConfig(home, config);
    }
    await rename(temporary, login);
  } finally {
    await rm(temporary, { force: true });
  }
}

/**
 * @internal Call under the credential-home lock.
 * Copy the newest shared login. Go back to that copy when the Codex file is gone, belongs
 * to another account, holds an older login or cannot be replaced.
 */
export async function refreshSharedLogin(home: string): Promise<boolean> {
  if (!(await hasSharedLogin(home))) return false;
  const login = join(home, "auth.json");
  const copy = join(home, SHARED_LOGIN_COPY);
  const [shared, last] = await Promise.all(
    [login, copy].map(readRenewableLogin),
  );
  if (
    shared === undefined ||
    last === undefined ||
    shared.account !== last.account ||
    shared.subject !== last.subject ||
    (shared.token !== last.token && shared.subject === undefined) ||
    shared.refreshed < last.refreshed ||
    !(await renewableTarget(login))
  ) {
    await separateSharedLogin(home);
    return false;
  }
  if (shared.contents !== last.contents)
    await writePrivateConfig(copy, shared.contents);
  return true;
}

/** @internal Reconcile a shared login before native reads or after renewal. */
export async function refreshChangedLogin(
  home: string,
  signal?: AbortSignal,
): Promise<void> {
  if (await hasSharedLogin(home))
    await withCredentialHomeLock(home, () => refreshSharedLogin(home), signal);
}

/** @internal Call under the credential-home lock. Native login revokes the login it replaces. */
export async function releaseSharedLogin(
  home: string,
  ambientHome: string,
): Promise<void> {
  if (await sharesAmbientLogin(home, ambientHome))
    await rm(join(home, "auth.json"));
  await rm(join(home, SHARED_LOGIN_COPY), { force: true });
}

async function credentialHomeConfig(home: string): Promise<TomlTable> {
  const contents = await readFile(join(home, "config.toml"), "utf8").catch(
    nullIfMissingFile,
  );
  return parseCodexSettings(contents ?? "");
}

/** Native Codex defaults to file storage when the managed home has no setting. */
async function credentialStore(home: string): Promise<unknown> {
  return (
    (await credentialHomeConfig(home))["cli_auth_credentials_store"] ?? "file"
  );
}

async function hasCredentialFile(home: string): Promise<boolean> {
  const file = await lstat(join(home, "auth.json")).catch(nullIfMissingFile);
  return file?.isFile() || hasSharedLogin(home, file);
}

function savedKeyringHistory(home: string) {
  return readFile(join(home, KEYRING_LOGIN), "utf8").catch(nullIfMissingFile);
}

function canUseKeyring(store: unknown): boolean {
  return store === "auto" || store === "keyring";
}

function keyringHistory(
  saved: string | null,
  store: unknown,
  hasFile: boolean,
) {
  if (saved === "keyring" || saved === "pending") return "keyring";
  // On upgrade, a prior keyring login may exist. Auto can also move a file
  // credential into the keyring on refresh, removing auth.json.
  if (
    (saved === null && canUseKeyring(store)) ||
    (saved === "file" && store === "auto" && !hasFile)
  )
    return "keyring";
  return hasFile ? "file" : "none";
}

async function rememberStoredFile(home: string) {
  if ((await savedKeyringHistory(home)) === "none") {
    await writePrivateConfig(join(home, KEYRING_LOGIN), "file");
  }
}

/** Arm logout before a native login can persist a keyring grant and be interrupted. */
export async function beginCredentialLogin(home: string): Promise<void> {
  const store = await credentialStore(home);
  if (!canUseKeyring(store)) return;
  const marker = join(home, KEYRING_LOGIN);
  const saved = await savedKeyringHistory(home);
  const present = await hasCredentialFile(home);
  const previous = keyringHistory(saved, store, present);
  // Only this login's successful file fallback can discharge a new pending marker.
  const next = previous === "keyring" ? "keyring" : "pending";
  if (next !== saved) await writePrivateConfig(marker, next);
}

/** Is the managed file the active login, or a known-empty file destination for an ambient import? */
export async function credentialHomeUsesFileStorage(
  home: string,
  options: { allowAmbientImport?: boolean } = {},
): Promise<boolean> {
  const store = await credentialStore(home);
  if (store !== "auto") return store === "file";
  const saved = await savedKeyringHistory(home);
  const hasFile = await hasCredentialFile(home);
  return hasFile
    ? saved === "file"
    : options.allowAmbientImport === true && saved === "none";
}

/** Preserve credential provenance before a scan or sign-in replaces the shared config. */
export async function writeCredentialHomeConfig(
  home: string,
  config: NativeCodexConfig,
): Promise<void> {
  const old = await credentialStore(home);
  const next = config["cli_auth_credentials_store"];
  // A keyring save would remove the link and leave a spent token in the Codex home.
  if (canUseKeyring(next) && (await refreshSharedLogin(home)))
    await separateSharedLogin(home);
  if (canUseKeyring(old) || canUseKeyring(next)) {
    const marker = join(home, KEYRING_LOGIN);
    const saved = await savedKeyringHistory(home);
    const hasFile = await hasCredentialFile(home);
    const observed = keyringHistory(saved, old, hasFile);
    if (observed !== saved) await writePrivateConfig(marker, observed);
  }
  await writeCodexConfig(join(home, "config.toml"), config);
}

/** Run under the credential-home lock so status cannot reimport the sign-in during logout. */
export async function logoutCredentialHome<T extends number | void>(
  home: string,
  ambientHome: string,
  nativeLogout: (store?: string) => Promise<T>,
  onLoggedOut?: (shared: boolean) => void,
): Promise<T> {
  const shared = await sharesAmbientLogin(home, ambientHome);
  let recorded = false;
  const recordLogout = async () => {
    if (recorded) return;
    await setCodexSecurityCredentialLogout(home, true);
    if (shared) await rm(join(home, "auth.json"));
    await rm(join(home, SHARED_LOGIN_COPY), { force: true });
    onLoggedOut?.(shared);
    recorded = true;
  };

  // Detach before native logout can revoke a shared token, even if native cleanup fails.
  if (shared) await recordLogout();
  const marker = join(home, KEYRING_LOGIN);
  const previous = await savedKeyringHistory(home);
  const active = await credentialStore(home);
  const hasFile = await hasCredentialFile(home);
  const keyring =
    keyringHistory(previous, active, hasFile || shared) === "keyring";
  if (keyring && hasFile) {
    // Native keyring logout also unlinks the file, but only revokes the token it loads.
    const status = await nativeLogout(active === "file" ? undefined : "file");
    if (status !== undefined && status !== 0) return status;
    // A retry must not re-import ambient credentials after the file was revoked.
    await recordLogout();
  }
  let override: string | undefined;
  if (keyring && !canUseKeyring(active)) override = "keyring";
  else if (!keyring && active !== "file" && (hasFile || canUseKeyring(active)))
    override = "file";
  const status = await nativeLogout(override);
  if (status === undefined || status === 0) {
    await recordLogout();
    if (canUseKeyring(active)) await writePrivateConfig(marker, "none");
    else await rm(marker, { force: true });
  }
  return status;
}

export async function setCodexSecurityCredentialLogout(
  codexHome: string,
  loggedOut: boolean,
): Promise<void> {
  await requireSecureCredentialHome(codexHome);
  const marker = join(codexHome, CREDENTIAL_LOGOUT_MARKER);
  if (!loggedOut) {
    // Native auto removes auth.json on keyring success and leaves it on file fallback.
    const store = await credentialStore(codexHome);
    const history = join(codexHome, KEYRING_LOGIN);
    if (
      store === "keyring" ||
      (store === "auto" && !(await hasCredentialFile(codexHome)))
    ) {
      await writePrivateConfig(history, "keyring");
    } else if (
      store === "auto" &&
      (await savedKeyringHistory(codexHome)) === "pending"
    ) {
      await writePrivateConfig(history, "file");
    }
    await rm(marker, { force: true });
    return;
  }

  await writePrivateConfig(marker, "logged out\n");
}

export async function codexSecurityCredentialAllowsAmbientImport(
  codexHome: string,
): Promise<boolean> {
  await requireSecureCredentialHome(codexHome);
  const marker = await lstat(join(codexHome, CREDENTIAL_LOGOUT_MARKER)).catch(
    nullIfMissingFile,
  );
  if (marker === null) return true;
  if (!marker.isFile()) {
    throw new OutputDirectoryError(
      `Codex Security logout marker is not a regular file: ${codexHome}`,
    );
  }
  return false;
}

export async function codexSecurityHasStoredFileCredentials(
  codexHome: string,
): Promise<boolean> {
  await requireSecureCredentialHome(codexHome);
  const path = join(codexHome, "auth.json");
  let metadata = await lstat(path).catch(nullIfMissingFile);
  if (await hasSharedLogin(codexHome, metadata))
    metadata = await stat(path).catch(nullIfMissingFile);
  if (metadata === null) return false;
  if (!metadata.isFile()) {
    throw new OutputDirectoryError(
      `Codex Security stored authentication is not a regular file: ${path}`,
    );
  }
  requirePrivateCredentialFile(metadata, path);
  return true;
}

export function requirePrivateCredentialFile(
  metadata: Pick<Stats, "mode" | "uid">,
  path: string,
  effectiveUid = process.geteuid?.(),
): void {
  if (process.platform === "win32") return;
  if ((metadata.mode & 0o077) !== 0) {
    throw new OutputDirectoryError(
      `Codex Security stored authentication must not be accessible to other users: ${path}`,
    );
  }
  if (effectiveUid !== undefined && metadata.uid !== effectiveUid) {
    throw new OutputDirectoryError(
      `Codex Security stored authentication must be owned by the current user: ${path}`,
    );
  }
}

export async function preserveCredentialHomeSettings(
  codexHome: string,
  config: JsonObject,
): Promise<JsonObject> {
  let existing: TomlTable;
  try {
    existing = await credentialHomeConfig(codexHome);
  } catch (error) {
    throw new PluginBootstrapError(
      "Unable to read the existing Codex Security credential home configuration.",
      { cause: error },
    );
  }

  // Workspace policy follows the login in this home. A scan's endpoint
  // overrides belong to that scan and must stay out of the shared file.
  const workspaceUrl = workspaceRoute(existing);
  if (workspaceUrl !== undefined)
    config = { ...config, chatgpt_base_url: workspaceUrl };

  const { marketplaces, plugins } = existing;
  const marketplace = isRecord(marketplaces)
    ? marketplaces[MARKETPLACE_NAME]
    : undefined;
  const plugin = isRecord(plugins)
    ? plugins[`${PLUGIN_NAME}@${MARKETPLACE_NAME}`]
    : undefined;
  const source = isRecord(marketplace) ? marketplace["source"] : undefined;
  if (
    !isRecord(marketplace) ||
    marketplace["source_type"] !== "local" ||
    typeof source !== "string" ||
    !(await sameFile(source, join(codexHome, "sdk-marketplace"))) ||
    !isRecord(plugin) ||
    plugin["enabled"] !== true
  ) {
    return config;
  }

  return {
    ...config,
    marketplaces: {
      [MARKETPLACE_NAME]: { source_type: "local", source },
    },
    plugins: {
      [`${PLUGIN_NAME}@${MARKETPLACE_NAME}`]: { enabled: true },
    },
  };
}

export function requireOutputOutsideRepository(
  repository: string,
  outputDirectory: string,
  pathKind: ProtectedScanPathKind = "output",
): void {
  if (
    isWithin(repository, outputDirectory) ||
    ((pathKind === "output" || pathKind === "state") &&
      isWithin(outputDirectory, repository))
  ) {
    throw new OutputInsideProtectedRootError(
      outputDirectory,
      repository,
      pathKind,
    );
  }
}

export function requireOutputOutsideRepositories(
  repositories: readonly string[],
  outputDirectory: string,
  pathKind: ProtectedScanPathKind = "output",
): void {
  for (const repository of repositories)
    requireOutputOutsideRepository(repository, outputDirectory, pathKind);
}

/** Check where the scan will create state and default artifacts without creating them. */
export async function checkScanStorage(
  stateDirectory: string,
  defaultOutputRepository?: string,
): Promise<void> {
  try {
    let root = await canonicalConfigPath(stateDirectory);
    await requireWritableDirectoryOrParent(root);
    if (defaultOutputRepository === undefined) return;

    for (const name of ["scans", safePrefix(defaultOutputRepository)]) {
      root = join(root, name);
      const metadata = await lstat(root).catch(nullIfMissingFile);
      if (metadata !== null && !metadata.isDirectory()) {
        throw new OutputDirectoryError(
          `Persistent scan output must use real directories: ${root}`,
        );
      }
    }
    await requireWritableDirectoryOrParent(root);
    // New per-scan directories are created beneath this root.
    await requireSecureOutputAncestry(
      join(root, `codex-security-${randomUUID()}`),
    );
  } catch (error) {
    throw new OutputDirectoryError(
      `Cannot use scan state directory ${stateDirectory}. Check CODEX_SECURITY_STATE_DIR: ${errorMessage(error)}`,
      { cause: error },
    );
  }
}

async function requireWritableDirectoryOrParent(path: string): Promise<void> {
  const metadata = await lstat(path).catch(nullIfMissingFile);
  if (metadata === null) {
    const parent = dirname(path);
    if (parent === path)
      throw new OutputDirectoryError(`Directory does not exist: ${path}`);
    return requireWritableDirectoryOrParent(parent);
  }
  if (!metadata.isDirectory())
    throw new OutputDirectoryError(`Expected a directory: ${path}`);
  await access(path, constants.W_OK | constants.X_OK);
}

export async function preparePersistentOutputRoot(
  stateDirectory: string,
  category: "scans" | "policies" | "validations" | "imports",
  repositoryName: string,
): Promise<string> {
  requireModelSafeOutputDir(stateDirectory);
  await mkdir(stateDirectory, { recursive: true, mode: 0o700 });
  let root = await realpath(stateDirectory);
  for (const directory of [category, safePrefix(repositoryName)]) {
    root = join(root, directory);
    await mkdir(root, { recursive: true, mode: 0o700 });
    if (!(await lstat(root)).isDirectory()) {
      throw new OutputDirectoryError(
        `Persistent ${category === "scans" ? "scan" : category === "policies" ? "policy" : category === "imports" ? "import" : "validation"} output must use real directories: ${root}`,
      );
    }
  }
  return root;
}

// Explicit executables must be outside the protected roots and any checkout.
// PATH discovery must also exclude the caller's own directories.
async function executableExclusions({
  protectedRoot,
  currentDirectory,
  signal,
}: Pick<
  WorkbenchCommandOptions,
  "protectedRoot" | "currentDirectory" | "signal"
>) {
  const cwd = process.cwd();
  const callers = new Set([cwd, currentDirectory ?? cwd]);
  const roots = new Set(
    typeof protectedRoot === "string" ? [protectedRoot] : protectedRoot,
  );
  for (const path of new Set([...callers, ...roots])) {
    for (const checkout of await gitProtectionRoots(path, signal))
      roots.add(checkout);
  }
  return { roots: [...roots], callers };
}

async function workbenchNode(options: WorkbenchCommandOptions) {
  const { environment } = options;
  if (!process.versions["bun"])
    return { executable: process.execPath, environment };
  if (options.allowPathLookup === false)
    throw new Error(
      "Could not establish the saved checkout boundary for Node.js discovery. Run this command with Node.js.",
    );
  const { roots, callers } = await executableExclusions(options);
  for (const path of callers) if (dirname(path) !== path) roots.push(path);
  // A caller can give the workbench helper a restricted PATH
  // containing only Git. Discover Node on the host without forwarding its
  // credentials or changing the helper's tool search path.
  const selected = await inspectTrustedExecutable("node", environment, roots);
  const executable =
    selected.executable ??
    (await resolveTrustedExecutable("node", process.env, roots))?.executable;
  if (!executable)
    throw new Error("Node.js is not available on a trusted PATH.");
  return {
    executable,
    environment:
      environmentValue(environment, "PATH", true) === undefined
        ? environment
        : selected.environment,
  };
}

export async function pluginCapabilities(pluginRoot: string) {
  const source = await readFile(
    join(pluginRoot, ".codex-plugin", "plugin.json"),
    "utf8",
  ).catch(nullIfMissingFile);
  if (source === null) return undefined;
  const manifest: unknown = JSON.parse(source);
  const capabilities = isRecord(manifest)
    ? manifest["codexSecurity"]
    : undefined;
  return isRecord(capabilities) ? capabilities : undefined;
}

/** Check the selected plugin before preparing a scan or retaining an import. */
export async function requireWorkbenchCli(options: WorkbenchCommandOptions) {
  const { pluginRoot, signal } = options;
  signal?.throwIfAborted();
  const version = (await pluginCapabilities(pluginRoot))?.["workbenchCli"];
  const entry = join(pluginRoot, "mcp", "helpers.mjs");
  if ((await stat(entry).catch(nullIfMissingPath))?.isFile()) {
    if (version === 1) return;
    if (version === undefined) {
      // Early Node plugins supported the protocol before the manifest flag.
      // Their help command needs neither a scan payload nor host credentials.
      const node = await workbenchNode(options);
      const result = await runCodexCommand(
        { command: node.executable },
        [entry, "workbench-cli", "--help"],
        { SystemRoot: process.env["SystemRoot"] },
        undefined,
        signal,
      );
      if (result.success && /\bworkbench-cli\b/u.test(result.stdout)) return;
    }
  }
  throw new LocalPluginBootstrapError(
    "The selected plugin must support the Node.js workbench-cli protocol. Update the custom plugin or omit --plugin-path (SDK pluginPath) to use the bundled plugin.",
  );
}

class NonCanonicalManifestError extends Error {}

/** @internal The workbench rejected an unrecorded seal before writing any outputs. */
export function isNonCanonicalManifestError(error: unknown): boolean {
  return (
    error instanceof CodexSecurityError &&
    error.cause instanceof NonCanonicalManifestError
  );
}

export async function runWorkbench(
  options: WorkbenchCommandOptions,
  args: readonly string[],
  input?: string,
): Promise<JsonObject> {
  const { signal, environment } = options;
  signal?.throwIfAborted();
  const requestPages =
    args[0] === "list-global-findings" && args[1] === "--all-pages";
  const bundle = requestPages ? await findBundledPluginRoot() : undefined;
  const streamPages =
    bundle !== undefined && (await sameFile(options.pluginRoot, bundle));
  // Only bundled snapshots support ID filtering. Older plugins receive
  // ordinary pages and the CLI matches the requested IDs as it reads them.
  const identifiers: string[] = [];
  if (requestPages) {
    const filters = [args[0]!];
    for (let i = 2; i < args.length; i++) {
      if (args[i] === "--identifier") identifiers.push(args[++i]!);
      else filters.push(args[i]!);
    }
    args = filters;
  }
  const findings: JsonObject[] = [];
  let lastPage: JsonObject | undefined;
  function readPage(line: string) {
    const page: JsonObject = JSON.parse(line);
    if (
      !Array.isArray(page["findings"]) ||
      page["offset"] !== findings.length ||
      (lastPage && lastPage["nextOffset"] !== page["offset"])
    ) {
      throw new Error("Invalid workbench finding page.");
    }
    findings.push(...(page["findings"] as JsonObject[]));
    lastPage = page;
  }
  let stdout: string;
  try {
    const configuredState =
      options.stateDirectory ?? codexSecurityStateDirectory(environment);
    const path = await abortable(
      () =>
        realpath(configuredState, { encoding: "buffer" }).catch(
          nullIfMissingFile,
        ),
      signal,
    );
    let stateDirectory = configuredState;
    if (path && isUtf8(path)) stateDirectory = path.toString();
    else if (path) {
      // SQLite can open the configured Unicode alias. Compare the actual
      // POSIX bytes first, without substituting U+FFFD for invalid sequences.
      const roots = new Set(
        typeof options.protectedRoot === "string"
          ? [options.protectedRoot]
          : options.protectedRoot,
      );
      const index = args.indexOf("--repository");
      const repository = index < 0 ? undefined : args[index + 1];
      if (repository) roots.add(repository);
      // Commands addressed by scan or occurrence ID omit --repository.
      // They can still open and migrate state inside the caller's checkout.
      for (const caller of new Set([
        process.cwd(),
        options.currentDirectory,
        repository,
      ])) {
        if (!caller) continue;
        for (const checkout of await gitProtectionRoots(caller, signal, true))
          roots.add(checkout);
      }
      const state = path.toString("latin1");
      for (const root of roots) {
        const resolved = await realpath(root, { encoding: "buffer" }).catch(
          nullIfMissingFile,
        );
        if (!resolved) continue;
        const checkout = resolved.toString("latin1");
        if (isWithin(checkout, state) || isWithin(state, checkout))
          throw new OutputInsideProtectedRootError(
            configuredState,
            root,
            "state",
          );
      }
    }
    // Keep discovery cancellable even when a checked write must await COMMIT.
    const node = await abortable(() => workbenchNode(options), signal);
    const registrationHandshake =
      signal !== undefined &&
      args[0] === "register-cli-scan" &&
      (process.platform === "win32" ||
        args.length === 1 ||
        (args.includes("--archive-existing") &&
          !args.includes("--archived-scan-dir")));
    let command = args[0];
    const verifyImport =
      command === "store-external-findings" ? options.verifyImport : undefined;
    let request: string;
    if (command === "database-info" && args.length === 1) {
      request = JSON.stringify(stateDirectory);
    } else if (command && args.length === 1 && input !== undefined) {
      // Validate exactly one document, then preserve numeric precision on the wire.
      const payload: unknown = JSON.parse(input);
      if (command === "finding-workflow") {
        const action = asRecord(payload)?.["action"];
        command =
          action === "get-review" || action === "save-review"
            ? "finding-workflow-review"
            : "finding-workflow-state";
      }
      // Omit payload for checked imports so older helpers cannot silently
      // perform an unguarded write if the SDK and bundle are out of sync.
      const field = verifyImport ? "checkedImport" : "payload";
      request = `{"stateDirectory":${JSON.stringify(stateDirectory)},"${field}":${input}}`;
    } else {
      // Keep long arguments, stdin documents and control characters out of argv.
      command = "workbench-cli";
      request = JSON.stringify({
        stateDirectory,
        configuredState,
        args: args.map((value) => value.toWellFormed()),
        input,
        confirmOutput: registrationHandshake,
        streamFindingPages: streamPages || undefined,
        findingIdentifiers:
          streamPages && identifiers.length ? identifiers : undefined,
      });
    }
    signal?.throwIfAborted();
    const child = localToolEnvironment({
      ...node.environment,
      _CODEX_SECURITY_INSTRUCTION_ROOT:
        args[0] === "register-cli-scan"
          ? (options.instructionRoot ?? options.pluginRoot)
          : undefined,
      ...(args[0] === "list-unmatched-scan-pairs"
        ? { CODEX_SECURITY_MATCHING_PLAN_FORMAT: "compact" }
        : {}),
    });
    if (Object.values(child).some((value) => value.includes("\ufffd")))
      (await contractHelper()).preserveProfilePaths(child);
    const result = await runCodexCommand(
      { command: node.executable },
      [
        "--disable-warning=ExperimentalWarning",
        join(options.pluginRoot, "mcp", "helpers.mjs"),
        command,
      ],
      child,
      request,
      signal && args[0] === "register-cli-scan" && options.onRegistrationStart
        ? () => {
            // Campaign tool discovery is asynchronous, even after resolving Node.
            signal.throwIfAborted();
            options.onRegistrationStart?.();
            return signal;
          }
        : signal,
      {
        registrationHandshake,
        verifyImport,
        onStdoutLine: streamPages ? readPage : undefined,
      },
    );
    if (!result.success) {
      const WorkbenchError =
        args[0] === "prepare-scan-completion" && result.exitCode === 75
          ? NonCanonicalManifestError
          : Error;
      throw new WorkbenchError(
        result.stderr.trim() ||
          result.stdout.trim() ||
          `Workbench exited with status ${result.exitCode}.`,
      );
    }
    stdout = result.stdout;
  } catch (error) {
    if (options.signal?.aborted) throw error;
    const detail = processErrorDetail(error);
    const failure =
      options.failureMessage ?? "Could not run the Codex Security workbench";
    throw new CodexSecurityError(`${failure}: ${detail}`, { cause: error });
  }
  let result: unknown;
  try {
    if (streamPages) {
      if (!lastPage || lastPage["nextOffset"] !== null || stdout.trim()) {
        throw new Error("Incomplete workbench finding pages.");
      }
      return {
        findings,
        projectionAvailable: lastPage["projectionAvailable"] === true,
      };
    }
    result = JSON.parse(stdout);
  } catch (error) {
    throw new CodexSecurityError(
      "The Codex Security workbench returned invalid JSON.",
      { cause: error },
    );
  }
  if (!isRecord(result)) {
    throw new CodexSecurityError(
      "The Codex Security workbench returned an invalid response.",
    );
  }
  if (unsupportedWorkbenchResponse(result))
    throw new CodexSecurityError(
      "The Codex Security workbench does not support this operation on the saved state.",
    );
  return result as JsonObject;
}

export function scanRegistrationArgs(
  repository: string,
  scanDir: string,
  options: { archiveExisting?: boolean; parentScanId?: string },
) {
  return workbenchArgs("register-cli-scan", {
    repository,
    scanDir,
    registrationJsonStdin: true,
    archiveExisting: Boolean(options.archiveExisting),
    parentScanId: options.parentScanId,
  });
}

export function registrationIds(
  registration: JsonObject,
  scanDir: string,
  kind: "mock" | "import",
) {
  const { scanId, targetId } = registration;
  if (
    typeof scanId !== "string" ||
    typeof targetId !== "string" ||
    registration["scanDir"] !== scanDir
  ) {
    throw new CodexSecurityError(
      `The workbench returned an invalid ${kind} scan registration.`,
    );
  }
  return { scanId, targetId };
}

export async function resolveScanOutputPath(
  outputDirectory: string,
  validateTraversalLink?: (path: string) => void,
): Promise<string> {
  try {
    const requested = resolveInputPath(outputDirectory);
    // Inspect links before collapsing a missing parent followed by "..".
    if (requested.split(sep).includes(".."))
      await nearestOutputParent(requested);
    const path = await resolveParentTraversal(requested, {
      allowMissing: true,
    });
    requireModelSafeOutputDir(path);
    if (validateTraversalLink && path !== resolve(requested)) {
      await validateDirectoryLinks(requested, validateTraversalLink);
    }
    return path;
  } catch (error) {
    throw outputInspectionError(outputDirectory, error);
  }
}

export async function validateOutputDir(
  outputDirectory?: string,
  archiveExisting = false,
  validateTraversalLink?: (path: string) => void,
): Promise<string | null> {
  if (outputDirectory === undefined) {
    return null;
  }
  try {
    const path = await resolveScanOutputPath(
      outputDirectory,
      validateTraversalLink,
    );
    const metadata = await lstat(path).catch(nullIfMissingPath);
    if (metadata !== null) {
      if (!metadata.isDirectory()) {
        throw new OutputDirectoryError(
          `Scan output is not a directory: ${path}`,
        );
      }
      if (!archiveExisting && (await readdir(path)).length !== 0) {
        throw new OutputDirectoryNotEmptyError(path);
      }
      requireOutputDirectoryOwnership(metadata, path);
      const canonical = await checkedOutputPath(path);
      requireModelSafeOutputDir(canonical);
      return canonical;
    }

    const parent = await nearestOutputParent(path);
    const canonical = resolve(await realpath(parent), relative(parent, path));
    requireModelSafeOutputDir(canonical);
    await requireSecureOutputAncestry(canonical);
    return canonical;
  } catch (error) {
    throw outputInspectionError(outputDirectory, error);
  }
}

async function nearestOutputParent(path: string) {
  for (const parent of pathAncestors(dirname(path))) {
    const entry = await lstat(parent).catch(nullIfMissingPath);
    if (entry === null) continue;
    const ancestor = entry.isSymbolicLink()
      ? await stat(parent).catch(nullIfMissingPath)
      : entry;
    if (!ancestor?.isDirectory()) {
      throw new OutputDirectoryError(
        `Scan output parent is not a directory: ${parent}`,
      );
    }
    return parent;
  }
  throw new OutputDirectoryError(
    `Unable to create scan output directory: ${path}`,
  );
}

function outputInspectionError(
  outputDirectory: string,
  cause: unknown,
): OutputDirectoryError {
  return cause instanceof OutputDirectoryError
    ? cause
    : new OutputDirectoryError(
        `Unable to inspect scan output directory: ${outputDirectory}`,
        { cause },
      );
}

/** Check each traversed directory link at its physical location, including linked targets. */
export async function validateDirectoryLinks(
  requested: string,
  validateLocation: (path: string) => void,
  { protectFile = false } = {},
): Promise<void> {
  const directories = [protectFile ? requested : dirname(requested)];
  const visited = new Set<string>();
  while (directories.length > 0) {
    let directory = directories.pop()!;
    while (dirname(directory) !== directory && !visited.has(directory)) {
      visited.add(directory);
      // Replacing a directory before ".." with a link can redirect a file
      // even when both the original link and its final target are protected.
      if (protectFile && basename(directory) === "..")
        validateLocation(await realToolPath(dirname(directory)));
      if ((await lstat(directory).catch(nullIfMissingFile))?.isSymbolicLink()) {
        const parent = await realpath(
          await resolveParentTraversal(dirname(directory)),
        );
        validateLocation(join(parent, basename(directory)));
        directories.push(resolveTargetPath(await readlink(directory), parent));
      }
      directory = dirname(directory);
    }
  }
}

// Bun on Windows ignores libuv's exclusive-open flag. Run the two in-process
// artifact mutations with the same trusted Node executable as the workbench.
/** @internal */
export async function scanArtifactWriter(
  directory: string,
  options?: WorkbenchCommandOptions,
) {
  if (process.platform !== "win32" || !process.versions["bun"])
    return contractHelper();
  const pluginRoot = await bundledPluginRoot();
  const node = await workbenchNode({
    environment: process.env,
    ...options,
    pluginRoot,
    protectedRoot: [directory, options?.protectedRoot ?? []].flat(),
  });
  const entry = join(pluginRoot, "mcp", "helpers.mjs");
  async function invoke(
    operation: "identify" | "restore" | "project",
    args: readonly string[],
    input?: Uint8Array,
    signal?: AbortSignal,
  ) {
    const result = await runCodexCommand(
      { command: node.executable },
      [
        "--input-type=module",
        "-e",
        `import {readFileSync} from "node:fs";
         import {pathToFileURL} from "node:url";
         const [operation, entry, path, device, inode, name] = process.argv.slice(1);
         const {default: helper} = await import(pathToFileURL(entry).href);
         if (operation === "identify") process.stdout.write(JSON.stringify(helper.scanRestorationIdentity(path)));
         else if (operation === "project") process.stdout.write(await helper.projectSavedModel(device === undefined ? path : [path, device, inode]));
         else await helper.restoreScanArtifact([path, device, inode], name, readFileSync(0));`,
        "--",
        operation,
        entry,
        ...args,
      ],
      { SystemRoot: process.env["SystemRoot"] },
      input,
      signal,
    );
    if (!result.success)
      throw new Error(result.stderr || "Failed to write the scan artifact.");
    return result.stdout;
  }
  const identitySchema = z
    .tuple([z.string(), z.string(), z.string()])
    .nullable();
  return {
    scanRestorationIdentity: async (
      path: string,
    ): Promise<RestorationIdentity | null> =>
      identitySchema.parse(
        JSON.parse(
          await invoke("identify", [path], undefined, options?.signal),
        ),
      ),
    projectSavedModel: (
      path: string | RestorationIdentity,
      signal?: AbortSignal,
    ) =>
      invoke(
        "project",
        typeof path === "string" ? [path] : path,
        undefined,
        signal,
      ),
    restoreScanArtifact: (
      identity: RestorationIdentity,
      name: string,
      contents: Uint8Array,
    ) => invoke("restore", [...identity, name], contents),
  };
}

export async function prepareScanArtifactRestorer(
  scanDirectory: string,
  options?: WorkbenchCommandOptions,
): Promise<ScanArtifactRestorer> {
  const signal = options?.signal;
  try {
    // Bind the SDK-owned writer to this directory before follow-up work
    // can change any sealed files, even when using an external plugin.
    const helper = await scanArtifactWriter(scanDirectory, options);
    throwIfAborted(signal);
    const identity = await helper.scanRestorationIdentity(scanDirectory);
    if (!identity)
      throw new Error("Artifact restoration setup returned invalid output.");
    return {
      async restore(relativePath, contents) {
        try {
          await helper.restoreScanArtifact(identity, relativePath, contents);
        } catch (error) {
          throw new OutputDirectoryError(
            "Could not safely restore a completed scan artifact.",
            { cause: error },
          );
        }
      },
    };
  } catch (error) {
    if (signal?.aborted) throw error;
    throw new OutputDirectoryError(
      "Could not securely prepare completed scan artifact restoration.",
      { cause: error },
    );
  }
}

export async function planOutputArchive(
  outputDirectory: string | null,
): Promise<string | null> {
  if (outputDirectory === null) return null;
  const entries = await readdir(outputDirectory).catch(nullIfMissingFile);
  if (entries === null || entries.length === 0) return null;
  const id = randomUUID().slice(0, 8);
  const archive = `${outputDirectory}${outputArchiveSuffix(id)}`;
  if (!(await archiveNameTooLong(archive))) return archive;
  // The workbench reserves a sibling with an eight-character random suffix.
  const sibling = `${outputDirectory}.previous-${id}`;
  if (!(await archiveNameTooLong(sibling))) return sibling;
  return join(
    dirname(outputDirectory),
    shortArchivePrefix(basename(outputDirectory)) + id,
  );
}

async function archiveNameTooLong(path: string): Promise<boolean> {
  if (process.platform === "win32") return basename(path).length > 255;
  try {
    await lstat(path);
    return false;
  } catch (error) {
    return nodeErrorCode(error) === "ENAMETOOLONG";
  }
}

function outputArchiveSuffix(id = randomUUID().slice(0, 8)): string {
  return `.previous-${new Date()
    .toISOString()
    .replaceAll(/[-:]/g, "")
    .replace(/\.\d{3}Z$/, "")}-${id}`;
}

function invalidOutputPath(path: string) {
  return new OutputDirectoryError(`Output paths must use valid UTF-8: ${path}`);
}

function realOutputPath(path: string) {
  return readPathUtf8(path, invalidOutputPath);
}

export function requireModelSafeOutputDir(path: string): void {
  if (!path.isWellFormed()) throw invalidOutputPath(path);
  if (MODEL_UNSAFE_PATH.test(path)) {
    throw new OutputDirectoryError(
      "Scan output directory must not contain control or line-separator characters.",
    );
  }
  const ambiguous =
    process.platform === "win32" ? windowsUnsafePathComponent(path) : undefined;
  if (ambiguous !== undefined) {
    throw new OutputDirectoryError(
      `Codex Security paths must not contain Windows-ambiguous components: ${ambiguous}`,
    );
  }
}

export async function canonicalizeModelSafePath(
  input: string,
): Promise<string> {
  const path = resolve(expandHome(input));
  requireModelSafeOutputDir(path);
  const canonical = await canonicalConfigPath(path);
  requireModelSafeOutputDir(canonical);
  return canonical;
}

async function nearestRealpath(
  path: string,
  failure?: (path: string, cause: unknown) => Error,
) {
  const missing: string[] = [];
  for (;;) {
    try {
      return { canonical: await realOutputPath(path), missing };
    } catch (error) {
      const parent = dirname(path);
      if (nodeErrorCode(error) !== "ENOENT" || parent === path)
        throw failure?.(path, error) ?? error;
      missing.push(basename(path));
      path = parent;
    }
  }
}

export async function canonicalConfigPath(path: string): Promise<string> {
  if (!path.isWellFormed()) throw invalidOutputPath(path);
  const { canonical, missing } = await nearestRealpath(resolve(path));
  return join(canonical, ...missing.reverse());
}

/** @internal Capture the destination of a deferred workbench write. */
export async function resolveWorkbenchStateDirectory(input: string): Promise<{
  canonical: string;
  stateDirectory: string;
  raw?: string;
}> {
  const path = resolve(expandHome(input));
  requireModelSafeOutputDir(path);
  for (const ancestor of pathAncestors(path)) {
    const bytes = await realpath(ancestor, { encoding: "buffer" }).catch(
      nullIfMissingFile,
    );
    if (!bytes) continue;
    const suffix = relative(ancestor, path);
    const canonical = join(bytes.toString(), suffix);
    requireModelSafeOutputDir(canonical);
    if (isUtf8(bytes)) return { canonical, stateDirectory: canonical };

    // A POSIX alias may be the only Unicode spelling SQLite can open. Keep
    // its exact target for comparison, including any not-yet-created suffix.
    return {
      canonical,
      stateDirectory: path,
      raw: join(
        bytes.toString("latin1"),
        Buffer.from(suffix).toString("latin1"),
      ),
    };
  }
  throw new OutputDirectoryError(
    `Unable to resolve workbench state directory: ${path}`,
  );
}

export async function prepareOutputDir(
  outputDirectory: string | undefined,
  repositoryName: string,
  temporaryRoot: string = tmpdir(),
  validateLocation?: (path: string) => void,
  archiveExisting = false,
  onOutputArchived?: (archiveDir: string) => void,
): Promise<string> {
  return prepareOutputDirectory(
    outputDirectory,
    repositoryName,
    temporaryRoot,
    validateLocation,
    archiveExisting ? "archive" : "reject",
    onOutputArchived,
  );
}

export async function publishExclusive(temporary: string, destination: string) {
  try {
    await link(temporary, destination);
  } catch (error) {
    if (
      !["EPERM", "ENOTSUP", "EOPNOTSUPP", "EXDEV", "EMLINK"].includes(
        nodeErrorCode(error) ?? "",
      )
    ) {
      throw error;
    }
    await copyFile(temporary, destination, constants.COPYFILE_EXCL);
  }
}

// An interrupted write must not leave a truncated manifest or findings file
// for the workbench to interpret as a saved draft during failure handling.
export async function writeScanDraft(
  scanDir: string,
  documents: { "scan-manifest.json": unknown; "findings.json": unknown },
  signal?: AbortSignal,
) {
  for (const name of ["scan-manifest.json", "findings.json"] as const) {
    signal?.throwIfAborted();
    const contents = JSON.stringify(documents[name], null, 2) + "\n";
    const temporary = join(scanDir, `.${randomUUID()}.tmp`);
    const file = await open(temporary, "wx", 0o600);
    try {
      await file.writeFile(contents, { signal }).finally(() => file.close());
      signal?.throwIfAborted();
      await publishExclusive(temporary, join(scanDir, name));
    } finally {
      await rm(temporary, { force: true });
    }
  }
}

/** Leave archival to the scan registration transaction. */
export async function prepareScanRegistrationOutput(
  outputDirectory: string | undefined,
  repositoryName: string,
  temporaryRoot: string = tmpdir(),
  validateLocation?: (path: string) => void,
  archiveExisting = false,
): Promise<string> {
  return prepareOutputDirectory(
    outputDirectory,
    repositoryName,
    temporaryRoot,
    validateLocation,
    archiveExisting ? "preserve" : "reject",
  );
}

async function prepareOutputDirectory(
  outputDirectory: string | undefined,
  repositoryName: string,
  temporaryRoot: string,
  validateLocation: ((path: string) => void) | undefined,
  existingOutput: "reject" | "archive" | "preserve",
  onOutputArchived?: (archiveDir: string) => void,
): Promise<string> {
  const path = await validateOutputDir(
    outputDirectory,
    existingOutput !== "reject",
    validateLocation,
  );
  if (path === null) {
    requireModelSafeOutputDir(temporaryRoot);
    const canonicalRoot = await realpath(temporaryRoot);
    requireModelSafeOutputDir(canonicalRoot);
    validateLocation?.(canonicalRoot);
    const prefix = `codex-security-${safePrefix(repositoryName)}`;
    let created: string;
    if (process.platform === "win32") {
      const suffix = `-${randomUUID()}`;
      // Reserve room within NTFS's 255-unit component limit for later archival.
      // The SDK suffix is longer than the workbench's .previous-<tempname> suffix.
      const prefixLength = 255 - suffix.length - outputArchiveSuffix().length;
      created = join(
        canonicalRoot,
        `${prefix.slice(0, prefixLength)}${suffix}`,
      );
      await mkdir(created);
    } else {
      try {
        created = await mkdtemp(join(canonicalRoot, `${prefix}-`));
      } catch (error) {
        if (nodeErrorCode(error) !== "ENAMETOOLONG") throw error;
        // The repository name itself can fill a filesystem component.
        created = await mkdtemp(join(canonicalRoot, "codex-security-"));
      }
    }
    try {
      if ((process.umask() & 0o700) !== 0) await chmod(created, 0o700);
      return await validatePreparedOutputDir(created, validateLocation);
    } catch (error) {
      await rmdir(created).catch(() => undefined);
      throw error;
    }
  }
  validateLocation?.(path);
  let createdRoot: string | undefined;
  try {
    let existing = await lstat(path).catch(nullIfMissingFile);
    if (existing !== null && existingOutput === "archive") {
      const archiveDir = await planOutputArchive(path);
      if (archiveDir !== null) {
        await rename(path, archiveDir);
        notify(() => onOutputArchived?.(archiveDir));
        existing = null;
      }
    }
    if (existing === null) {
      createdRoot = await mkdir(path, { recursive: true, mode: 0o700 });
      if ((process.umask() & 0o700) !== 0) await chmod(path, 0o700);
    }
    return await validatePreparedOutputDir(
      path,
      validateLocation,
      existingOutput === "preserve",
    );
  } catch (error) {
    if (createdRoot !== undefined) {
      await removeEmptyDirectories(path, createdRoot);
    }
    if (error instanceof OutputDirectoryError) throw error;
    throw new OutputDirectoryError(
      `Unable to create scan output directory: ${path}`,
      {
        cause: error,
      },
    );
  }
}

export async function validatePreparedOutputDir(
  path: string,
  validateLocation?: (path: string) => void,
  allowNonempty = false,
): Promise<string> {
  const metadata = await lstat(path);
  if (!metadata.isDirectory()) {
    throw new OutputDirectoryError(`Scan output is not a directory: ${path}`);
  }
  const canonical = await checkedOutputPath(path);
  requireModelSafeOutputDir(canonical);
  validateLocation?.(canonical);
  if (!allowNonempty && (await readdir(canonical)).length !== 0) {
    throw new OutputDirectoryError(
      `Scan output directory must be empty: ${path}`,
    );
  }
  requireOutputDirectoryOwnership(metadata, path);
  return canonical;
}

async function checkedOutputPath(path: string): Promise<string> {
  await requireSecureOutputAncestry(path);
  const canonical = await realpath(path);
  if (canonical !== path) await requireSecureOutputAncestry(canonical);
  return canonical;
}

export function requirePrivateOutputDirectory(
  metadata: Pick<Stats, "mode" | "uid">,
  path: string,
  effectiveUid = process.geteuid?.(),
): void {
  if (process.platform === "win32") return;
  if ((metadata.mode & 0o077) !== 0) {
    throw new OutputDirectoryError(
      `Scan output directory must not be accessible to other users (chmod 700): ${path}`,
    );
  }
  requireOutputDirectoryOwnership(metadata, path, effectiveUid);
}

export function requireOutputDirectoryOwnership(
  metadata: Pick<Stats, "uid">,
  path: string,
  effectiveUid = process.geteuid?.(),
): void {
  if (process.platform === "win32") return;
  if (effectiveUid !== undefined && metadata.uid !== effectiveUid) {
    throw new OutputDirectoryError(
      `Scan output directory must be owned by the current user: ${path}`,
    );
  }
}

/** Reject shared parents whose owner can rename or replace scan output. */
export async function requireSecureOutputAncestry(
  path: string,
  effectiveUid = process.geteuid?.(),
): Promise<void> {
  if (process.platform === "win32") return;
  const failure = (directory: string, cause: unknown) =>
    new OutputDirectoryError(
      `Unable to inspect scan output parent directory: ${directory}`,
      { cause },
    );
  const { canonical } = await nearestRealpath(dirname(resolve(path)), failure);
  for (const current of pathAncestors(canonical)) {
    let metadata: Stats;
    try {
      metadata = await lstat(current);
    } catch (error) {
      throw failure(current, error);
    }
    if (!metadata.isDirectory()) {
      throw new OutputDirectoryError(
        `Scan output parent must be a non-symlink directory: ${current}`,
      );
    }
    requireTrustedOutputAncestor(metadata, current, effectiveUid);
  }
}

export function requireTrustedOutputAncestor(
  metadata: Pick<Stats, "mode" | "uid">,
  path: string,
  effectiveUid = process.geteuid?.(),
): void {
  if (
    effectiveUid !== undefined &&
    metadata.uid !== 0 &&
    metadata.uid !== effectiveUid
  ) {
    throw new OutputDirectoryError(
      `Scan output parent must have a trusted owner: ${path}`,
    );
  }
  if ((metadata.mode & 0o022) === 0) return;
  if ((metadata.mode & 0o1000) === 0) {
    throw new OutputDirectoryError(
      `Scan output parent must not be group- or world-writable without the sticky bit: ${path}`,
    );
  }
}

async function removeEmptyDirectories(
  path: string,
  root: string,
): Promise<void> {
  for (const current of pathAncestors(path)) {
    try {
      await rmdir(current);
    } catch {
      return;
    }
    if (current === root) return;
  }
}

export function realCredentialPath(path: string) {
  return readPathUtf8(
    path,
    () =>
      new ConfigurationError(`Credential paths must use valid UTF-8: ${path}`),
  );
}

/** Mask real targets too when an operator links a credential file into the home.
 * Missing exact deny paths can become directories in the Windows sandbox. */
async function credentialFilePaths(
  home: string,
  profile?: unknown,
): Promise<string[]> {
  const files = ["auth.json", "config.toml"];
  if (process.platform === "win32") files.push(SHARED_LOGIN_COPY);
  if (typeof profile === "string" && /^[A-Za-z0-9_-]+$/u.test(profile))
    files.push(`${profile}.config.toml`);
  const paths = await Promise.all(
    files.map((name) =>
      realCredentialPath(join(home, name)).catch((error: unknown) => {
        // API-key runs need not be able to traverse the operator's home.
        // Deny the directory itself if we cannot resolve individual files.
        if (process.platform !== "win32" && nodeErrorCode(error) === "EACCES")
          return home;
        return nullIfMissingFile(error);
      }),
    ),
  );
  return paths.filter((path) => path !== null);
}

export async function preparePrivateLaunchRoot(
  protectedRoots: readonly string[],
): Promise<string> {
  const path = privateLaunchRoot();
  requireOutputOutsideRepositories(protectedRoots, path, "runtime");
  const created = await mkdir(path, { recursive: true, mode: 0o700 });
  if (created && (process.umask() & 0o700) !== 0) await chmod(path, 0o700);
  await requireSecureCredentialHome(path);
  const root = await realpath(path);
  requireOutputOutsideRepositories(protectedRoots, root, "runtime");
  return root;
}

export async function createIsolatedHome(
  temporaryRoot: string = tmpdir(),
  validateLocation?: (path: string) => void,
): Promise<string> {
  const path = await mkdtemp(
    join(temporaryRoot, "openai-codex-security-home-"),
  );
  try {
    if ((process.umask() & 0o700) !== 0) await chmod(path, 0o700);
    const home = await validatePreparedOutputDir(path, validateLocation);
    requirePrivateOutputDirectory(await lstat(home), home);
    return home;
  } catch (error) {
    await rmdir(path).catch(() => undefined);
    throw error;
  }
}

function workspaceRoute(config: TomlTable) {
  const url = config["chatgpt_base_url"];
  if (url !== undefined && typeof url !== "string")
    throw new PluginBootstrapError("Codex chatgpt_base_url must be a string.");
  return url;
}

async function importWorkspaceRoute(source: string, destination: string) {
  const [ambient, managed] = await Promise.all([
    credentialHomeConfig(source),
    credentialHomeConfig(destination),
  ]);
  const url = workspaceRoute(ambient);
  if (managed["chatgpt_base_url"] === url) return;
  if (url === undefined) delete managed["chatgpt_base_url"];
  else managed["chatgpt_base_url"] = url;
  await writeCodexConfig(join(destination, "config.toml"), managed);
}

export function importAmbientAuth(
  ambientHome: string,
  isolatedHome: string,
): Promise<boolean> {
  return copyAmbientAuth(ambientHome, isolatedHome);
}

/** @internal Call under the credential-home lock to publish the route and login together. */
export async function importManagedAmbientAuth(
  ambientHome: string,
  managedHome: string,
): Promise<boolean> {
  const imported = await copyAmbientAuth(
    ambientHome,
    managedHome,
    importWorkspaceRoute,
  );
  if (imported) await shareAmbientLogin(ambientHome, managedHome);
  return imported;
}

async function copyAmbientAuth(
  ambientHome: string,
  isolatedHome: string,
  beforePublish?: typeof importWorkspaceRoute,
): Promise<boolean> {
  const source = join(expandHome(ambientHome), "auth.json");
  let metadata;
  try {
    metadata = await stat(source);
  } catch (error) {
    if (nodeErrorCode(error) === "ENOENT") return false;
    throw new PluginBootstrapError(
      `Unable to inspect ambient Codex authentication: ${source}`,
      {
        cause: error,
      },
    );
  }
  if (!metadata.isFile()) {
    return false;
  }
  await mkdir(isolatedHome, { recursive: true, mode: 0o700 });
  if (process.platform !== "win32" && (process.umask() & 0o700) !== 0) {
    await chmod(isolatedHome, 0o700);
  }
  if (await codexSecurityHasStoredFileCredentials(isolatedHome)) return true;
  const destination = join(isolatedHome, "auth.json");
  const temporary = join(isolatedHome, `.auth-${randomUUID()}.tmp`);
  try {
    await copyFile(source, temporary, constants.COPYFILE_EXCL);
    await chmod(temporary, 0o600);
    await beforePublish?.(dirname(source), isolatedHome);
    try {
      await publishExclusive(temporary, destination);
    } catch (error) {
      if (
        nodeErrorCode(error) === "EEXIST" &&
        (await codexSecurityHasStoredFileCredentials(isolatedHome))
      ) {
        return true;
      }
      throw error;
    }
    await chmod(destination, 0o600);
    await rememberStoredFile(isolatedHome);
    return true;
  } catch (error) {
    throw new PluginBootstrapError(
      "Unable to copy ambient Codex authentication.",
      {
        cause: error,
      },
    );
  } finally {
    await rm(temporary, { force: true }).catch(() => undefined);
  }
}

export async function extractPluginZip(
  archive: string,
  destination: string,
  signal?: AbortSignal,
): Promise<string> {
  return extractValidatedPluginZip(archive, destination, signal);
}

async function extractValidatedPluginZip(
  archive: string,
  destination: string,
  signal?: AbortSignal,
  digest?: Hash,
): Promise<string> {
  const archivePath = resolve(expandHome(archive));
  const parent = dirname(destination);
  await mkdir(parent, { recursive: true, mode: 0o700 });
  // Windows mkdtemp otherwise fails at 248 UTF-16 units, including its suffix.
  const stagingParent =
    process.platform === "win32"
      ? win32.toNamespacedPath(await realpath(parent))
      : parent;
  const staging = await realpath(
    await mkdtemp(join(stagingParent, ".codex-security-plugin-")),
  );
  let publishingOnWindows = false;
  try {
    throwIfAborted(signal);
    let expandedSize = 0;
    const paths = new Set<string>();
    const checksums: Array<{ path: string; checksum: number }> = [];
    const zip = await openPluginZip(archivePath, signal);
    try {
      for await (const entry of zip.eachEntry()) {
        throwIfAborted(signal);
        if (zip.entryCount > MAX_ZIP_ENTRIES) {
          throw new PluginBootstrapError(
            `Plugin ZIP contains too many entries: ${zip.entryCount}.`,
          );
        }
        if (entry.fileName.startsWith("__MACOSX/")) continue;
        const path = safeArchivePath(entry.fileName);
        const collisionKey = path.toLowerCase();
        if (paths.has(collisionKey)) {
          throw new PluginBootstrapError(
            `Plugin ZIP contains a duplicate path: ${entry.fileName}`,
          );
        }
        paths.add(collisionKey);
        if (((entry.externalFileAttributes >>> 16) & 0o170000) === 0o120000) {
          throw new PluginBootstrapError(
            `Plugin ZIP contains an unsafe path: ${entry.fileName}`,
          );
        }
        if (entry.uncompressedSize > MAX_ZIP_ENTRY_SIZE) {
          throw new PluginBootstrapError(
            `Plugin ZIP entry exceeds the safety limit: ${entry.fileName}`,
          );
        }
        expandedSize += entry.uncompressedSize;
        if (expandedSize > MAX_ZIP_EXPANDED_SIZE) {
          throw new PluginBootstrapError(
            "Plugin ZIP expanded size exceeds the safety limit.",
          );
        }
        const mode = (entry.externalFileAttributes >>> 16) & 0o170000;
        const directory =
          entry.fileName.endsWith("/") ||
          mode === 0o040000 ||
          (entry.versionMadeBy >>> 8 === 0 &&
            entry.externalFileAttributes === 16);
        const output = join(staging, ...path.split("/"));
        const entryMode = (entry.externalFileAttributes >>> 16) & 0xffff;
        const permissions = (entryMode || (directory ? 0o700 : 0o600)) & 0o777;
        digest?.update(JSON.stringify([path, directory, permissions]));
        await mkdir(directory ? output : dirname(output), {
          recursive: true,
          ...(directory ? { mode: permissions } : {}),
        });
        if (directory) continue;
        const stream = await zip.openReadStreamPromise(entry);
        await pipeline(
          stream,
          createWriteStream(output, { mode: permissions, flags: "wx" }),
          { signal },
        );
        checksums.push({ path, checksum: entry.crc32 >>> 0 });
      }
    } finally {
      zip.close();
    }
    for (const { path, checksum } of checksums) {
      throwIfAborted(signal);
      const bytes = await readFile(join(staging, ...path.split("/")));
      if (crc32(bytes) !== checksum) {
        throw new PluginBootstrapError(
          `Plugin ZIP entry failed CRC-32 validation: ${path}`,
        );
      }
      digest?.update(createHash("sha256").update(bytes).digest());
    }
    const pluginRoot = await discoverPluginRoot(staging);
    throwIfAborted(signal);
    const relativeRoot = relative(staging, pluginRoot);
    if (process.platform === "win32") {
      publishingOnWindows = true;
      await retryWindowsDirectoryOperation(
        async () => {
          throwIfAborted(signal);
          if (await lstat(destination).catch(nullIfMissingFile))
            throw new Error(`Destination already exists: ${destination}`);
          await rename(staging, destination);
        },
        undefined,
        signal,
      );
      publishingOnWindows = false;
    } else {
      await rename(staging, destination);
    }
    return await validatePluginRoot(join(destination, relativeRoot));
  } catch (error) {
    let cleanupDiagnostic = "";
    await rm(staging, { recursive: true, force: true }).catch(
      (cleanupError) => {
        cleanupDiagnostic = `\nCould not remove staging directory ${staging}: ${errorMessage(cleanupError)}`;
      },
    );
    throwIfAborted(signal);
    if (publishingOnWindows)
      throw new PluginBootstrapError(
        `Could not publish extracted plugin ZIP: ${errorMessage(error)}${cleanupDiagnostic}`,
        { cause: error },
      );
    if (error instanceof PluginBootstrapError) throw error;
    throw new PluginBootstrapError(`Invalid plugin ZIP: ${archivePath}`, {
      cause: error,
    });
  }
}

async function openPluginZip(
  path: string,
  signal?: AbortSignal,
): Promise<ZipFile> {
  const fd = await promisify(openCallback)(
    path,
    constants.O_RDONLY |
      (process.platform === "win32" ? 0 : constants.O_NONBLOCK),
  );
  try {
    const metadata = await promisify(fstatCallback)(fd);
    if (!metadata.isFile() || metadata.size < 22) {
      throw new Error("missing end of central directory");
    }
    const tailSize = Math.min(metadata.size, 65_557);
    const tail = await readExactly(
      fd,
      tailSize,
      metadata.size - tailSize,
      signal,
    );
    let end = tail.byteLength - 22;
    while (
      end >= 0 &&
      (tail.readUInt32LE(end) !== 0x06054b50 ||
        end + 22 + tail.readUInt16LE(end + 20) !== tail.byteLength)
    ) {
      end -= 1;
    }
    if (end < 0) throw new Error("missing end of central directory");
    const entries = tail.readUInt16LE(end + 10);
    const centralSize = tail.readUInt32LE(end + 12);
    const centralOffset = tail.readUInt32LE(end + 16);
    if (
      entries === 0xffff ||
      centralSize === 0xffffffff ||
      centralOffset === 0xffffffff
    ) {
      throw new Error("unsupported ZIP64 archive");
    }
    if (entries > MAX_ZIP_ENTRIES) {
      throw new PluginBootstrapError(
        `Plugin ZIP contains too many entries: ${entries}.`,
      );
    }
    if (centralSize > MAX_ZIP_CENTRAL_DIRECTORY) {
      throw new PluginBootstrapError(
        "Plugin ZIP central directory exceeds the safety limit.",
      );
    }
    const endOffset = metadata.size - tailSize + end;
    if (centralOffset + centralSize > endOffset) {
      throw new Error("invalid central directory bounds");
    }
    const central = await readExactly(fd, centralSize, centralOffset, signal);
    let offset = 0;
    for (let index = 0; index < entries; index += 1) {
      if (
        offset + 46 > central.byteLength ||
        central.readUInt32LE(offset) !== 0x02014b50
      ) {
        throw new Error("invalid central directory");
      }
      const nameLength = central.readUInt16LE(offset + 28);
      const extraLength = central.readUInt16LE(offset + 30);
      const commentLength = central.readUInt16LE(offset + 32);
      const nameStart = offset + 46;
      const nameEnd = nameStart + nameLength;
      if (nameEnd > central.byteLength) {
        throw new Error("invalid central directory name");
      }
      if (central.subarray(nameStart, nameEnd).includes(0x5c)) {
        throw new PluginBootstrapError(
          "Plugin ZIP contains a backslash-qualified path.",
        );
      }
      offset = nameEnd + extraLength + commentLength;
    }
    if (offset !== central.byteLength) {
      throw new Error("invalid central directory size");
    }
    // Yauzl owns the descriptor only after construction succeeds.
    return await fromFdPromise(fd, {
      autoClose: true,
      strictFileNames: true,
    });
  } catch (error) {
    await promisify(closeCallback)(fd);
    throw error;
  }
}

export async function resolvePluginPath(
  pluginPath: string | undefined,
  workspace: string,
  signal?: AbortSignal,
): Promise<string> {
  return (await resolvePluginSource(pluginPath, workspace, signal)).root;
}

/** @internal */
export interface PluginZipSource {
  path: string;
  digest: string;
}

/** @internal */
export async function resolvePluginSource(
  pluginPath: string | undefined,
  workspace: string,
  signal?: AbortSignal,
  pinZip = false,
): Promise<{ root: string; zip?: PluginZipSource }> {
  try {
    if (pluginPath === undefined) {
      return { root: await bundledPluginRoot() };
    }

    const path = resolve(expandHome(pluginPath));
    const metadata = await lstat(path).catch(() => null);
    if (metadata?.isFile() && extname(path).toLowerCase() === ".zip") {
      const digest = pinZip ? createHash("sha256") : undefined;
      const archive = digest ? await realpath(path) : path;
      const root = await extractValidatedPluginZip(
        archive,
        join(workspace, "extracted-plugin"),
        signal,
        digest,
      );
      return {
        root,
        ...(digest && { zip: { path: archive, digest: digest.digest("hex") } }),
      };
    }
    if (metadata?.isDirectory()) {
      throwIfAborted(signal);
      return { root: await validatePluginRoot(path) };
    }
    throw new PluginBootstrapError(
      `Plugin path must be a directory or ZIP: ${path}`,
    );
  } catch (error) {
    if (signal?.aborted || error instanceof LocalPluginBootstrapError)
      throw error;
    throw new LocalPluginBootstrapError(errorMessage(error), { cause: error });
  }
}

/** @internal */
export async function prepareWindowsScanPluginZip(
  source: PluginZipSource,
  scanDirectory: string,
  protectedDirectories: readonly string[],
  validateLocation: (path: string) => void,
  signal?: AbortSignal,
): Promise<{ workspace: string; root: string } | undefined> {
  throwIfAborted(signal);
  const protectedPath = (path: string) =>
    protectedDirectories.some((directory) => isWithin(directory, path));
  if (protectedPath(source.path)) return;
  const metadata = await lstat(source.path).catch(nullIfMissingFile);
  if (metadata === null) return;
  const changed = "The selected plugin ZIP changed after runtime preparation.";
  if (!metadata.isFile()) throw new LocalPluginBootstrapError(changed);
  const canonicalSource = await realpath(source.path).catch(nullIfMissingFile);
  if (canonicalSource === null) return;
  if (protectedPath(canonicalSource))
    throw new LocalPluginBootstrapError(changed);
  let workspace: string | undefined;
  const parents = [...new Set([dirname(scanDirectory), tmpdir()])].filter(
    (parent) => !protectedPath(parent) && !isWithin(scanDirectory, parent),
  );
  // PowerShell may fail to launch the selected plugin's .cmd at a long path.
  // Prefer the shorter canonical parent, retaining the output parent on ties.
  const candidates = await abortable(
    () => Promise.allSettled(parents.map((path) => realpath(path))),
    signal,
  );
  const length = (candidate: PromiseSettledResult<string>) =>
    candidate.status === "fulfilled" ? candidate.value.length : Infinity;
  for (const candidate of candidates.sort((a, b) => length(a) - length(b))) {
    throwIfAborted(signal);
    try {
      if (candidate.status === "rejected") throw candidate.reason;
      const canonical = candidate.value;
      if (protectedPath(canonical) || isWithin(scanDirectory, canonical))
        continue;
      // Host-side helpers execute from this copy, so treat it like the runtime home.
      workspace = await prepareOutputDir(
        undefined,
        "plugin-input",
        canonical,
        validateLocation,
      );
      requirePrivateOutputDirectory(await lstat(workspace), workspace);
      break;
    } catch (error) {
      if (workspace !== undefined) {
        await rmdir(workspace).catch(() => undefined);
        workspace = undefined;
      }
      if (
        !(error instanceof OutputDirectoryError) &&
        !["EACCES", "EPERM", "ENOENT"].includes(nodeErrorCode(error) ?? "")
      )
        throw error;
    }
  }
  // Keep existing plugin handling where neither scan input location is usable.
  if (workspace === undefined) return;
  try {
    throwIfAborted(signal);
    const digest = createHash("sha256");
    const root = await extractValidatedPluginZip(
      source.path,
      join(workspace, "plugin"),
      signal,
      digest,
    );
    throwIfAborted(signal);
    if (digest.digest("hex") !== source.digest) {
      throw new LocalPluginBootstrapError(changed);
    }
    return { workspace, root };
  } catch (error) {
    try {
      await cleanupSdkDirectory(workspace);
    } catch (cleanupError) {
      throwIfAborted(signal);
      throw new LocalPluginBootstrapError(
        `${errorMessage(error)}\nCould not remove scan input directory ${workspace}: ${errorMessage(cleanupError)}`,
        { cause: error },
      );
    }
    throwIfAborted(signal);
    const cause =
      error instanceof PluginBootstrapError ? error.cause : undefined;
    if (
      isRecord(cause) &&
      cause["code"] === "ENOENT" &&
      cause["syscall"] === "open" &&
      cause["path"] === source.path
    )
      return;
    throw error;
  }
}

export async function createMarketplace(
  codexHome: string,
  pluginRoot: string,
  signal?: AbortSignal,
): Promise<string> {
  try {
    throwIfAborted(signal);
    const root = await realpath(pluginRoot);
    const marketplace = join(codexHome, "sdk-marketplace");
    const pluginDestination = join(marketplace, "plugins", PLUGIN_NAME);
    await copyPluginTree(root, pluginDestination, signal);
    const projection = await pluginRuntimeProjection(pluginDestination, signal);
    for (const [path, file] of projection) {
      const destination = join(pluginDestination, path);
      await mkdir(dirname(destination), { recursive: true });
      await writeFile(destination, file.contents, { mode: file.mode, signal });
      if (file.mode !== undefined) await chmod(destination, file.mode);
    }
    await writeMarketplaceManifest(marketplace, signal);
    return marketplace;
  } catch (error) {
    if (signal?.aborted || error instanceof LocalPluginBootstrapError)
      throw error;
    throw new LocalPluginBootstrapError(errorMessage(error), { cause: error });
  }
}

async function writeMarketplaceManifest(
  marketplace: string,
  signal?: AbortSignal,
): Promise<void> {
  throwIfAborted(signal);
  const manifestPath = join(
    marketplace,
    ".agents",
    "plugins",
    "marketplace.json",
  );
  await mkdir(dirname(manifestPath), { recursive: true, mode: 0o700 });
  const temporary = `${manifestPath}.${randomUUID()}.tmp`;
  try {
    await writeFile(temporary, MARKETPLACE_MANIFEST, {
      encoding: "utf8",
      flag: "wx",
      mode: 0o600,
      signal,
    });
    throwIfAborted(signal);
    try {
      await rename(temporary, manifestPath);
    } catch (error) {
      // Concurrent replacement can fail on Windows after another repair wins.
      const published = await readFile(manifestPath, "utf8").catch(() => null);
      if (published !== MARKETPLACE_MANIFEST) throw error;
    }
    throwIfAborted(signal);
  } finally {
    await rm(temporary, { force: true });
  }
}

type ProjectedFile = { contents: Buffer; mode?: number };

// Private handoff to the staged SDK launcher and shell-invoked helpers.
export const SDK_NODE_SEARCH_PATH = "_CODEX_SECURITY_SDK_NODE_SEARCH_PATH";

export async function sdkNodeSearchPath(
  roots: readonly string[],
): Promise<string> {
  let fallback = "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin";
  const current = dirname(process.execPath);
  if (
    process.release.name === "node" &&
    !process.versions["bun"] &&
    !process.versions["electron"] &&
    basename(process.execPath) === "node" &&
    !current.includes(":")
  )
    fallback += `:${current}`;
  const inspected = await inspectTrustedExecutable(
    "node",
    { PATH: fallback },
    roots,
  );
  return inspected.environment["PATH"] ?? "";
}

async function pluginRuntimeProjection(
  root: string,
  signal?: AbortSignal,
): Promise<Map<string, ProjectedFile>> {
  const files = new Map<string, ProjectedFile>();
  const path = join(root, ".mcp.json");
  // Keep the source link checks ahead of any configuration read.
  if (!(await lstat(path).catch(nullIfMissingFile))?.isFile()) return files;
  const configuration: unknown = JSON.parse(
    await readFile(path, { encoding: "utf8", signal }),
  );
  const servers = asRecord(configuration)?.["mcpServers"];
  const server = asRecord(servers)?.[PLUGIN_NAME];
  if (
    !isRecord(server) ||
    (server["command"] !== "./scripts/launch_codex_security_mcp" &&
      server["command"] !== "./scripts/launch_codex_security_mcp.cmd")
  ) {
    return files;
  }
  const launcher = "launch_codex_security_mcp_sdk";
  const environment = server["env_vars"];
  if (environment !== undefined && !isArray(environment)) return files;
  server["env_vars"] = [
    ...(environment ?? []),
    ...[
      "CODEX_SECURITY_PLUGIN_ROOT",
      "CODEX_SECURITY_REPOSITORY",
      "CODEX_SECURITY_POLICY_BASE",
    ].filter((name) => !environment?.includes(name)),
  ];
  const extension = server["command"].endsWith(".cmd") ? ".cmd" : "";
  server["command"] = "./scripts/" + launcher + extension;
  files.set(join("scripts", launcher), {
    contents: Buffer.from(
      "#!/bin/sh\n" +
        'if [ -n "${CODEX_SECURITY_PLUGIN_ROOT:-}" ]; then\n' +
        '  exec "$CODEX_SECURITY_PLUGIN_ROOT/scripts/launch_codex_security_mcp" "$@"\n' +
        "fi\n" +
        'exec "$(command -p dirname "$0")/launch_codex_security_mcp" "$@"\n',
    ),
    mode: 0o755,
  });
  files.set(join("scripts", launcher + ".cmd"), {
    contents: Buffer.from(
      "@echo off\r\nsetlocal DisableDelayedExpansion\r\n" +
        "if not defined CODEX_SECURITY_PLUGIN_ROOT goto codex_security_sdk_original\r\n" +
        '"%CODEX_SECURITY_PLUGIN_ROOT%\\scripts\\launch_codex_security_mcp.cmd" %*\r\n' +
        "exit /b\r\n:codex_security_sdk_original\r\n" +
        '"%~dp0launch_codex_security_mcp.cmd" %*\r\n',
    ),
    mode: 0o755,
  });
  files.set(".mcp.json", {
    contents: Buffer.from(`${JSON.stringify(configuration, null, 2)}\n`),
  });
  return files;
}

export function resolveCodexCommand(
  environment: ProcessEnvironment = process.env,
): CodexCommand {
  const configured = configuredExecutableValue(
    environmentValue(environment, "CODEX_CLI_PATH", true),
    process.platform,
    (value) => isExecutableFile(expandHomeForLookup(value, environment)),
  );
  const expanded =
    configured === undefined
      ? undefined
      : expandHomeForLookup(configured, environment);
  if (
    expanded &&
    (process.platform !== "win32" || /\.(?:exe|com)$/iu.test(expanded))
  ) {
    return {
      command:
        process.platform === "win32"
          ? resolve(expanded)
          : isAbsolute(expanded)
            ? expanded
            : `${process.cwd()}${sep}${expanded}`,
    };
  }

  return { command: resolveBundledCodexExecutable() };
}

// A symlink may target raw POSIX bytes. Decoding them lossily can select a
// different executable with a literal replacement character in its name.
export async function realToolPath(path: string): Promise<string> {
  const bytes = await realpath(path, { encoding: "buffer" });
  if (!isUtf8(bytes))
    throw new ConfigurationError("The selected tool path is not valid UTF-8.");
  return bytes.toString();
}

export async function codexExecutableReadPaths(
  command: string,
): Promise<[executable: string] | [launcher: string, native: string]> {
  const executable = await realToolPath(command);
  const packageJson = resolve(dirname(executable), "..", "package.json");
  try {
    const metadata = asRecord(JSON.parse(await readFile(packageJson, "utf8")));
    const bin = asRecord(metadata?.["bin"])?.["codex"];
    if (metadata?.["name"] !== "@openai/codex" || typeof bin !== "string")
      return [executable];
    const launcher = await realToolPath(resolve(dirname(packageJson), bin));
    if (launcher !== executable) return [executable];
  } catch {
    // A custom executable need not belong to a readable, valid npm package.
    return [executable];
  }

  // npm's entrypoint launches a native binary, which Linux re-executes in the sandbox.
  return [
    executable,
    await realToolPath(resolveBundledCodexExecutable(packageJson)),
  ];
}

export async function bootstrapPlugin(
  codexHome: string,
  pluginRoot: string,
  options: {
    codexCommand?: CodexCommand;
    runCodex?: (
      command: CodexCommand,
      args: readonly string[],
      environment: ProcessEnvironment,
      signal?: AbortSignal,
    ) => Promise<string>;
    environment?: ProcessEnvironment;
    signal?: AbortSignal;
  } = {},
): Promise<PluginInstall> {
  const root = await realpath(pluginRoot);
  const { name, version } = await pluginMetadata(root);
  const projection = await pluginRuntimeProjection(root, options.signal).catch(
    (error: unknown) => {
      if (options.signal?.aborted) throw error;
      throw new LocalPluginBootstrapError(errorMessage(error), {
        cause: error,
      });
    },
  );
  const marketplace = join(codexHome, "sdk-marketplace");
  throwIfAborted(options.signal);
  const command =
    options.codexCommand ?? resolveCodexCommand(options.environment);
  const environment = {
    ...(options.environment ?? process.env),
    CODEX_HOME: codexHome,
  };
  const run = options.runCodex ?? runPluginCommand;
  const existing = await lstat(marketplace).catch(nullIfMissingFile);
  if (existing !== null && !existing.isDirectory()) {
    throw new LocalPluginBootstrapError(
      `Codex Security plugin marketplace path must be a directory: ${marketplace}`,
    );
  }

  const stagedRoot = join(marketplace, "plugins", PLUGIN_NAME);
  const staged =
    existing === null
      ? null
      : await pluginMetadata(stagedRoot).catch(() => null);
  const matchesSelected = (destination: string, policy?: PluginMatchPolicy) =>
    pluginContentsMatch(root, destination, projection, policy, options.signal);
  const stagedMatches =
    staged?.version === version && (await matchesSelected(stagedRoot));
  const matchesNativeInstall = async (
    installedRoot: string,
    allowRuntimeFiles = false,
  ) =>
    (await matchesSelected(stagedRoot)) &&
    // Ordinary reuse permits runtime files when all selected bytes are present.
    // The native receipt still verifies the complete generated command output.
    ((allowRuntimeFiles &&
      (await matchesSelected(installedRoot, "allowRuntimeFiles"))) ||
      (await matchesSelected(installedRoot, "regeneratedCommands")));
  const nativeMigration = (installedRoot: string, allowRuntimeFiles = false) =>
    verifiedCommandMigration(
      installedRoot,
      (path) => matchesNativeInstall(path, allowRuntimeFiles),
      options.signal,
    );
  const matchesReceipt = async (installedRoot: string, migration: unknown) => {
    if (
      typeof migration === "string" &&
      options.runCodex === undefined &&
      (await isBundledPluginInstaller(command))
    ) {
      return (await nativeMigration(installedRoot, true)) === migration;
    }
    return matchesSelected(installedRoot, "allowRuntimeFiles");
  };

  if (!stagedMatches) {
    if (existing !== null) {
      await rm(marketplace, { recursive: true, force: true });
    }
    await createMarketplace(codexHome, root, options.signal);
  } else if (
    (await readFile(
      join(marketplace, ".agents", "plugins", "marketplace.json"),
      "utf8",
    ).catch(nullIfMissingFile)) !== MARKETPLACE_MANIFEST
  ) {
    await writeMarketplaceManifest(marketplace, options.signal);
  }

  const config = await readFile(join(codexHome, "config.toml"), "utf8").catch(
    nullIfMissingFile,
  );
  const configuration = parse(config ?? "");
  const registration = asRecord(configuration["marketplaces"])?.[
    MARKETPLACE_NAME
  ];
  const registered =
    isRecord(registration) &&
    registration["source_type"] === "local" &&
    typeof registration["source"] === "string" &&
    (await sameFile(registration["source"], marketplace));

  if (!registered) {
    await run(
      command,
      ["plugin", "marketplace", "add", marketplace],
      environment,
      options.signal,
    );
  }

  const installation = (installedRoot: string): PluginInstall => ({
    pluginRoot: root,
    marketplaceRoot: marketplace,
    installedRoot,
    marketplaceName: MARKETPLACE_NAME,
    name,
    version,
  });
  function parseReceipt(raw: string) {
    const data = asRecord(JSON.parse(raw));
    const path = data?.["installedPath"];
    if (
      data?.["version"] !== version ||
      typeof path !== "string" ||
      !path ||
      path.includes("\0")
    )
      return null;
    return { path, migration: data["nativeCommandMigration"] };
  }

  const installRecord = join(marketplace, "installed-plugin.json");
  const previous = await readFile(installRecord, "utf8")
    .then(parseReceipt)
    .catch((error: unknown) => {
      const code = nodeErrorCode(error);
      if (code === "ENOENT" || error instanceof SyntaxError) {
        return null;
      }
      if (
        process.platform === "win32" &&
        error instanceof Error &&
        (code === "EACCES" || code === "EPERM")
      ) {
        // Keep the original system error, including its path, code and syscall.
        error.message +=
          " If the SDK created this plugin installation receipt but cannot reopen it, " +
          "check its read permissions and the permissions new files inherit from the sdk-marketplace directory.";
      }
      throw error;
    });

  const identifier = `${PLUGIN_NAME}@${MARKETPLACE_NAME}`;
  const plugin = asRecord(configuration["plugins"])?.[identifier];

  // Codex replaces the shared install even at the same version. Reuse it so
  // workers from an earlier scan can keep using their plugin files.
  if (
    stagedMatches &&
    registered &&
    isRecord(plugin) &&
    plugin["enabled"] === true &&
    previous &&
    (await matchesReceipt(previous.path, previous.migration))
  )
    return installation(previous.path);

  const addPlugin = () =>
    run(
      command,
      ["plugin", "add", "--json", identifier],
      environment,
      options.signal,
    );
  let output: string;
  let retried = false;
  try {
    output = await addPlugin();
  } catch (first) {
    if (!isRetryablePluginActivation(first)) throw first;
    throwIfAborted(options.signal);
    if (!(await isBundledPluginInstaller(command))) throw first;
    // The bundled CLI left no new live entry. A short-lived Windows reader
    // of the new tree can release it before a fresh installation attempt.
    try {
      await delay(100, undefined, { signal: options.signal });
      throwIfAborted(options.signal);
      if (!(await matchesSelected(stagedRoot))) {
        throw new LocalPluginBootstrapError(
          "The selected plugin or its marketplace changed before the native installation could be retried.",
          { cause: first },
        );
      }
      throwIfAborted(options.signal);
      output = await addPlugin();
      retried = true;
    } catch (second) {
      throwIfAborted(options.signal);
      throw isRetryablePluginActivation(second) ? first : second;
    }
  }

  let installedRoot: string | undefined;
  try {
    installedRoot = parseReceipt(output)?.path;
  } catch (error) {
    throw new PluginBootstrapError(
      "Codex plugin install did not return a valid JSON result.",
      { cause: error },
    );
  }

  if (installedRoot === undefined) {
    throw new PluginBootstrapError(
      "Codex plugin install did not return the selected plugin path and version.",
    );
  }

  // The bundled installer removes stale command skills before regenerating them.
  const bundledInstaller =
    retried ||
    (options.runCodex === undefined &&
      (await isBundledPluginInstaller(command)));
  const hasSourceMigration =
    bundledInstaller &&
    (
      await lstat(migratedCommands(root)).catch(nullIfMissingFile)
    )?.isDirectory() === true;
  const nativeCommandMigration = hasSourceMigration
    ? await nativeMigration(installedRoot)
    : undefined;
  if (
    retried &&
    !(hasSourceMigration
      ? nativeCommandMigration !== undefined
      : await matchesNativeInstall(installedRoot))
  ) {
    throw new PluginBootstrapError(
      "The retried Codex plugin install did not install the selected plugin contents.",
    );
  }

  await writeFile(
    installRecord,
    JSON.stringify({
      installedPath: installedRoot,
      version,
      nativeCommandMigration,
    }),
    { mode: 0o600, signal: options.signal },
  );

  return installation(installedRoot);
}

async function isBundledPluginInstaller(
  command: CodexCommand,
): Promise<boolean> {
  try {
    return await sameFile(command.command, resolveBundledCodexExecutable());
  } catch {
    return false;
  }
}

function migratedCommands(plugin: string): string {
  return join(plugin, ".codex-plugin", "migrated-command-skills");
}

// Bind a receipt to the generated files observed in this installation.
// Entry names come from its directories, never from the saved digest.
async function verifiedCommandMigration(
  installedRoot: string,
  matchesSelected: (installedRoot: string) => Promise<boolean>,
  signal?: AbortSignal,
): Promise<string | undefined> {
  const digest = createHash("sha256");
  const record = (...fields: (string | number)[]) =>
    digest.update(JSON.stringify(fields)).update("\n");
  async function visit(path: string, name: string): Promise<boolean> {
    throwIfAborted(signal);
    const metadata = await lstat(path, { bigint: true });
    if (
      metadata.isSymbolicLink() ||
      relative(path, await realpath(path)) !== ""
    )
      return false;
    if (metadata.isDirectory()) {
      record("directory", name);
      for (const entry of (await readdir(path)).sort()) {
        const child = join(path, entry);
        if (!(await visit(child, name ? `${name}/${entry}` : entry)))
          return false;
      }
      return sameInode(metadata, await lstat(path, { bigint: true }));
    }
    if (!metadata.isFile()) return false;
    const file = await open(
      path,
      constants.O_RDONLY |
        (constants.O_NOFOLLOW ?? 0) |
        (constants.O_NONBLOCK ?? 0),
    );
    try {
      const opened = await file.stat({ bigint: true });
      if (!opened.isFile()) return false;
      if (!sameInode(metadata, opened)) {
        if (process.platform !== "win32") return false;
        // Some Windows Node versions report a different device on an open handle.
        const { sameCheckedFileDevice } = await import("./contract.js");
        if (!(await sameCheckedFileDevice(file, { path, metadata }, opened)))
          return false;
      }
      const contents = createHash("sha256")
        .update(await file.readFile({ signal }))
        .digest("hex");
      record("file", name, Number(opened.mode & 0o111n), contents);
    } finally {
      await file.close();
    }
    return true;
  }
  throwIfAborted(signal);
  const installation = await lstat(installedRoot, { bigint: true }).catch(
    nullIfMissingFile,
  );
  if (
    !installation?.isDirectory() ||
    installation.ino === 0n ||
    !(await matchesSelected(installedRoot))
  )
    return;
  try {
    const directory = migratedCommands(await realpath(installedRoot));
    const parent = dirname(directory);
    if (
      !(await lstat(parent)).isDirectory() ||
      relative(parent, await realpath(parent)) !== ""
    )
      return;
    const root = await lstat(directory, { bigint: true }).catch(
      nullIfMissingFile,
    );
    if (root && (!root.isDirectory() || !(await visit(directory, "")))) return;
    // Native activation replaces the installed directory even at the same version.
    if (!sameInode(installation, await lstat(installedRoot, { bigint: true })))
      return;
    throwIfAborted(signal);
    return root ? `sha256:${digest.digest("hex")}` : "absent";
  } catch (error) {
    throwIfAborted(signal);
    if (
      !["ENOENT", "ENOTDIR", "ELOOP", "EISDIR", "EACCES", "EPERM"].includes(
        nodeErrorCode(error) ?? "",
      )
    )
      throw error;
  }
}

type PluginMatchPolicy = "exact" | "allowRuntimeFiles" | "regeneratedCommands";

function pluginContentsMatch(
  root: string,
  installedRoot: string,
  files: ReadonlyMap<string, ProjectedFile>,
  policy: PluginMatchPolicy = "exact",
  signal?: AbortSignal,
): Promise<boolean> {
  const children = new Map<string, Set<string>>();
  for (let path of files.keys()) {
    while (path !== ".") {
      const parent = dirname(path);
      const names = children.get(parent) ?? new Set<string>();
      names.add(basename(path));
      children.set(parent, names);
      path = parent;
    }
  }
  const commandDirectory = migratedCommands(installedRoot);
  const commandParent = dirname(commandDirectory);

  async function visit(path: string, fromSource: boolean): Promise<boolean> {
    const source = path === "." ? root : join(root, path);
    const destination =
      path === "." ? installedRoot : join(installedRoot, path);

    throwIfAborted(signal);
    const metadata = fromSource ? await lstat(source) : undefined;
    const installed = await lstat(destination).catch((error: unknown) => {
      const code = nodeErrorCode(error);
      if (code === "ENOENT" || code === "ENOTDIR") return null;
      throw error;
    });
    if (!installed) return false;
    const projected = files.get(path);
    if (projected || metadata?.isFile()) {
      if ((metadata && !metadata.isFile()) || !installed.isFile()) return false;
      if (!projected && metadata?.size !== installed.size) return false;
      const mode = projected?.mode ?? metadata?.mode ?? 0o644;
      const checkMode =
        process.platform !== "win32" ||
        (fromSource && projected?.mode === undefined);
      if (checkMode && (mode & 0o111) !== (installed.mode & 0o111))
        return false;
      const [selected, actual] = await Promise.all([
        fromSource ? readFile(source, { signal }) : projected!.contents,
        readFile(destination, { signal }),
      ]);
      return (projected?.contents ?? selected).equals(actual);
    }
    if ((metadata && !metadata.isDirectory()) || !installed.isDirectory())
      return false;

    const entries = new Set(fromSource ? await readdir(source) : []);
    let nativeOutputs = 0;
    if (
      policy === "regeneratedCommands" &&
      (commandParent === destination ||
        (relative(commandParent, destination) === "" &&
          (await sameFile(commandParent, destination))))
    ) {
      // The installer removes old command output before regenerating it. Resolve
      // its source spelling on volumes that preserve case but ignore it on lookup.
      const commandsPath = join(source, basename(commandDirectory));
      const original = await lstat(commandsPath).catch(nullIfMissingFile);
      if (original?.isSymbolicLink()) return false;
      if (original) {
        entries.delete(basename(await realpath(commandsPath)));
      }
      const commands = await lstat(commandDirectory).catch(nullIfMissingFile);
      if (commands && !commands.isDirectory()) return false;
      nativeOutputs = commands ? 1 : 0;
    }

    const projectedChildren = children.get(path);
    const expected = projectedChildren
      ? entries.union(projectedChildren)
      : entries;
    if (
      policy !== "allowRuntimeFiles" &&
      expected.size + nativeOutputs !== (await readdir(destination)).length
    )
      return false;
    for (const entry of expected) {
      if (!(await visit(join(path, entry), entries.has(entry)))) return false;
    }
    return true;
  }
  return visit(".", true);
}

export async function pluginMetadata(
  root: string,
): Promise<{ name: typeof PLUGIN_NAME; version: string }> {
  const manifestPath = join(root, ".codex-plugin", "plugin.json");
  let manifest: unknown;
  try {
    if (!(await lstat(manifestPath)).isFile()) {
      throw new Error("plugin manifest is not a regular file");
    }
    manifest = JSON.parse(await readFile(manifestPath, "utf8"));
  } catch (error) {
    throw new LocalPluginBootstrapError(
      `Invalid Codex plugin directory: ${root}`,
      {
        cause: error,
      },
    );
  }
  if (!isRecord(manifest) || manifest["name"] !== PLUGIN_NAME) {
    throw new LocalPluginBootstrapError(
      "Plugin manifest must have name 'codex-security'.",
    );
  }
  const version = manifest["version"];
  if (typeof version !== "string" || version.trim().length === 0) {
    throw new LocalPluginBootstrapError(
      "Plugin manifest must have a non-empty version.",
    );
  }
  return { name: PLUGIN_NAME, version };
}

/** @deprecated The SDK no longer needs an interpreter. This helper only resolves
 * configuredPath or PYTHON. It does not discover runtimes or verify that the
 * selected executable is Python.
 */
export async function resolvePluginPython(
  options: PluginPythonOptions = {},
): Promise<string> {
  throwIfAborted(options.signal);
  const environment = options.environment ?? process.env;
  const inherited =
    options.configuredPath === undefined
      ? environmentValue(environment, "PYTHON", true)
      : undefined;
  const candidate = options.configuredPath ?? inherited?.trim();
  if (!candidate) {
    throw new PluginPythonUnavailableError(
      "No Python interpreter was configured.",
    );
  }
  const explicit = candidate.includes("/") || candidate.includes("\\");
  if (explicit || options.allowPathLookup !== false) {
    const { roots, callers } = await executableExclusions({
      ...options,
      protectedRoot: options.protectedRoot ?? process.cwd(),
    });
    if (!explicit) {
      // A filesystem-root launch directory also contains the installed tools.
      const hasBoundary = roots.length > 0;
      for (const path of callers) {
        const physical = await realpath(path).catch(() => undefined);
        if (!hasBoundary || !physical || dirname(physical) !== physical)
          roots.push(path);
      }
      roots.push(...(options.discoveryProtectedRoots ?? []));
    }
    // A trailing space can be part of an explicit POSIX filename.
    const candidates =
      inherited &&
      isExplicitPathWithTrailingWhitespace(inherited, process.platform)
        ? [inherited, candidate]
        : [candidate];
    for (const name of candidates) {
      const selected = await resolveTrustedExecutable(
        explicit ? expandHomeForLookup(name, environment) : name.trim(),
        environment,
        roots,
      );
      throwIfAborted(options.signal);
      if (selected) return selected.executable;
    }
  }
  throw new PluginPythonUnavailableError(
    `The configured Python interpreter is unavailable: ${candidate}.`,
  );
}

export function pluginExecutionEnvironment(
  environmentOrLegacyPath: ProcessEnvironment | string = process.env,
  legacyEnvironment: ProcessEnvironment = process.env,
): ProcessEnvironment & { CODEX_CLI_PATH: string } {
  const environment =
    typeof environmentOrLegacyPath === "string"
      ? legacyEnvironment
      : environmentOrLegacyPath;
  return {
    ...environment,
    CODEX_CLI_PATH: resolveCodexCommand(environment).command,
  };
}

export function environmentWithGit(
  environment: ProcessEnvironment,
  git?: InspectedExecutable,
): ProcessEnvironment {
  if (git === undefined) return environment;
  const result = { ...environment };
  for (const name of Object.keys(result)) {
    const normalized = name.toUpperCase();
    if (normalized === "CODEX_SECURITY_GIT" || normalized === "PATH") {
      delete result[name];
    }
  }
  result["CODEX_SECURITY_GIT"] = git.executable ?? "";
  result["PATH"] = git.environment["PATH"] ?? "";
  return result;
}

export async function cleanupSdkDirectory(path: string): Promise<void> {
  // On Windows a child process can temporarily hold a directory handle
  // after exiting. Bun does not implement the retry options on fs.rm.
  await retryWindowsDirectoryOperation(() =>
    rm(path, { recursive: true, force: true }),
  );
}

/** A turn/start reply must agree with any earlier turn/started notification. */
export function appServerTurnId(payload: unknown, expected?: string) {
  const id = asRecord(asRecord(payload)?.["turn"])?.["id"];
  return isNonEmptyString(id) && (expected === undefined || id === expected)
    ? id
    : undefined;
}

/** @internal Write requests without changing how each client sends notifications and replies. */
export function appServerRequests<Params extends object>(
  send: (message: {
    id: string | number;
    method: string;
    params: Params;
  }) => void,
) {
  return (id: string | number, method: string, params: Params) =>
    send({ id, method, params });
}

/** @internal Own the pipes and shutdown of a private Codex app-server. */
export function openCodexStdio(
  child: ChildProcessWithoutNullStreams,
  signal?: AbortSignal,
  onDiagnostic?: (chunk: string) => void,
) {
  const lines = createInterface({ input: child.stdout, crlfDelay: Infinity });
  const errors: { process?: Error; input?: Error; stderr: string } = {
    stderr: "",
  };
  child.once("error", (error) => {
    errors.process = error;
    lines.close();
  });
  child.stdin.on("error", (error) => {
    errors.input ??= error;
    lines.close();
  });
  child.stderr.setEncoding("utf8").on("data", (chunk: string) => {
    errors.stderr += chunk;
    onDiagnostic?.(chunk);
  });
  const closed = new Promise<void>((resolve) =>
    child.once("close", () => resolve()),
  );
  const running = () => child.exitCode === null && child.signalCode === null;
  let closing = false;
  const shutdown = () => {
    if (!closing && !signal?.aborted) return;
    lines.close();
    // A descendant may still hold the pipes after the direct child exits.
    if (running()) return;
    child.stdin.destroy();
    child.stdout.destroy();
    child.stderr.destroy();
  };
  signal?.addEventListener("abort", shutdown, { once: true });
  child.once("exit", shutdown);
  const send = (message: object) =>
    child.stdin.write(`${JSON.stringify(message)}\n`);
  return {
    lines,
    errors,
    send,
    sendRequest: appServerRequests(send),
    async close() {
      closing = true;
      child.stdin.end();
      shutdown();
      if (running()) child.kill();
      const timer = setTimeout(() => {
        if (running()) child.kill("SIGKILL");
      }, 1_000);
      try {
        await closed;
      } finally {
        clearTimeout(timer);
        signal?.removeEventListener("abort", shutdown);
        child.removeListener("exit", shutdown);
      }
    },
  };
}

const disconnectedCodes = [
  "EPIPE",
  "ECONNRESET",
  "ENOTCONN",
  "EOF",
  "ERR_STREAM_DESTROYED",
];

/** Read the captured output and last error when the child emits close. */
export function captureCommandOutput(
  child: ChildProcessWithoutNullStreams,
  control?: Duplex,
  onStdoutLine?: (line: string) => void,
) {
  const output: { stdout: string; stderr: string; error?: Error } = {
    stdout: "",
    stderr: "",
  };
  // The child can reject a request before the parent finishes writing it.
  const inputError = (error: NodeJS.ErrnoException) => {
    if (!disconnectedCodes.includes(error.code ?? "")) output.error = error;
  };
  control?.on("error", inputError);
  child.stdout.setEncoding("utf8").on("data", (chunk) => {
    if (!onStdoutLine) {
      output.stdout += chunk;
      return;
    }
    if (output.error) return;
    const lines = chunk.split("\n");
    lines[0] = output.stdout + lines[0];
    output.stdout = lines.pop()!;
    try {
      for (const line of lines) onStdoutLine(line);
    } catch (error) {
      output.error = error as Error;
    }
  });
  child.stderr.setEncoding("utf8").on("data", (chunk) => {
    output.stderr += chunk;
  });
  child.once("error", (error) => {
    output.error = error;
  });
  child.stdin.on("error", inputError);
  return output;
}

export async function runCodexCommand(
  command: CodexCommand,
  args: readonly string[] | ((executable: string) => readonly string[]),
  environment: ProcessEnvironment,
  input?: string | Uint8Array,
  launchSignal?: AbortSignal | (() => AbortSignal),
  {
    registrationHandshake = false,
    verifyImport,
    onStdoutLine,
    cwd,
  }: {
    registrationHandshake?: boolean;
    verifyImport?: () => Promise<void>;
    onStdoutLine?: (line: string) => void;
    cwd?: string;
  } = {},
): Promise<CodexCommandResult> {
  const campaign = campaignExecutable(command.command, environment);
  const selected = campaign && (await campaign);
  const executable = selected?.executable ?? command.command;
  const commandArgs = typeof args === "function" ? args(executable) : args;
  const signal =
    typeof launchSignal === "function" ? launchSignal() : launchSignal;
  const handshake = registrationHandshake || !!verifyImport;
  const cancellation = handshake ? new AbortController() : undefined;
  const abort = () => cancellation?.abort(signal?.reason);
  const commandSignal = cancellation?.signal ?? signal;
  const child = spawn(
    executablePathForSpawn(executable),
    [...(command.args ?? []), ...commandArgs],
    {
      cwd,
      env: definedEnvironment(selected?.environment ?? environment),
      stdio: handshake
        ? ["pipe", "pipe", "pipe", "pipe"]
        : ["pipe", "pipe", "pipe"],
      windowsHide: true,
      signal: commandSignal,
    },
  );
  const control = child.stdio[3] as Duplex | undefined;
  const output = captureCommandOutput(child, control, onStdoutLine);
  const authorizeTransaction = async (channel: Duplex) => {
    // Keep cancellation active until the host authorizes the transaction.
    if (verifyImport) await verifyImport();
    signal?.removeEventListener("abort", abort);
    if (signal?.aborted) abort();
    else channel.end("!");
  };
  control?.once("data", () => {
    authorizeTransaction(control).catch((error: unknown) => {
      output.error = error instanceof Error ? error : new Error(String(error));
      control.end("x");
    });
  });
  const completion = new Promise<CodexCommandResult>((resolve, reject) => {
    child.once("close", (exitCode) => {
      const { stdout, stderr, error } = output;
      if (error !== undefined) reject(error);
      else resolve({ success: exitCode === 0, exitCode, stdout, stderr });
    });
  });
  let forceTermination: ReturnType<typeof setTimeout> | undefined;
  const settleCanceledChild = () => {
    if (!commandSignal?.aborted) return;
    if (child.exitCode === null && child.signalCode === null) {
      // spawn already sent SIGTERM. Give the command time to exit cleanly.
      forceTermination ??= setTimeout(() => child.kill("SIGKILL"), 1_000);
      return;
    }
    child.stdin.destroy();
    child.stdout.destroy();
    child.stderr.destroy();
    control?.destroy();
  };
  commandSignal?.addEventListener("abort", settleCanceledChild, { once: true });
  child.once("exit", settleCanceledChild);
  if (commandSignal?.aborted) settleCanceledChild();
  if (handshake) {
    signal?.addEventListener("abort", abort, { once: true });
    if (signal?.aborted) abort();
  }
  try {
    child.stdin.end(input);
    return await completion;
  } finally {
    if (handshake) signal?.removeEventListener("abort", abort);
    control?.destroy();
    clearTimeout(forceTermination);
    commandSignal?.removeEventListener("abort", settleCanceledChild);
    child.removeListener("exit", settleCanceledChild);
  }
}

export async function probeCodexSandbox(
  command: CodexCommand,
  environment: ProcessEnvironment,
  signal?: AbortSignal,
): Promise<void> {
  // This preflight covers the Unix sandbox backends.
  if (process.platform === "win32") return;
  // Reuse the resolved Codex executable instead of looking up a probe on PATH.
  const args = (executable: string) => [
    "sandbox",
    "--",
    executable,
    "--version",
  ];
  signal?.throwIfAborted();
  let timeout: AbortSignal | undefined;
  let detail: string;
  try {
    const result = await runCodexCommand(
      command,
      args,
      environment,
      undefined,
      () => {
        // Campaign tool selection happens before the sandbox process starts.
        signal?.throwIfAborted();
        timeout = AbortSignal.timeout(SANDBOX_PROBE_TIMEOUT_MILLISECONDS);
        return signal === undefined
          ? timeout
          : AbortSignal.any([signal, timeout]);
      },
    );
    if (result.success) return;
    detail =
      result.stderr.trim() ||
      result.stdout.trim() ||
      `Codex exited with status ${result.exitCode}.`;
  } catch (error) {
    signal?.throwIfAborted();
    if (timeout?.aborted)
      throw new SandboxUnavailableError(
        `Codex sandbox probe timed out after ${SANDBOX_PROBE_TIMEOUT_MILLISECONDS / 1000} seconds.`,
        { cause: error },
      );
    detail = processErrorDetail(error);
  }
  const guidance =
    process.platform === "linux"
      ? "\nOn Linux this usually means unprivileged user namespaces are restricted (kernel.apparmor_restrict_unprivileged_userns=1 on Ubuntu 24.04 and later), which Bubblewrap needs; inside the container image, use the AppArmor profile and Compose override from the SDK README."
      : "";
  throw new SandboxUnavailableError(
    `Codex could not run a command in its sandbox: ${detail}\nTo reproduce, run '${command.command} ${args(command.command).join(" ")}'.${guidance}`,
  );
}

class RetryablePluginActivationError extends Error {}

function isRetryablePluginActivation(error: unknown): boolean {
  return (
    error instanceof PluginBootstrapError &&
    error.cause instanceof RetryablePluginActivationError
  );
}

async function runPluginCommand(
  command: CodexCommand,
  args: readonly string[],
  environment: ProcessEnvironment,
  signal?: AbortSignal,
): Promise<string> {
  try {
    const run = (argv: readonly string[], cwd?: string) =>
      runCodexCommand(command, argv, environment, undefined, signal, { cwd });
    let result = await run(args);
    const source = args[1] === "marketplace" ? args[3] : undefined;
    if (
      result.exitCode === 1 &&
      source?.includes("#") &&
      result.stderr
        .split(/\r?\n/u)
        .includes("Error: --ref is only supported for git marketplace sources")
    ) {
      // Native Codex parsed a literal hash in the local path as a Git ref.
      result = await run(["plugin", "marketplace", "add", "."], source);
    }
    const { success, exitCode, stdout, stderr } = result;
    if (!success) {
      const detail =
        stderr.trim() ||
        stdout.trim() ||
        `Codex exited with status ${exitCode}.`;
      // The bundled installer emits these headlines when the first rename
      // failed or the previous entry was restored. Windows may localize the error.
      if (
        process.platform === "win32" &&
        args[0] === "plugin" &&
        args[1] === "add" &&
        exitCode === 1 &&
        /^Error: failed to activate (?:updated )?plugin cache entry: [^\r\n]+ \(os error 5\)(?:\r?\n|$)/u.test(
          stderr,
        ) &&
        !stderr.includes("failed to restore previous cache entry")
      )
        throw new RetryablePluginActivationError(detail);
      throw new Error(detail);
    }
    return stdout;
  } catch (error) {
    const detail = processErrorDetail(error);
    throw new PluginBootstrapError(`Codex plugin bootstrap failed: ${detail}`, {
      cause: error,
    });
  }
}

async function discoverPluginRoot(root: string): Promise<string> {
  if (await hasPluginManifest(root)) return await validatePluginRoot(root);
  const children = (await readdir(root, { withFileTypes: true })).filter(
    (entry) => entry.isDirectory(),
  );
  if (children.length === 1) {
    const candidate = join(root, children[0]!.name);
    if (await hasPluginManifest(candidate))
      return await validatePluginRoot(candidate);
  }
  throw new PluginBootstrapError(
    "Plugin ZIP must contain Codex Security at its root or in one top-level directory.",
  );
}

async function validatePluginRoot(root: string): Promise<string> {
  await pluginMetadata(root);
  return await realpath(root);
}

export async function copyPluginTree(
  source: string,
  destination: string,
  signal?: AbortSignal,
): Promise<void> {
  await mkdir(dirname(destination), { recursive: true, mode: 0o700 });
  try {
    await cp(source, destination, {
      recursive: true,
      force: false,
      filter: async (path) => {
        throwIfAborted(signal);
        const metadata = await lstat(path);
        if (
          (!metadata.isDirectory() && !metadata.isFile()) ||
          (await realpath(path)) !== path
        ) {
          throw new PluginBootstrapError(
            `Plugin contains an unsafe source path: ${path}`,
          );
        }
        throwIfAborted(signal);
        return true;
      },
    });
  } catch (error) {
    await rm(destination, { recursive: true, force: true });
    throw error;
  }
}

/** Render only the scan's private copy. Older plugins may lack these workflows. */
export async function omitFindingChains(
  pluginRoot: string,
  signal?: AbortSignal,
): Promise<void> {
  const references = [
    "references",
    "skills/security-references/assets/references",
  ];
  for (const file of [
    ...references.map((dir) => join(dir, "core-scan.md")),
    "skills/finding-discovery/SKILL.md",
    "skills/security-diff-scan/references/compact-phases.md",
  ]) {
    const path = join(pluginRoot, file);
    const source = await readFile(path, { encoding: "utf8", signal }).catch(
      nullIfMissingFile,
    );
    if (source === null) continue;
    const workflow = source.replace(
      /<!-- finding-chains -->.*?<!-- \/finding-chains -->(?:\r?\n){0,2}/gsu,
      "",
    );
    if (workflow !== source) await writeFile(path, workflow, { signal });
  }
  for (const dir of references)
    await rm(join(pluginRoot, dir, "chain-findings.md"), { force: true });
}

async function readExactly(
  fd: number,
  length: number,
  position: number,
  signal?: AbortSignal,
): Promise<Buffer> {
  const buffer = Buffer.alloc(length);
  let offset = 0;
  while (offset < length) {
    throwIfAborted(signal);
    const { bytesRead } = await promisify(readCallback)(
      fd,
      buffer,
      offset,
      length - offset,
      position + offset,
    );
    if (bytesRead === 0) throw new Error("unexpected end of plugin file");
    offset += bytesRead;
  }
  return buffer;
}

function safeArchivePath(value: string): string {
  const parts = value.split("/");
  const normalized = parts
    .filter((part) => part !== "" && part !== ".")
    .join("/");
  if (
    value.length === 0 ||
    value.startsWith("/") ||
    value.startsWith("//") ||
    /^[A-Za-z]:/.test(value) ||
    parts.includes("..") ||
    value.includes("\\") ||
    value.includes("\0") ||
    parts.some(isWindowsUnsafePathComponent) ||
    normalized.length === 0
  ) {
    throw new PluginBootstrapError(
      `Plugin ZIP contains an unsafe path: ${value}`,
    );
  }
  return normalized;
}

/** @internal Compare filesystem identity without depending on path spelling. */
export function sameFile(left: string, right: string): Promise<boolean> {
  // NTFS file IDs can exceed JavaScript's safe integer range.
  return Promise.all([
    stat(left, { bigint: true }),
    stat(right, { bigint: true }),
  ]).then(
    ([leftMetadata, rightMetadata]) => sameInode(leftMetadata, rightMetadata),
    () => false,
  );
}

export function resolveInputPath(
  value: string,
  directory = process.cwd(),
  environment: ProcessEnvironment = process.env,
): AbsolutePath {
  if (value === "~") value = expandHome("~", environment);
  else if (value.startsWith("~/") || value.startsWith("~\\")) {
    const home = expandHome("~", environment);
    const suffix = value.startsWith("~\\")
      ? value.slice(2).split("\\").filter(Boolean).join(sep)
      : value.slice(2);
    value = home === "" ? suffix : `${home}${sep}${suffix}`;
  }
  return resolveTargetPath(value, directory) as AbsolutePath;
}

/** Resolve through the last parent traversal while retaining aliases in the remaining path. */
export async function resolveParentTraversal(
  path: string,
  { allowMissing = false }: { allowMissing?: boolean } = {},
): Promise<string> {
  const parts = path.split(sep);
  const parent = parts.lastIndexOf("..");
  if (parent === -1) return path;
  // Resolve earlier traversals before deciding whether this directory exists.
  // Collapsing the whole path for missing/.. would also collapse link/..
  // without following the link.
  const before =
    parts.slice(0, parent).join(sep) || (isAbsolute(path) ? sep : ".");
  const directory = await resolveParentTraversal(before, { allowMissing });
  if (allowMissing && !(await lstat(directory).catch(nullIfMissingFile)))
    return join(dirname(directory), ...parts.slice(parent + 1));

  const physical = dirname(await realpath(directory));
  const prefix = parts.slice(0, parent + 1).join(sep);
  const check =
    allowMissing && !(await stat(prefix).catch(nullIfMissingFile))
      ? `${directory}${sep}..`
      : prefix;
  if (!(await sameFile(check, physical)))
    throw new InvalidTargetError(`Repository path changed: ${prefix}`);
  return join(physical, ...parts.slice(parent + 1));
}

export function expandHomeForLookup(
  value: string,
  environment: ProcessEnvironment = process.env,
): string {
  const path = value.startsWith("~\\") ? value.replaceAll("\\", "/") : value;
  // Expand only the home prefix; joining the suffix would collapse symlink/.. paths.
  return path.startsWith("~/")
    ? `${expandHome("~", environment)}${sep}${path.slice(2)}`
    : expandHome(path, environment);
}

export function expandHome(
  value: string,
  environment: ProcessEnvironment = process.env,
): string {
  const home = () =>
    (process.platform === "win32"
      ? (environmentValue(environment, "USERPROFILE") ??
        environmentValue(environment, "HOME"))
      : (environmentValue(environment, "HOME") ??
        environmentValue(environment, "USERPROFILE"))) ?? homedir();
  if (value === "~") return home();
  if (value.startsWith("~/")) return join(home(), value.slice(2));
  if (value.startsWith("~\\")) {
    return join(home(), ...value.slice(2).split("\\"));
  }
  return value;
}

function safePrefix(value: string): string {
  return basename(value).replace(/[^A-Za-z0-9._-]/g, "-") || "repository";
}

function processErrorDetail(error: unknown): string {
  if (isRecord(error)) {
    for (const key of ["stderr", "stdout", "message"] as const) {
      const value = error[key];
      if (typeof value === "string" && value.trim()) return value.trim();
      if (value instanceof Uint8Array) {
        const decoded = new TextDecoder().decode(value).trim();
        if (decoded) return decoded;
      }
    }
  }
  return String(error) || "unknown error";
}

/** @internal */
export function workbenchEnvironment(environment: ProcessEnvironment) {
  return {
    ...environment,
    CODEX_SECURITY_STATE_DIR: codexSecurityStateDirectory(environment),
  };
}
