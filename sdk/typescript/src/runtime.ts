import {
  configuredExecutableValue,
  executablePathForSpawn,
  isExplicitPathWithTrailingWhitespace,
  isExecutableFile,
} from "./executable-path.js";
import { retryWindowsRename } from "./retry-windows-rename.js";
export { executablePathForSpawn } from "./executable-path.js";
import {
  contractHelper,
  bundledPluginRoot,
  hasPluginManifest,
} from "./bundled-plugin.js";
export {
  bundledPluginCandidates,
  bundledPluginRoot,
} from "./bundled-plugin.js";
import {
  PLUGIN_PYTHON_PROBE,
  PLUGIN_PYTHON_PROBE_TIMEOUT_MS,
  PLUGIN_PYTHON_READY,
} from "./plugin-python-probe.js";
import {
  definedEnvironment,
  resolveBundledCodexExecutable,
} from "./codex-sdk-environment.js";
import {
  abortable,
  gitProtectionRoots,
  nullIfMissingPath,
  pathAncestors,
  resolveTargetPath,
} from "./targets.js";
import type { AbsolutePath } from "./config-path.js";
import { scanWritePayload, workbenchArgs } from "./workbench-arguments.js";
import { isNonEmptyString, notify } from "./value.js";
import {
  execFile as execFileCallback,
  spawn,
  type ChildProcessWithoutNullStreams,
  type SpawnOptionsWithoutStdio,
} from "node:child_process";
import { isUtf8 } from "node:buffer";
import { isBuiltin } from "node:module";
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
  utimes,
  writeFile,
} from "node:fs/promises";
import { homedir, tmpdir } from "node:os";
import { createRequire } from "node:module";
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
import type { Duplex } from "node:stream";
import { pipeline } from "node:stream/promises";
import { crc32 } from "node:zlib";
import { setTimeout as delay } from "node:timers/promises";
import { fromFdPromise, type ZipFile } from "yauzl";
import { parse } from "smol-toml";
import {
  CodexSecurityError,
  InvalidTargetError,
  OutputDirectoryError,
  OutputDirectoryNotEmptyError,
  OutputInsideProtectedRootError,
  PluginBootstrapError,
  LocalPluginBootstrapError,
  PluginPythonUnavailableError,
  type ProtectedScanPathKind,
  SandboxUnavailableError,
  errorMessage,
  abortReason,
} from "./errors.js";
import {
  writeCodexConfig,
  writePrivateConfig,
  type JsonObject,
} from "./config.js";
import { asRecord, isRecord } from "./record.js";
import {
  campaignExecutable,
  inspectTrustedExecutable,
  isWithin,
  resolveTrustedExecutable,
  type InspectedExecutable,
} from "./trusted-executable.js";
import {
  isWindowsUnsafePathComponent,
  sqliteFilename,
  windowsUnsafePathComponent,
} from "./windows-path.js";

const execFile = promisify(execFileCallback);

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
const MAX_ZIP_ENTRY_SIZE = 128 * 1024 * 1024;
const MAX_ZIP_EXPANDED_SIZE = 512 * 1024 * 1024;
const MODEL_UNSAFE_PATH = /[\u0000-\u001f\u007f-\u009f\u2028\u2029]/u;
const CREDENTIAL_LOCK_NAME = ".codex-security-scan.lock";
const CREDENTIAL_LOCK_DATABASE = ".codex-security-scan.sqlite3";
const CREDENTIAL_LOGOUT_MARKER = ".codex-security-logged-out";
const KEYRING_LOGIN = ".codex-security-keyring-login";
const CREDENTIAL_LOCK_HEARTBEAT_MILLISECONDS = 5_000;
const CREDENTIAL_LOCK_POLL_MILLISECONDS = 25;
const INCOMPLETE_CREDENTIAL_LOCK_MILLISECONDS = 30_000;
const MAX_PROCESS_ID = 2_147_483_647;
const SANDBOX_PROBE_TIMEOUT_MILLISECONDS = 10_000;
const PLUGIN_HELPER_SECRET_ENVIRONMENT_VARIABLES = new Set([
  "OPENAI_API_KEY",
  "CODEX_API_KEY",
  "OPENROUTER_API_KEY",
  "FIREWORKS_API_KEY",
  // Existing installations may still export the retired provider's key.
  "CHEAPER_INFERENCE_API_KEY",
  "HF_TOKEN",
]);
const ARTIFACT_WRITER = `
from pathlib import Path
from runpy import run_path
import json
import sys

module = run_path(sys.argv[1])
root = Path(sys.argv[2])
if len(sys.argv) == 3:
    path, (dev, ino) = module["scan_root_identity"](root)
    print(json.dumps([str(path), str(dev), str(ino)], ensure_ascii=False))
    sys.exit()

try:
    module["write_scan_local_bytes"](
        root,
        sys.argv[5],
        sys.stdin.buffer.read(),
        expected_root_identity=(int(sys.argv[3]), int(sys.argv[4])),
    )
except (module["ContractError"], OSError) as error:
    raise SystemExit(str(error))
`.trim();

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

export interface PluginPythonOptions {
  configuredPath?: string;
  environment?: ProcessEnvironment;
  homeDirectory?: string;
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
  python: string;
  pluginRoot: string;
  environment: ProcessEnvironment;
  stateDirectory?: string;
  protectedRoot?: string | readonly string[];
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
    const canonical = await realpath(path);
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
  const canonical = await realpath(path);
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

export interface RuntimeDatabase {
  exec(sql: string): unknown;
  prepare(sql: string): {
    all(...parameters: (string | number)[]): unknown[];
    finalize?(): void;
  };
  close(): void;
}

export function sqliteDatabaseOpener(
  access: "read-existing" | "read-write" = "read-write",
) {
  const require = createRequire(import.meta.url);
  const bun = process.versions["bun"] !== undefined;
  const Database = (
    bun ? require("bun:sqlite").Database : require("node:sqlite").DatabaseSync
  ) as new (filename: string, options?: object) => RuntimeDatabase;

  return (path: string): RuntimeDatabase => {
    const filename = sqliteFilename(path);
    if (access === "read-write") return new Database(filename);
    // Apple's SQLite requires write access to initialize missing WAL sidecars.
    // The history reader sets PRAGMA query_only on this existing-file connection.
    return new Database(
      filename,
      bun
        ? {
            readonly: process.platform !== "darwin",
            readwrite: process.platform === "darwin",
            create: false,
          }
        : { readOnly: true },
    );
  };
}

function sqliteBusy(error: unknown): boolean {
  return (
    isRecord(error) &&
    (error["errcode"] === 5 || error["code"] === "SQLITE_BUSY")
  );
}

export async function acquireScanExecutionLock(
  stateDirectory: string,
  scanDirectory: string,
): Promise<() => void> {
  const directory = join(stateDirectory, "scan-locks");
  await mkdir(directory, { recursive: true, mode: 0o700 });
  requirePrivateOutputDirectory(await stat(directory), directory);
  const identity = createHash("sha256").update(scanDirectory).digest("hex");
  const path = join(directory, `${identity}.sqlite3`);
  const database = sqliteDatabaseOpener()(path);
  try {
    if (process.platform !== "win32") await chmod(path, 0o600);
    database.exec("PRAGMA busy_timeout = 0");
    database.exec("BEGIN EXCLUSIVE");
  } catch (error) {
    database.close();
    if (sqliteBusy(error)) {
      throw new CodexSecurityError(
        "This scan is already running in another CLI or SDK call.",
      );
    }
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
  throwIfSignalAborted(signal);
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
  const existingDatabaseMetadata = await lstat(databasePath).catch(
    nullIfMissingFileError,
  );
  if (existingDatabaseMetadata !== null) {
    requireCredentialLockDatabaseFile(existingDatabaseMetadata, databasePath);
  }
  const openDatabase = sqliteDatabaseOpener();
  // Let SQLite create a missing guard so no separate descriptor can close after
  // another connection acquires its process-owned POSIX lock. Keep the guard
  // across releases so every contender locks the same inode.
  const database = openDatabase(databasePath);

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
      throwIfSignalAborted(signal);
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
      if ((await lstat(lock).catch(nullIfMissingFileError)) === null) {
        await checkHome();
        try {
          await mkdir(lock, { mode: 0o700 });
          break;
        } catch (error) {
          if (nodeErrorCode(error) !== "EEXIST") throw error;
        }
      }
      if (!(await recoverStaleCredentialHomeLock(lock))) await poll();
      throwIfSignalAborted(signal);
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

    const heartbeat = setInterval(async () => {
      try {
        const now = new Date();
        await utimes(lock, now, now);
      } catch {}
    }, CREDENTIAL_LOCK_HEARTBEAT_MILLISECONDS);
    heartbeat.unref();

    let released = false;
    return async () => {
      if (released) return;
      released = true;
      try {
        await checkHome();
        const owner = JSON.parse(await readFile(ownerPath, "utf8")) as {
          token?: unknown;
        };
        if (owner.token !== token) {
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
  const metadata = await lstat(lock).catch(nullIfMissingFileError);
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

function sameInode(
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

async function credentialHomeConfig(home: string): Promise<JsonObject> {
  const contents = await readFile(join(home, "config.toml"), "utf8").catch(
    nullIfMissingFileError,
  );
  return parse(contents ?? "", { integersAsBigInt: "asNeeded" }) as JsonObject;
}

/** Native Codex defaults to file storage when the managed home has no setting. */
async function credentialStore(home: string): Promise<unknown> {
  return (
    (await credentialHomeConfig(home))["cli_auth_credentials_store"] ?? "file"
  );
}

async function hasCredentialFile(home: string): Promise<boolean> {
  const file = await lstat(join(home, "auth.json")).catch(
    nullIfMissingFileError,
  );
  return file?.isFile() === true;
}

function savedKeyringHistory(home: string) {
  return readFile(join(home, KEYRING_LOGIN), "utf8").catch(
    nullIfMissingFileError,
  );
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
  config: JsonObject,
): Promise<void> {
  const old = await credentialStore(home);
  if (
    canUseKeyring(old) ||
    canUseKeyring(config["cli_auth_credentials_store"])
  ) {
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
  onLoggedOut?: () => void,
): Promise<T> {
  const localPath = join(home, "auth.json");
  const shared = await hasSeparateAmbientLink(localPath, ambientHome);
  let recorded = false;
  const recordLogout = async () => {
    if (recorded) return;
    await setCodexSecurityCredentialLogout(home, true);
    if (shared) await rm(localPath);
    onLoggedOut?.();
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
    nullIfMissingFileError,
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
  const metadata = await lstat(path).catch(nullIfMissingFileError);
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
  let existing: JsonObject;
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
  const workspaceUrl = existing["chatgpt_base_url"];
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
      const metadata = await lstat(root).catch(nullIfMissingFileError);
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
  const metadata = await lstat(path).catch(nullIfMissingFileError);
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

async function bundledWorkbenchStateDirectory(
  options: Omit<WorkbenchCommandOptions, "python">,
): Promise<string | undefined> {
  if (!(await sameFile(options.pluginRoot, await bundledPluginRoot()))) return;
  const state =
    options.stateDirectory ?? codexSecurityStateDirectory(options.environment);
  const path = await realpath(state, { encoding: "buffer" }).catch(
    nullIfMissingFileError,
  );
  // Python can open state directories whose resolved POSIX names contain raw bytes.
  if (path && !isUtf8(path)) return;
  return path?.toString() ?? state;
}

const WORKBENCH_ARGUMENTS_PROGRAM = String.raw`
import json, sys
sys.argv[2:] = json.loads(sys.stdin.buffer.readline())
`;
const WORKBENCH_SCRIPT_PROGRAM = String.raw`
import runpy, sys
sys.argv = sys.argv[1:]
runpy.run_path(sys.argv[0], run_name="__main__")
`;

const WORKBENCH_REGISTRATION_PROGRAM = String.raw`
import os, runpy, sys
sys.argv = sys.argv[1:]
def before_output_change():
    with os.fdopen(3, "r+b", buffering=0) as control:
        control.write(b"?")
        if control.read(1) != b"!":
            raise SystemExit("Scan registration canceled before changing the output.")
sys._codex_security_before_output_change = before_output_change
if "--archive-existing" in sys.argv[1:] and "--archived-scan-dir" not in sys.argv[1:]:
    # Released workbenches accept this callback before moving an existing output.
    runpy.run_path(sys.argv[0])["main"](before_archive=before_output_change)
else:
    # A selected plugin keeps its script entrypoint, argv, stdin and stdout.
    runpy.run_path(sys.argv[0], run_name="__main__")
`;

// Recognize the SDK's registration envelope. Let external plugins and
// unknown command switches use the existing workbench protocol.
function registrationFlags(args: readonly string[]) {
  const flags: {
    archiveExisting?: true;
    parentScanId?: string;
    archivedScanDir?: string;
  } = {};
  for (let i = 6; i < args.length; i++) {
    const flag = args[i];
    if (flag === "--archive-existing" && !flags.archiveExisting) {
      flags.archiveExisting = true;
      continue;
    }
    const value = args[++i];
    if (!value || value.startsWith("-")) return;
    if (flag === "--parent-scan-id" && !flags.parentScanId)
      flags.parentScanId = value;
    else if (flag === "--archived-scan-dir" && !flags.archivedScanDir)
      flags.archivedScanDir = value;
    else return;
  }
  return flags;
}

export async function runWorkbench(
  options: Omit<WorkbenchCommandOptions, "python"> & {
    python?: string;
    skipBundledHistory?: boolean;
  },
  args: readonly string[],
  input?: string,
): Promise<JsonObject> {
  if (
    args[0] === "register-cli-scan" &&
    args.length >= 6 &&
    args[1] === "--repository" &&
    args[3] === "--scan-dir" &&
    args[5] === "--registration-json-stdin" &&
    input !== undefined &&
    process.platform === "linux" &&
    !process.versions["bun"] &&
    !options.skipBundledHistory
  ) {
    const flags = registrationFlags(args);
    const stateDirectory =
      flags && (await bundledWorkbenchStateDirectory(options));
    if (flags && stateDirectory !== undefined) {
      const result = await runWorkbench(
        { ...options, python: undefined, stateDirectory },
        ["register-cli-scan"],
        JSON.stringify({
          repository: args[2],
          scanDir: args[4],
          registration: input,
          ...flags,
          configuredState:
            options.stateDirectory ??
            codexSecurityStateDirectory(options.environment),
          confirmOutput:
            flags.archiveExisting &&
            !flags.archivedScanDir &&
            options.signal !== undefined,
        }),
      );
      if (result["requiresPython"] !== true) return result;
      options.signal?.throwIfAborted();
    }
  }
  if (
    (input === undefined || args[0] === "save-scan-comparison") &&
    !options.skipBundledHistory &&
    (usesScanHistory(args[0]) ||
      (args.length > 1 && isScanComparison(args[0])) ||
      (args[0] === "list-global-findings" && args[1] === "--target-id"))
  ) {
    // The SDK has already pinned Python for registration. Keep that
    // interpreter for operations the bundled helper cannot handle.
    const { python: _python, ...native } = options;
    const result = await tryBundledScanHistory(native, args, input);
    if (result !== undefined) return result;
  }
  const script = join(options.pluginRoot, "scripts", "workbench_db.py");
  const signal = options.signal;
  // Explicitly selected external plugins retain their own workbench protocol.
  const nativeLocalDedupe =
    args[0] === "local-dedupe" &&
    (await sameFile(options.pluginRoot, await bundledPluginRoot()));
  const run = async (
    arguments_: readonly string[],
    input?: string,
    registrationHandshake = false,
  ): Promise<string> => {
    const scanHistory =
      (usesScanHistory(arguments_[0]) ||
        isScanComparison(arguments_[0]) ||
        arguments_[0] === "register-cli-scan" ||
        arguments_[0] === "export-findings" ||
        arguments_[0] === "list-findings" ||
        arguments_[0] === "list-global-findings" ||
        arguments_[0] === "get-scan-progress" ||
        (arguments_[0] === "finding-issues" &&
          options.stateDirectory !== undefined)) &&
      arguments_.length === 1 &&
      input !== undefined &&
      options.python === undefined &&
      !process.versions["bun"] &&
      (await sameFile(options.pluginRoot, await bundledPluginRoot()));
    const native =
      scanHistory ||
      nativeLocalDedupe ||
      [
        "database-info",
        "store-findings",
        "list-stored-findings",
        "store-external-findings",
        "read-external-findings",
        "list-external-imports",
        "record-external-finding-publications",
        "list-external-finding-publications",
        "find-potential-duplicates",
        "store-dedupe-groups",
        "list-dedupe-groups",
        "dashboard",
        "finding-workflow-review",
        "finding-workflow-state",
        "severity-classification",
        "read-severity-classification",
      ].includes(arguments_[0] ?? "") ||
      ((arguments_[0] === "set-scan-thread" ||
        arguments_[0] === "set-scan-cost-limit") &&
        arguments_.length === 1 &&
        input !== undefined);
    const node =
      native && process.versions["bun"]
        ? await resolveTrustedExecutable("node", options.environment, [
            process.cwd(),
            options.currentDirectory ?? process.cwd(),
            ...(typeof options.protectedRoot === "string"
              ? [options.protectedRoot]
              : (options.protectedRoot ?? [])),
          ])
        : undefined;
    if (node === null) {
      throw new Error("Node.js is not available on a trusted PATH.");
    }
    const command = native
      ? (node?.executable ?? process.execPath)
      : (options.python ??= await resolvePluginPython({
          environment: options.environment,
          protectedRoot: options.protectedRoot,
          currentDirectory: options.currentDirectory,
          signal: options.signal,
        }));
    if (command === NO_SCAN_PYTHON)
      throw new PluginPythonUnavailableError(
        `The workbench operation ${arguments_[0]} requires a trusted Python interpreter. Set pythonPath, --python or PYTHON.`,
      );
    const stateDirectory = native
      ? (options.stateDirectory ??
        codexSecurityStateDirectory(options.environment))
      : undefined;
    const result = await runCodexCommand(
      { command },
      native
        ? [
            ...(scanHistory || arguments_[0] === "set-scan-cost-limit"
              ? ["--disable-warning=ExperimentalWarning"]
              : []),
            join(options.pluginRoot, "mcp", "helpers.mjs"),
            ...arguments_,
          ]
        : [
            "-I",
            "-X",
            "utf8",
            "-B",
            "-c",
            WORKBENCH_ARGUMENTS_PROGRAM +
              (registrationHandshake
                ? WORKBENCH_REGISTRATION_PROGRAM
                : WORKBENCH_SCRIPT_PROGRAM),
            script,
          ],
      pluginHelperEnvironment({
        ...(node?.environment ?? options.environment),
        // Older plugins ignore this request and keep returning inline findings.
        ...(arguments_[0] === "list-unmatched-scan-pairs"
          ? { CODEX_SECURITY_MATCHING_PLAN_FORMAT: "compact" }
          : {}),
        // Python's compressed-rollout reader needs the selected Node even when
        // this SDK was launched by absolute path without Node on PATH.
        ...(!native &&
        !process.versions["bun"] &&
        environmentValue(options.environment, "CODEX_MCP_NODE_PATH") ===
          undefined
          ? { CODEX_MCP_NODE_PATH: process.execPath }
          : {}),
      }),
      // The SDK owns configuration normalization; the helper receives its resolved location.
      preserveJson
        ? `{"stateDirectory":${JSON.stringify(stateDirectory)},"payload":${input ?? "null"}}`
        : native
          ? JSON.stringify(
              arguments_[0] === "database-info"
                ? stateDirectory
                : {
                    stateDirectory,
                    payload:
                      input === undefined ? undefined : JSON.parse(input),
                  },
            )
          : input,
      signal,
      {
        registrationHandshake,
        // Frame Python arguments on stdin to preserve NUL and long diagnostics.
        stdinPrefix: native
          ? undefined
          : `${JSON.stringify(arguments_.map((argument) => argument.toWellFormed()))}\n`,
      },
    );
    if (!result.success) {
      throw new Error(
        result.stderr.trim() ||
          result.stdout.trim() ||
          `Workbench exited with status ${result.exitCode}.`,
      );
    }
    return result.stdout;
  };
  let preserveJson =
    nativeLocalDedupe ||
    args[0] === "finding-workflow-review" ||
    args[0] === "finding-workflow-state";
  let stdout: string;
  try {
    // Validate one JSON document before framing its unchanged source as payload.
    if (preserveJson && input !== undefined) JSON.parse(input);
    if (
      args[0] === "finding-workflow" &&
      !process.versions["bun"] &&
      input !== undefined &&
      !options.skipBundledHistory
    ) {
      const stateDirectory = await bundledWorkbenchStateDirectory(options);
      if (stateDirectory !== undefined) {
        if (["get-review", "save-review"].includes(JSON.parse(input)?.action)) {
          options = { ...options, stateDirectory };
          args = ["finding-workflow-review"];
          preserveJson = true;
        } else if (process.platform === "linux" && isBuiltin("node:sqlite")) {
          const result = await runWorkbench(
            { ...options, stateDirectory },
            ["finding-workflow-state"],
            input,
          );
          if (result["requiresPython"] !== true) return result;
          signal?.throwIfAborted();
        }
      }
    }
    const registrationHandshake =
      signal !== undefined &&
      args[0] === "register-cli-scan" &&
      (process.platform === "win32" ||
        args.length === 1 ||
        (args.includes("--archive-existing") &&
          !args.includes("--archived-scan-dir")));
    try {
      stdout = await run(args, input, registrationHandshake);
    } catch (error) {
      const focusedIndex = args.indexOf("--after-scan-id");
      if (
        args[0] !== "list-unmatched-scan-pairs" ||
        focusedIndex === -1 ||
        !/unrecognized arguments: --after-scan-id(?:\s+\S+)?$/u.test(
          processErrorDetail(error),
        )
      )
        throw error;
      options.signal?.throwIfAborted();
      const legacyArgs = [...args];
      legacyArgs.splice(focusedIndex, 2);
      stdout = await run(legacyArgs, input, registrationHandshake);
    }
  } catch (error) {
    if (options.signal?.aborted) throw error;
    const detail = processErrorDetail(error);
    const failure =
      options.failureMessage ?? "Could not run the Codex Security workbench";
    throw new CodexSecurityError(`${failure}: ${detail}`, { cause: error });
  }
  let result: unknown;
  try {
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
  return result as JsonObject;
}

function scanListPayload(args: readonly string[]): JsonObject | undefined {
  const payload: JsonObject = {};
  for (let i = 1; i < args.length; i++) {
    const flag = args[i];
    if (flag === "--prefer-worktree") {
      payload["preferWorktree"] = true;
      continue;
    }
    const value = args[++i];
    if (value === undefined) return;
    if (flag === "--repository" || flag === "--scan-root") {
      // Leave unresolved parent traversal to Python so symlink/.. keeps its meaning.
      if (process.platform === "win32" || value !== resolve(value)) return;
      if (flag === "--repository" && process.platform !== "linux") return;
      payload[flag === "--repository" ? "repository" : "scanRoot"] =
        value.toWellFormed();
    } else if (flag === "--status" && value === "complete") {
      payload["status"] = value;
    } else if (
      flag === "--sort" &&
      (value === "started_desc" || value === "started_asc")
    ) {
      payload["sort"] = value;
    } else if (flag === "--limit" && /^[1-9]\d*$/u.test(value)) {
      const limit = Number(value);
      if (!Number.isSafeInteger(limit)) return;
      payload["limit"] = limit;
    } else return;
  }
  if (
    "repository" in payload ||
    (args.length === 3 && ("status" in payload || "scanRoot" in payload))
  )
    return payload;
}

// The CLI and SDK page findings by scan, repository or saved target.
function findingsPayload(args: readonly string[]): JsonObject | undefined {
  const payload: JsonObject = {};
  for (let i = 1; i < args.length; i += 2) {
    const flag = args[i],
      value = args[i + 1];
    if (value === undefined || value.startsWith("-")) return;
    if (flag === "--scan-id" && args[0] === "list-findings") {
      payload["scanId"] = value.toWellFormed();
    } else if (flag === "--repository" || flag === "--target-id") {
      if (args[0] !== "list-global-findings") return;
      if (
        process.platform !== "linux" ||
        "repository" in payload ||
        "targetId" in payload
      )
        return;
      if (flag === "--repository" && value !== resolve(value)) return;
      payload[flag === "--repository" ? "repository" : "targetId"] =
        value.toWellFormed();
    } else if (flag === "--status" && value === "open") {
      payload["status"] = value;
    } else if (
      (flag === "--offset" || flag === "--limit") &&
      /^\d+$/u.test(value)
    ) {
      const n = Number(value);
      if (!Number.isSafeInteger(n) || (flag === "--limit" && !n)) return;
      payload[flag.slice(2)] = n;
    } else return;
  }
  if (args[0] === "list-findings" && !("scanId" in payload)) return;
  return payload;
}

// Support the same commands at both steps: translate SDK argv to a payload,
// then dispatch the single-command JSON request to the bundled helper.
const scanHistoryCommands = new Set([
  "set-finding-triage",
  "get-cli-scan-resume",
  "restore-cli-scan-archive",
  "get-scan-feedback",
  "get-scan",
  "get-deep-scan",
  "list-scans",
  "get-scan-recipe",
  "read-scan-usage",
  "write-scan-draft",
  "cancel-scan",
  "fail-scan",
  "finalize-scan-usage",
  "update-progress",
]);

function usesScanHistory(command: string | undefined) {
  return isScanCompletion(command) || scanHistoryCommands.has(command ?? "");
}

function isScanCompletion(command: string | undefined) {
  return (
    command === "complete-scan" ||
    command === "prepare-scan-completion" ||
    command === "complete-budget-exhausted-scan"
  );
}

export function isScanComparison(command: string | undefined) {
  return (
    command === "compare-scans" ||
    command === "list-unmatched-scan-pairs" ||
    command === "save-scan-comparison"
  );
}

// Parse only the supported flags. Keep matches JSON as source text so the
// workbench can reproduce the bytes Python hashes for reverse guards.
function comparisonPayload(
  args: readonly string[],
  input?: string,
): JsonObject | undefined {
  if (process.platform === "win32") return;
  const plan = args[0] === "list-unmatched-scan-pairs",
    save = args[0] === "save-scan-comparison";
  const payload: JsonObject = {};
  const seen = new Set<string>();
  for (let i = 1; i < args.length; i++) {
    const flag = args[i]!;
    if (seen.has(flag)) return;
    seen.add(flag);
    if (plan && flag === "--force") payload["force"] = true;
    else if (save && flag === "--save-if-missing")
      payload["saveIfMissing"] = true;
    else if (save && flag === "--matches-json-stdin") {
      if (input === undefined) return;
      payload["matchesJson"] = input;
    } else if (!save && !plan && flag === "--require-matches")
      payload["requireMatches"] = true;
    else if (!save && !plan && flag === "--include-matching-inputs") {
      const mode = args[i + 1];
      payload["includeMatchingInputs"] =
        mode === "always" || mode === "if-missing" ? args[++i]! : "always";
    } else {
      const value = args[++i];
      if (value === undefined || value.startsWith("-") || !value.isWellFormed())
        return;
      if (plan && flag === "--repository") {
        if (process.platform !== "linux" || resolve(value) !== value) return;
        payload["repository"] = value;
      } else if (flag === "--after-scan-id") payload["afterScanId"] = value;
      else if (!plan && flag === "--before-scan-id")
        payload["beforeScanId"] = value;
      else if (save && flag === "--matches-json" && input === undefined)
        payload["matchesJson"] = value;
      else if (save && flag === "--expected-reverse-hash")
        payload["expectedReverseHash"] = value;
      else return;
    }
  }
  if (plan) return payload["repository"] ? payload : undefined;
  if (!payload["beforeScanId"] || !payload["afterScanId"]) return;
  if (
    save &&
    (!("matchesJson" in payload) ||
      ("saveIfMissing" in payload && "expectedReverseHash" in payload))
  )
    return;
  return payload;
}

export async function tryBundledScanHistory(
  options: Omit<WorkbenchCommandOptions, "python" | "pluginRoot"> & {
    pluginRoot?: string;
  },
  args: readonly string[],
  input?: string,
): Promise<JsonObject | undefined> {
  if (process.versions["bun"]) return;
  let [command, flag, value] = args;
  let payload: JsonObject | undefined;
  if (
    input !== undefined &&
    command !== "save-scan-comparison" &&
    command !== "finding-workflow" &&
    command !== "finding-issues"
  )
    return;
  if (command === "finding-issues" || command === "finding-workflow") {
    if (
      process.platform !== "linux" ||
      !isBuiltin("node:sqlite") ||
      args.length !== 1 ||
      input === undefined
    )
      return;
    payload = JSON.parse(input) as JsonObject;
    if (command === "finding-workflow") {
      if (payload?.["action"] !== "get") return;
      command = "finding-workflow-state";
    }
  } else if (isScanCompletion(command)) {
    // Keep unsupported argv and future protocol extensions with the selected plugin.
    if (
      process.platform !== "linux" ||
      flag !== "--scan-id" ||
      !value ||
      value.startsWith("-")
    )
      return;
    payload = { scanId: value };
    const budget = command === "complete-budget-exhausted-scan";
    if (args.length !== 3 || budget) {
      if (
        command === "prepare-scan-completion" ||
        args[3] !== "--cost-json" ||
        !args[4] ||
        args[4].startsWith("-")
      )
        return;
      payload["costJson"] = args[4];
      if (budget && args.length === 6 && args[5]?.startsWith("--message="))
        payload["message"] = args[5].slice("--message=".length).toWellFormed();
      else if (args.length !== 5) return;
    }
  } else if (command === "export-findings") {
    if (
      process.platform !== "linux" ||
      args.length !== 6 ||
      flag !== "--scan-id" ||
      !value ||
      value.startsWith("-") ||
      args[3] !== "--artifact" ||
      (args[4] !== "findings" && args[4] !== "threat-model") ||
      args[5] !== "--validate-only"
    )
      return;
    payload = {
      scanId: value,
      artifact: args[4],
      validateOnly: true,
      includeDigest: true,
    };
  } else if (isScanComparison(command)) {
    payload = comparisonPayload(args, input);
    if (!payload) return;
  } else if (command === "write-scan-draft") {
    if (process.platform !== "linux" || !isBuiltin("node:sqlite")) return;
    payload = scanWritePayload(args);
    if (!payload) return;
  } else if (command === "set-finding-triage") {
    // The CLI records a false-positive decision using a single quoted note.
    if (
      process.platform !== "linux" ||
      args.length !== 8 ||
      flag !== "--occurrence-id" ||
      !value ||
      value.startsWith("-") ||
      args[3] !== "--status" ||
      args[4] !== "closed" ||
      args[5] !== "--close-reason" ||
      args[6] !== "false_positive" ||
      !args[7]?.startsWith("--note=")
    )
      return;
    payload = {
      occurrenceId: value.toWellFormed(),
      status: "closed",
      closeReason: "false_positive",
      note: args[7].slice("--note=".length).toWellFormed(),
    };
  } else if (command === "restore-cli-scan-archive") {
    if (
      process.platform !== "linux" ||
      flag !== "--scan-dir" ||
      !value ||
      args[3] !== "--archived-scan-dir" ||
      !args[4]
    )
      return;
    payload = {
      scanDir: value,
      archivedScanDir: args[4],
      configuredState:
        options.stateDirectory ??
        codexSecurityStateDirectory(options.environment),
    };
    if (args[5] === "--previous-scan-id" && args.length === 7)
      payload["previousScanId"] = args[6]!;
    else if (args[5] !== "--previous-scan-absent" || args.length !== 6) return;
  } else if (
    command === "get-scan-recipe" ||
    command === "get-scan-feedback" ||
    command === "get-cli-scan-resume"
  ) {
    if (command === "get-cli-scan-resume" && process.platform !== "linux")
      return;
    const allowUnavailable =
      command === "get-cli-scan-resume" &&
      args.at(-1) === "--allow-unavailable";
    if (allowUnavailable) args = args.slice(0, -1);
    if (command === "get-scan-feedback" && process.platform !== "linux") return;
    const scanId =
      args.length === 3 && flag === "--scan-id" && !value?.startsWith("-")
        ? value
        : args.length === 2 && flag?.startsWith("--scan-id=")
          ? flag.slice("--scan-id=".length)
          : undefined;
    if (scanId === undefined) return;
    payload = {
      scanId: scanId.toWellFormed(),
      ...(allowUnavailable ? { allowUnavailable } : {}),
    };
  } else if (
    command === "list-scans" ||
    command === "list-findings" ||
    command === "list-global-findings"
  ) {
    payload =
      command === "list-scans" ? scanListPayload(args) : findingsPayload(args);
    if (payload === undefined) return;
  } else if (flag === "--scan-id" && value && !value.startsWith("-")) {
    const scanId = value.toWellFormed();
    if (command === "cancel-scan" || command === "fail-scan") {
      if (
        process.platform !== "linux" ||
        !isBuiltin("node:sqlite") ||
        !isExecutableFile("/usr/bin/flock")
      )
        return;
      payload = { scanId };
      let next = 3;
      if (command === "fail-scan") {
        const message = args[next++];
        if (!message?.startsWith("--message=")) return;
        payload["message"] = message.slice("--message=".length).toWellFormed();
      }
      if (
        args.length === next + 2 &&
        args[next] === "--cost-json" &&
        !args[next + 1]!.startsWith("-")
      )
        payload["costJson"] = args[next + 1]!.toWellFormed();
      else if (args.length !== next) return;
    } else if (
      command === "get-deep-scan" ||
      command === "read-scan-usage" ||
      command === "finalize-scan-usage"
    ) {
      if (
        process.platform !== "linux" ||
        !isBuiltin("node:sqlite") ||
        args[3] !== "--thread-id" ||
        args[4] === undefined ||
        args[4].startsWith("-")
      )
        return;
      payload = { scanId, threadId: args[4].toWellFormed() };
      if (command === "get-deep-scan") {
        if (args.length !== 5) return;
      } else if (command === "read-scan-usage") {
        if (
          args.length === 7 &&
          args[5] === "--validation-thread-id" &&
          !args[6]!.startsWith("-")
        )
          payload["validationThreadId"] = args[6]!.toWellFormed();
        else if (args.length !== 5) return;
      } else {
        if (
          !isExecutableFile("/usr/bin/flock") ||
          args[5] !== "--turn-id" ||
          args[6] === undefined ||
          args[6].startsWith("-")
        )
          return;
        payload["turnId"] = args[6].toWellFormed();
        if (
          args.length === 9 &&
          args[7] === "--turn-status" &&
          ["completed", "failed", "interrupted"].includes(args[8]!)
        )
          payload["turnStatus"] = args[8]!;
        else if (args.length !== 7) return;
      }
    } else if (
      command === "get-scan" &&
      args.length === 4 &&
      args[3] === "--progress-only"
    ) {
      command = "get-scan-progress";
      payload = { scanId };
    } else if (command === "get-scan" && process.platform === "linux") {
      if (args.length === 3) payload = { scanId };
      else if (args.length === 4 && args[3] === "--check-target")
        payload = { scanId, checkTarget: true };
      else if (args.length === 4 && args[3] === "--include-coverage-details")
        payload = { scanId, includeCoverageDetails: true };
      else if (
        args[3] === "--occurrence-id" &&
        args[4] &&
        !args[4].startsWith("-")
      ) {
        const occurrenceId = args[4].toWellFormed();
        if (args.length === 5) payload = { scanId, occurrenceId };
        else if (
          args.length === 9 &&
          args[5] === "--request-id" &&
          args[7] === "--action-token"
        )
          payload = {
            scanId,
            occurrenceId,
            requestId: args[6]!,
            actionToken: args[8]!,
          };
        else return;
      } else return;
    } else if (
      command === "update-progress" &&
      args.length === 6 &&
      args[3] === "--phase" &&
      args[4] === "threat_model" &&
      args[5] === "--model-update"
    )
      payload = { scanId, modelUpdate: true, phase: args[4] };
    else if (
      command === "update-progress" &&
      args.length === 4 &&
      args[3] === "--refresh-scope-file-count" &&
      process.platform === "linux"
    )
      payload = { scanId, refreshScopeFileCount: true };
    else return;
  } else return;
  const bundled = {
    ...options,
    pluginRoot: options.pluginRoot ?? (await bundledPluginRoot()),
  };
  const stateDirectory = await bundledWorkbenchStateDirectory(bundled);
  if (stateDirectory === undefined) return;
  const result = await runWorkbench(
    { ...bundled, stateDirectory },
    [command],
    JSON.stringify(payload),
  );
  if (result["requiresPython"] === true) return;
  return result;
}

export async function setScanThread(
  workbench: typeof runWorkbench,
  options: Parameters<typeof runWorkbench>[0],
  binding: {
    scanId: string;
    threadId: string;
    timeBudgetStartedAt?: string | undefined;
  },
): Promise<JsonObject> {
  const command = "set-scan-thread";
  const stateDirectory = process.versions["bun"]
    ? undefined
    : await bundledWorkbenchStateDirectory(options);
  return stateDirectory === undefined
    ? workbench(options, workbenchArgs(command, binding))
    : workbench(
        { ...options, stateDirectory },
        [command],
        JSON.stringify(binding),
      );
}

export async function setScanCostLimit(
  workbench: typeof runWorkbench,
  options: Parameters<typeof runWorkbench>[0],
  limit: { scanId: string; maxCostUsd: number },
): Promise<JsonObject> {
  const command = "set-scan-cost-limit";
  const stateDirectory =
    process.platform === "linux" &&
    !process.versions["bun"] &&
    isBuiltin("node:sqlite") &&
    isExecutableFile("/usr/bin/flock")
      ? await bundledWorkbenchStateDirectory(options)
      : undefined;
  return stateDirectory === undefined
    ? workbench(options, workbenchArgs(command, limit))
    : workbench(
        { ...options, stateDirectory },
        [command],
        JSON.stringify(limit),
      );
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
): Promise<void> {
  const directories = [dirname(requested)];
  const visited = new Set<string>();
  while (directories.length > 0) {
    let directory = directories.pop()!;
    while (dirname(directory) !== directory && !visited.has(directory)) {
      visited.add(directory);
      if (
        (await lstat(directory).catch(nullIfMissingFileError))?.isSymbolicLink()
      ) {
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

export async function prepareScanArtifactRestorer(
  options: WorkbenchCommandOptions,
  scanDirectory: string,
  purpose: "rollback" | "publish" = "rollback",
): Promise<ScanArtifactRestorer> {
  let helperPath: string;
  let restoreNative: ScanArtifactRestorer["restore"] | undefined;
  let root: string;
  const loadHelper = () => contractHelper(root).catch(() => null);
  let identity: [canonicalPath: string, dev: string, ino: string];
  async function run(args: string[], contents?: Uint8Array) {
    const setup = contents === undefined;
    const result = await runCodexCommand(
      { command: options.python },
      ["-I", "-X", "utf8", "-B", "-c", ARTIFACT_WRITER, helperPath, ...args],
      pluginHelperEnvironment(options.environment),
      contents,
      setup ? options.signal : undefined,
    );
    if (!result.success) {
      throw new Error(
        result.stderr.trim() ||
          result.stdout.trim() ||
          `Artifact restoration${setup ? " setup" : ""} exited with status ${result.exitCode}.`,
      );
    }
    return result.stdout;
  }
  try {
    // Recovery uses the SDK-owned writer, even if the scan selected a custom plugin.
    root = await bundledPluginRoot();
    helperPath = join(root, "scripts/finalize_scan_contract.py");
    // Bind the writer before a follow-up can change sealed files. Never
    // switch interpreters after attempting to replace an artifact.
    const native =
      process.platform === "linux" &&
      !process.versions["bun"] &&
      (await access("/proc/self/fd").then(
        () => true,
        () => false,
      ));
    const helper = native || purpose === "publish" ? await loadHelper() : null;
    throwIfSignalAborted(options.signal);
    const supportsNative =
      native && typeof helper?.restoreScanArtifact === "function";
    const bound =
      (supportsNative || purpose === "publish") &&
      helper?.scanRestorationIdentity(scanDirectory);
    const prepared: unknown = bound || JSON.parse(await run([scanDirectory]));
    const decimal = (part: unknown): part is string =>
      typeof part === "string" && /^(?:0|[1-9]\d*)$/u.test(part);
    if (
      !Array.isArray(prepared) ||
      prepared.length !== 3 ||
      !isNonEmptyString(prepared[0]) ||
      !decimal(prepared[1]) ||
      !decimal(prepared[2])
    ) {
      throw new Error("Artifact restoration setup returned invalid output.");
    }
    identity = [prepared[0], prepared[1], prepared[2]];
    if (bound && supportsNative) {
      restoreNative = (path, contents) =>
        helper.restoreScanArtifact(identity, path, contents);
    }
  } catch (error) {
    if (options.signal?.aborted) throw error;
    throw new OutputDirectoryError(
      "Could not securely prepare completed scan artifact restoration.",
      { cause: error },
    );
  }

  return {
    async restore(relativePath, contents) {
      try {
        if (restoreNative) return await restoreNative(relativePath, contents);
        const reader = process.platform === "linux" ? await loadHelper() : null;
        const matches = await reader
          ?.matchesSavedArtifact?.(identity, relativePath, contents)
          .catch(() => false);
        if (!matches) await run([...identity, relativePath], contents);
      } catch (error) {
        throw new OutputDirectoryError(
          "Could not safely restore a completed scan artifact.",
          { cause: error },
        );
      }
    },
  };
}

export async function planOutputArchive(
  outputDirectory: string | null,
): Promise<string | null> {
  if (outputDirectory === null) return null;
  const entries = await readdir(outputDirectory).catch(nullIfMissingFileError);
  if (entries === null || entries.length === 0) return null;
  const id = randomUUID().slice(0, 8);
  const archive = `${outputDirectory}${outputArchiveSuffix(id)}`;
  if (process.platform === "win32" || !(await archiveNameTooLong(archive)))
    return archive;
  // The workbench reserves a sibling with an eight-character random suffix.
  const sibling = `${outputDirectory}.previous-${id}`;
  if (!(await archiveNameTooLong(sibling))) return sibling;
  return join(
    dirname(outputDirectory),
    shortArchivePrefix(basename(outputDirectory)) + id,
  );
}

async function archiveNameTooLong(path: string): Promise<boolean> {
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

export function requireModelSafeOutputDir(path: string): void {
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
      return { canonical: await realpath(path), missing };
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
  const { canonical, missing } = await nearestRealpath(resolve(path));
  return join(canonical, ...missing.reverse());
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

async function publishExclusive(temporary: string, destination: string) {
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
    const temporary = join(scanDir, `.${randomUUID()}.tmp`);
    const file = await open(temporary, "wx");
    try {
      try {
        await file.writeFile(`${JSON.stringify(documents[name], null, 2)}\n`, {
          signal,
        });
      } finally {
        await file.close();
      }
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
    let existing = await lstat(path).catch(nullIfMissingFileError);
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

async function importWorkspaceRoute(source: string, destination: string) {
  const [ambient, managed] = await Promise.all([
    credentialHomeConfig(source),
    credentialHomeConfig(destination),
  ]);
  const url = ambient["chatgpt_base_url"];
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
export function importManagedAmbientAuth(
  ambientHome: string,
  managedHome: string,
): Promise<boolean> {
  return copyAmbientAuth(ambientHome, managedHome, importWorkspaceRoute);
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
    throwIfSignalAborted(signal);
    let expandedSize = 0;
    const paths = new Set<string>();
    const checksums: Array<{ path: string; checksum: number }> = [];
    const zip = await openPluginZip(archivePath, signal);
    try {
      for await (const entry of zip.eachEntry()) {
        throwIfSignalAborted(signal);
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
      throwIfSignalAborted(signal);
      const bytes = await readFile(join(staging, ...path.split("/")));
      if (crc32(bytes) !== checksum) {
        throw new PluginBootstrapError(
          `Plugin ZIP entry failed CRC-32 validation: ${path}`,
        );
      }
      digest?.update(createHash("sha256").update(bytes).digest());
    }
    const pluginRoot = await discoverPluginRoot(staging);
    throwIfSignalAborted(signal);
    const relativeRoot = relative(staging, pluginRoot);
    if (process.platform === "win32") {
      publishingOnWindows = true;
      await retryWindowsRename(
        async () => {
          throwIfSignalAborted(signal);
          if (await lstat(destination).catch(nullIfMissingFileError))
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
    throwIfSignalAborted(signal);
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
      throwIfSignalAborted(signal);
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
  throwIfSignalAborted(signal);
  const protectedPath = (path: string) =>
    protectedDirectories.some((directory) => isWithin(directory, path));
  if (protectedPath(source.path)) return;
  const metadata = await lstat(source.path).catch(nullIfMissingFileError);
  if (metadata === null) return;
  const changed = "The selected plugin ZIP changed after runtime preparation.";
  if (!metadata.isFile()) throw new LocalPluginBootstrapError(changed);
  const canonicalSource = await realpath(source.path).catch(
    nullIfMissingFileError,
  );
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
    throwIfSignalAborted(signal);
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
    throwIfSignalAborted(signal);
    const digest = createHash("sha256");
    const root = await extractValidatedPluginZip(
      source.path,
      join(workspace, "plugin"),
      signal,
      digest,
    );
    throwIfSignalAborted(signal);
    if (digest.digest("hex") !== source.digest) {
      throw new LocalPluginBootstrapError(changed);
    }
    return { workspace, root };
  } catch (error) {
    try {
      await cleanupSdkDirectory(workspace);
    } catch (cleanupError) {
      throwIfSignalAborted(signal);
      throw new LocalPluginBootstrapError(
        `${errorMessage(error)}\nCould not remove scan input directory ${workspace}: ${errorMessage(cleanupError)}`,
        { cause: error },
      );
    }
    throwIfSignalAborted(signal);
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
    throwIfSignalAborted(signal);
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
  throwIfSignalAborted(signal);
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
    throwIfSignalAborted(signal);
    try {
      await rename(temporary, manifestPath);
    } catch (error) {
      // Concurrent replacement can fail on Windows after another repair wins.
      const published = await readFile(manifestPath, "utf8").catch(() => null);
      if (published !== MARKETPLACE_MANIFEST) throw error;
    }
    throwIfSignalAborted(signal);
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
  if (!(await lstat(path).catch(nullIfMissingFileError))?.isFile())
    return files;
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
  if (environment !== undefined && !Array.isArray(environment)) return files;
  server["env_vars"] = [
    ...(environment ?? []),
    ...["CODEX_SECURITY_PLUGIN_ROOT", "CODEX_SECURITY_REPOSITORY"].filter(
      (name) => !environment?.includes(name),
    ),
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

export async function codexExecutableReadPaths(
  command: string,
): Promise<string[]> {
  const executable = await realpath(command);
  const packageJson = resolve(dirname(executable), "..", "package.json");
  try {
    const metadata = JSON.parse(await readFile(packageJson, "utf8"));
    if (
      metadata?.name !== "@openai/codex" ||
      typeof metadata.bin?.codex !== "string"
    )
      return [executable];
    const launcher = await realpath(
      resolve(dirname(packageJson), metadata.bin.codex),
    );
    if (launcher !== executable) return [executable];
  } catch {
    // A custom executable need not belong to a readable, valid npm package.
    return [executable];
  }

  // npm's entrypoint launches a native binary, which Linux re-executes in the sandbox.
  return [
    executable,
    await realpath(resolveBundledCodexExecutable(packageJson)),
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
  throwIfSignalAborted(options.signal);
  const command =
    options.codexCommand ?? resolveCodexCommand(options.environment);
  const environment = {
    ...(options.environment ?? process.env),
    CODEX_HOME: codexHome,
  };
  const run = options.runCodex ?? runPluginCommand;
  const existing = await lstat(marketplace).catch(nullIfMissingFileError);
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
    ).catch(nullIfMissingFileError)) !== MARKETPLACE_MANIFEST
  ) {
    await writeMarketplaceManifest(marketplace, options.signal);
  }

  const config = await readFile(join(codexHome, "config.toml"), "utf8").catch(
    nullIfMissingFileError,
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
    if (!isRolledBackPluginActivation(first)) throw first;
    throwIfSignalAborted(options.signal);
    if (!(await isBundledPluginInstaller(command))) throw first;
    // The bundled CLI restored the old cache. A short-lived Windows reader
    // of the new tree can release it before a fresh installation attempt.
    try {
      await delay(100, undefined, { signal: options.signal });
      throwIfSignalAborted(options.signal);
      if (!(await matchesSelected(stagedRoot))) {
        throw new LocalPluginBootstrapError(
          "The selected plugin or its marketplace changed before the native installation could be retried.",
          { cause: first },
        );
      }
      throwIfSignalAborted(options.signal);
      output = await addPlugin();
      retried = true;
    } catch (second) {
      throwIfSignalAborted(options.signal);
      throw isRolledBackPluginActivation(second) ? first : second;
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
      await lstat(migratedCommands(root)).catch(nullIfMissingFileError)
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
    throwIfSignalAborted(signal);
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
  throwIfSignalAborted(signal);
  const installation = await lstat(installedRoot, { bigint: true }).catch(
    nullIfMissingFileError,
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
      nullIfMissingFileError,
    );
    if (root && (!root.isDirectory() || !(await visit(directory, "")))) return;
    // Native activation replaces the installed directory even at the same version.
    if (!sameInode(installation, await lstat(installedRoot, { bigint: true })))
      return;
    throwIfSignalAborted(signal);
    return root ? `sha256:${digest.digest("hex")}` : "absent";
  } catch (error) {
    throwIfSignalAborted(signal);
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

    throwIfSignalAborted(signal);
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
      const original = await lstat(commandsPath).catch(nullIfMissingFileError);
      if (original?.isSymbolicLink()) return false;
      if (original) {
        entries.delete(basename(await realpath(commandsPath)));
      }
      const commands = await lstat(commandDirectory).catch(
        nullIfMissingFileError,
      );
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

// Use a non-directory component so exec can never resolve this pin, even
// if a child runs in a checkout with an entirely different PATH.
const NO_SCAN_PYTHON = "/dev/null/codex-security-python";

export function resolvePluginPython(
  options: PluginPythonOptions = {},
): Promise<string> {
  return resolveScanPython(options);
}

/** Bundled scan helpers may run without Python after protected discovery. */
export async function resolveScanPython(
  options: PluginPythonOptions,
  bundledRoot?: string,
  customResolver?: typeof resolvePluginPython,
): Promise<string> {
  if (customResolver) return customResolver(options);
  const environment = options.environment ?? process.env;
  const cwd = process.cwd();
  const requestedRoots = options.protectedRoot ?? cwd;
  const protectedRoot =
    typeof requestedRoots === "string" ? [requestedRoots] : [...requestedRoots];
  const callerDirectories = new Set([cwd, options.currentDirectory ?? cwd]);
  // Preserve target and enclosing-checkout protection for every interpreter.
  for (const directory of new Set([...callerDirectories, ...protectedRoot])) {
    for (const checkout of await gitProtectionRoots(directory, options.signal))
      if (!protectedRoot.includes(checkout)) protectedRoot.push(checkout);
  }
  // Named interpreters are ambient PATH discovery, even when PYTHON names one.
  // Explicit trusted paths and managed runtimes retain their existing precedence.
  const discoveryRoots = [
    ...protectedRoot,
    ...(options.discoveryProtectedRoots ?? []),
  ];
  for (const directory of callerDirectories) {
    const physical =
      directory === cwd
        ? cwd
        : await realpath(directory).catch(() => undefined);
    // A filesystem-root launch directory also contains the operator's installed tools.
    // Explicit scan roots and enclosing checkouts are already in protectedRoot.
    if (
      protectedRoot.length === 0 ||
      physical === undefined ||
      dirname(physical) !== physical
    )
      discoveryRoots.push(directory);
  }
  const missingBoundaryMessage =
    "Could not establish the saved checkout boundary for Python discovery. Set PYTHON to an absolute trusted interpreter.";
  if (options.configuredPath !== undefined) {
    if (
      !isPythonPathCandidate(options.configuredPath) &&
      options.allowPathLookup === false
    )
      throw new PluginPythonUnavailableError(missingBoundaryMessage);
    return await requirePython(
      options.configuredPath,
      "configured plugin Python",
      environment,
      isPythonPathCandidate(options.configuredPath)
        ? protectedRoot
        : discoveryRoots,
      options.signal,
    );
  }
  const inherited = environmentValue(environment, "PYTHON", true);
  if (inherited) {
    if (!isPythonPathCandidate(inherited) && options.allowPathLookup === false)
      throw new PluginPythonUnavailableError(missingBoundaryMessage);
    const roots = isPythonPathCandidate(inherited)
      ? protectedRoot
      : discoveryRoots;
    // Check an explicit literal path with the same repository protections as the launch.
    const candidate =
      isExplicitPathWithTrailingWhitespace(inherited, process.platform) &&
      (await resolveTrustedExecutable(
        expandHomeForLookup(inherited, environment),
        environment,
        roots,
      ))
        ? inherited
        : inherited.trim();
    return await requirePython(
      candidate,
      "PYTHON",
      environment,
      roots,
      options.signal,
    );
  }

  let managedRoots = options.managedRuntimeRoots;
  if (managedRoots === undefined) {
    try {
      const cache =
        environmentValue(environment, "XDG_CACHE_HOME", true) ||
        join(options.homeDirectory ?? homedir(), ".cache");
      managedRoots = [join(cache, "codex-runtimes", "codex-primary-runtime")];
    } catch (error) {
      // A numeric Linux UID can lack a home for the optional managed cache.
      if (
        process.platform !== "linux" ||
        (error as { info?: NodeJS.ErrnoException }).info?.code !== "ENOENT"
      )
        throw error;
      managedRoots = [];
    }
  }
  const relativeCandidates =
    process.platform === "win32"
      ? [
          join("dependencies", "python", "python.exe"),
          join("dependencies", "python", "python", "python.exe"),
          join("dependencies", "python", "bin", "python.exe"),
        ]
      : [
          join("dependencies", "python", "bin", "python3"),
          join("dependencies", "python", "bin", "python"),
        ];
  for (const root of managedRoots) {
    for (const relativeCandidate of relativeCandidates) {
      const candidate = join(root, relativeCandidate);
      const resolved = await usablePython(
        candidate,
        environment,
        protectedRoot,
        options.signal,
      );
      if (resolved !== null) return resolved;
    }
  }

  if (options.allowPathLookup === false)
    throw new PluginPythonUnavailableError(missingBoundaryMessage);
  for (const candidate of process.platform === "win32"
    ? ["python", "python3", "py"]
    : ["python3", "python"]) {
    const resolved = await usablePython(
      candidate,
      environment,
      discoveryRoots,
      options.signal,
    );
    if (resolved !== null) return resolved;
  }
  if (
    bundledRoot !== undefined &&
    process.platform === "linux" &&
    !process.versions["bun"] &&
    isBuiltin("node:sqlite") &&
    isExecutableFile("/usr/bin/flock") &&
    !environmentValue(environment, "CODEX_SECURITY_PYTHON_COMMAND", true) &&
    (await sameFile(bundledRoot, await bundledPluginRoot())) &&
    (await lstat(join(bundledRoot, "mcp", "helpers.mjs")).then(
      (file) => file.isFile(),
      () => false,
    )) &&
    (await stat("/proc/self/fd").then(
      (file) => file.isDirectory(),
      () => false,
    ))
  ) {
    throwIfSignalAborted(options.signal);
    return NO_SCAN_PYTHON;
  }
  throw new PluginPythonUnavailableError(
    "The bundled Codex Security plugin requires Python 3.10 or later (Python 3.10 also requires tomli), but no usable interpreter was found. " +
      "Set pythonPath, --python, or PYTHON, install the Codex managed runtime, or add python3/python (py on Windows) to PATH.",
  );
}

export function pluginExecutionEnvironment(
  python: string,
  environment: ProcessEnvironment = process.env,
): ProcessEnvironment {
  return {
    ...pythonUtf8Environment(environment),
    PYTHON: python,
    CODEX_SECURITY_PYTHON_COMMAND: python,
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

export function pythonUtf8Environment(
  environment: ProcessEnvironment,
): ProcessEnvironment {
  const normalized = definedEnvironment(environment);
  for (const name of Object.keys(normalized)) {
    if (name.toUpperCase() === "PYTHONUTF8") delete normalized[name];
  }
  normalized["PYTHONUTF8"] = "1";
  return normalized;
}

function pluginHelperEnvironment(
  environment: ProcessEnvironment,
): ProcessEnvironment {
  const child = pythonUtf8Environment(environment);
  for (const name of Object.keys(child)) {
    if (PLUGIN_HELPER_SECRET_ENVIRONMENT_VARIABLES.has(name.toUpperCase()))
      delete child[name];
  }
  return child;
}

export async function cleanupSdkDirectory(path: string): Promise<void> {
  await rm(path, { recursive: true, force: true });
}

// A child can finish or reject a request before the parent finishes writing it.
export function isDisconnectedChildStdin(
  error: NodeJS.ErrnoException,
): boolean {
  return [
    "EPIPE",
    "ECONNRESET",
    "ENOTCONN",
    "EOF",
    "ERR_STREAM_DESTROYED",
  ].includes(error.code ?? "");
}

export async function runCodexCommand(
  command: CodexCommand,
  args: readonly string[] | ((executable: string) => readonly string[]),
  environment: ProcessEnvironment,
  input?: string | Uint8Array,
  launchSignal?: AbortSignal | (() => AbortSignal),
  {
    registrationHandshake = false,
    stdinPrefix,
    cwd,
  }: {
    registrationHandshake?: boolean;
    stdinPrefix?: string;
    cwd?: string;
  } = {},
): Promise<CodexCommandResult> {
  const campaign = campaignExecutable(command.command, environment);
  const selected = campaign && (await campaign);
  const executable = selected?.executable ?? command.command;
  const commandArgs = typeof args === "function" ? args(executable) : args;
  const signal =
    typeof launchSignal === "function" ? launchSignal() : launchSignal;
  const cancellation = registrationHandshake
    ? new AbortController()
    : undefined;
  const abort = () => cancellation?.abort(signal?.reason);
  const commandSignal = cancellation?.signal ?? signal;
  const child = spawn(
    executablePathForSpawn(executable),
    [...(command.args ?? []), ...commandArgs],
    {
      cwd,
      env: definedEnvironment(selected?.environment ?? environment),
      stdio: registrationHandshake
        ? ["pipe", "pipe", "pipe", "pipe"]
        : ["pipe", "pipe", "pipe"],
      windowsHide: true,
      signal: commandSignal,
    },
  );
  let stdout = "";
  let stderr = "";
  let processError: Error | undefined;
  const control = child.stdio[3] as Duplex | undefined;
  control?.once("data", () => {
    // The helper cannot change the output until the host allows the transaction.
    signal?.removeEventListener("abort", abort);
    if (signal?.aborted) abort();
    else control.end("!");
  });
  control?.on("error", (error: NodeJS.ErrnoException) => {
    if (!isDisconnectedChildStdin(error)) processError = error;
  });
  child.stdout.setEncoding("utf8");
  child.stderr.setEncoding("utf8");
  child.stdout.on("data", (chunk: string) => {
    stdout += chunk;
  });
  child.stderr.on("data", (chunk: string) => {
    stderr += chunk;
  });
  const completion = new Promise<CodexCommandResult>((resolve, reject) => {
    child.once("error", (error) => {
      processError = error;
    });
    child.stdin.on("error", (error: NodeJS.ErrnoException) => {
      if (!isDisconnectedChildStdin(error)) processError = error;
    });
    child.once("close", (exitCode) =>
      processError === undefined
        ? resolve({ success: exitCode === 0, exitCode, stdout, stderr })
        : reject(processError),
    );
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
  if (registrationHandshake) {
    signal?.addEventListener("abort", abort, { once: true });
    if (signal?.aborted) abort();
  }
  try {
    if (stdinPrefix !== undefined) child.stdin.write(stdinPrefix);
    child.stdin.end(input);
    return await completion;
  } finally {
    if (registrationHandshake) signal?.removeEventListener("abort", abort);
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

class RolledBackPluginActivationError extends Error {}

function isRolledBackPluginActivation(error: unknown): boolean {
  return (
    error instanceof PluginBootstrapError &&
    error.cause instanceof RolledBackPluginActivationError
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
      // This native headline is emitted only after the previous entry was
      // restored. The Windows message itself may be localized.
      if (
        process.platform === "win32" &&
        args[0] === "plugin" &&
        args[1] === "add" &&
        exitCode === 1 &&
        /^Error: failed to activate updated plugin cache entry: [^\r\n]+ \(os error 5\)(?:\r?\n|$)/u.test(
          stderr,
        ) &&
        !stderr.includes("failed to restore previous cache entry")
      )
        throw new RolledBackPluginActivationError(detail);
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
        throwIfSignalAborted(signal);
        const metadata = await lstat(path);
        if (
          (!metadata.isDirectory() && !metadata.isFile()) ||
          (await realpath(path)) !== path
        ) {
          throw new PluginBootstrapError(
            `Plugin contains an unsafe source path: ${path}`,
          );
        }
        throwIfSignalAborted(signal);
        return true;
      },
    });
  } catch (error) {
    await rm(destination, { recursive: true, force: true });
    throw error;
  }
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
    throwIfSignalAborted(signal);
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

async function requirePython(
  candidate: string,
  source: string,
  environment: ProcessEnvironment,
  protectedRoot: string | readonly string[],
  signal?: AbortSignal,
): Promise<string> {
  const resolved = await usablePython(
    candidate,
    environment,
    protectedRoot,
    signal,
  );
  if (resolved !== null) return resolved;
  throw new PluginPythonUnavailableError(
    `The ${source} interpreter is unavailable or unusable: ${candidate}. ` +
      "The bundled Codex Security plugin requires Python 3.10 or later for scan execution; Python 3.10 also requires tomli.",
  );
}

async function usablePython(
  candidate: string,
  environment: ProcessEnvironment = process.env,
  protectedRoot: string | readonly string[] = process.cwd(),
  signal?: AbortSignal,
): Promise<string | null> {
  const command = await resolveTrustedExecutable(
    isPythonPathCandidate(candidate)
      ? expandHomeForLookup(candidate, environment)
      : candidate,
    environment,
    protectedRoot,
  );
  if (command === null) return null;
  try {
    const { stdout } = await execFile(
      command.executable,
      ["-I", "-c", PLUGIN_PYTHON_PROBE],
      {
        env: command.environment,
        encoding: "utf8",
        timeout: PLUGIN_PYTHON_PROBE_TIMEOUT_MS,
        windowsHide: true,
        signal,
      },
    );
    return stdout.trim() === PLUGIN_PYTHON_READY ? command.executable : null;
  } catch (error) {
    if (signal?.aborted) throw error;
    return null;
  }
}

export function isPythonPathCandidate(candidate: string): boolean {
  return candidate.includes("/") || candidate.includes("\\");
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
  if (allowMissing && !(await lstat(directory).catch(nullIfMissingFileError)))
    return join(dirname(directory), ...parts.slice(parent + 1));

  const physical = dirname(await realpath(directory));
  const prefix = parts.slice(0, parent + 1).join(sep);
  const check =
    allowMissing && !(await stat(prefix).catch(nullIfMissingFileError))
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

function nodeErrorCode(error: unknown): string | undefined {
  return isRecord(error) && typeof error["code"] === "string"
    ? error["code"]
    : undefined;
}

function throwIfSignalAborted(signal?: AbortSignal): void {
  if (signal?.aborted) throw abortReason(signal);
}

function nullIfMissingFileError(error: unknown): null {
  if (nodeErrorCode(error) === "ENOENT") return null;
  throw error;
}

/** @internal */
export function workbenchEnvironment(environment: ProcessEnvironment) {
  return {
    ...environment,
    CODEX_SECURITY_STATE_DIR: codexSecurityStateDirectory(environment),
  };
}

/** @internal */
export const resolveWorkbenchRuntime = (options: PluginPythonOptions) =>
  Promise.all([resolvePluginPython(options), bundledPluginRoot()]);
