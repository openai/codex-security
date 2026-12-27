import { nodeErrorCode } from "./record.js";
import { constants } from "node:fs";
import { access, lstat, readdir, stat } from "node:fs/promises";
import { delimiter, isAbsolute, join, resolve, sep } from "node:path";

import { isUtf8 } from "node:buffer";
import { environmentEntry } from "./auth.js";
import {
  isLocalGitRemote,
  isWindowsGitDrive,
} from "./hosted-git-repository.js";
import {
  abortable,
  gitFatalMessage,
  gitOutput,
  trustedGitCommand,
} from "./targets.js";

const curlScheme = /^(?:https?|ftps?)$/u;

function utf8(raw: string): string | undefined {
  const bytes = Buffer.from(raw, "latin1");
  return isUtf8(bytes) ? bytes.toString("utf8") : undefined;
}

/** @internal */
export function missingGitValue(error: unknown): string {
  if (error instanceof Error && "code" in error && error.code === 1) return "";
  throw error;
}

async function recognizedCurlHelper(
  name: string,
  repository: string,
  trustedEnvironment: () => Promise<NodeJS.ProcessEnv>,
  readGit: (args: readonly string[]) => Promise<string | undefined>,
): Promise<boolean> {
  const lower = name.toLowerCase();
  if (!curlScheme.test(lower)) return false;
  if (name === lower) return true;

  const environment = await trustedEnvironment();
  const execPath = await readGit(["--exec-path"]);
  if (!execPath) return false;
  // Git prepends its exec path at the invocation directory and again when dispatching from the worktree.
  const cwd = resolve(
    repository,
    (await readGit(["rev-parse", "--show-cdup"])) ?? "",
  );
  const locations = (base: string) =>
    (isAbsolute(execPath) ? execPath : base + sep + execPath).split(delimiter);
  const directories = [
    ...locations(cwd),
    ...(cwd === repository ? [] : locations(repository)),
    ...(environmentEntry(environment, "PATH") ?? "").split(delimiter),
  ];
  const find = async (helper: string) => {
    for (const dir of directories) {
      // Git for Windows tries .exe before the extensionless helper, within each directory.
      for (const suffix of process.platform === "win32" ? [".exe", ""] : [""]) {
        const filename = "git-remote-" + helper + suffix;
        // POSIX resolves symlinks before a following '..', as Git does during PATH lookup.
        const path =
          process.platform === "win32"
            ? resolve(cwd, dir, filename)
            : (dir.startsWith("/") ? dir : cwd + "/" + dir) + "/" + filename;
        try {
          await access(
            path,
            process.platform === "win32" ? constants.F_OK : constants.X_OK,
          );
          const file = await stat(path, { bigint: true });
          if (file.isFile()) return file;
          if (suffix) return;
        } catch (error) {
          const code = nodeErrorCode(error);
          if (code !== "ENOENT" && code !== "ENOTDIR" && code !== "EACCES")
            return;
        }
      }
    }
  };
  // Different spellings can resolve to one file on a case-insensitive volume.
  const [selected, standard] = await Promise.all([find(name), find(lower)]);
  return (
    !!selected &&
    !!standard &&
    selected.ino !== 0n &&
    selected.dev === standard.dev &&
    selected.ino === standard.ino
  );
}

async function emptyLegacyRemotes(
  common: string | undefined,
): Promise<boolean> {
  if (!common) return false;
  for (const folder of ["remotes", "branches"]) {
    const dir = join(common, folder);
    try {
      if (!(await lstat(dir)).isDirectory() || (await readdir(dir)).length)
        return false;
    } catch (error) {
      if (nodeErrorCode(error) !== "ENOENT") return false;
    }
  }
  return true;
}

/** A source directory can be outside Git. Preserve all other command failures. */
export async function readGitRemoteNames(
  readGit: (args: readonly string[]) => Promise<string>,
  signal?: AbortSignal,
): Promise<string | undefined> {
  try {
    return await readGit(["remote"]);
  } catch (error) {
    signal?.throwIfAborted();
    const message = gitFatalMessage(error).trimEnd();
    if (
      message ===
        "fatal: not a git repository (or any of the parent directories): .git" ||
      /^fatal: not a git repository \(or any parent up to mount point [^\r\n]+\)\r?\nStopping at filesystem boundary \(GIT_DISCOVERY_ACROSS_FILESYSTEM not set\)\.$/u.test(
        message,
      )
    )
      return;
    throw error;
  }
}

/** Read effective external Git URLs without invoking a transport. An empty result means none could be verified. */
export async function readHostedGitRemotes(
  repository: string,
  protectedRoots: string[],
  environment?: NodeJS.ProcessEnv,
  signal?: AbortSignal,
  literalTrivySources?: ReadonlySet<string>,
): Promise<string[] | undefined> {
  const readGit = (args: readonly string[]) => {
    const overrides: NodeJS.ProcessEnv = { LC_ALL: "C" };
    // GIT_CONFIG redirects only git config; read the same configuration as git remote.
    if (args[0] === "config")
      for (const name of Object.keys(environment ?? process.env))
        if (
          (process.platform === "win32" ? name.toUpperCase() : name) ===
          "GIT_CONFIG"
        )
          overrides[name] = undefined;
    return abortable(async () => {
      try {
        const output = await gitOutput(repository, args, signal, {
          overrides,
          encoding: "buffer",
          protectedRoots,
          sourceEnvironment: environment,
        });
        // Keep a byte per character until Git's record boundaries and config keys have been matched.
        return output.toString("latin1").replace(/\n$/u, "");
      } catch (error) {
        // The SDK exposes Git's original UTF-8 diagnostics on command errors.
        if (error instanceof Error) {
          if ("stderr" in error && Buffer.isBuffer(error.stderr))
            error.stderr = error.stderr.toString("utf8");
          if ("stdout" in error && Buffer.isBuffer(error.stdout))
            error.stdout = error.stdout.toString("utf8");
        }
        throw error;
      }
    }, signal);
  };

  const remoteNames = await readGitRemoteNames(readGit, signal);
  if (remoteNames === undefined) return;
  const config = await readGit([
    "config",
    "--null",
    "--get-regexp",
    "^(remote\\..*\\.(url|vcs)|branch\\..*\\.remote)$",
  ]).catch(missingGitValue);
  const settings = new Map<string, string>();
  for (const entry of config.split("\0")) {
    const end = entry.indexOf("\n");
    if (end >= 0) settings.set(entry.slice(0, end), entry.slice(end + 1));
  }
  const listed = new Set(remoteNames.split("\n").filter(Boolean));
  const unlistedDefaults = new Set<string>();
  for (const [key, remote] of settings) {
    if (key.startsWith("branch.") && remote && !listed.has(remote))
      unlistedDefaults.add(
        "refs/heads/" + key.slice("branch.".length, -".remote".length),
      );
  }

  // Local paths contribute nothing. An unverifiable remote contributes an empty list.
  async function inspectRemote(rawName: string): Promise<string[] | undefined> {
    const name = utf8(rawName);
    if (name === undefined) return [];
    const missingUrl = name
      ? `fatal: remote ${name} has no configured URL`
      : "fatal: No remote configured to list refs from.";
    // Resolve the same first URL as a fetch, including rewrites on an implicit local remote name.
    // --get-url exits before Git connects to a transport.
    const rawUrl = await readGit([
      "ls-remote",
      "--get-url",
      ...(name ? ["--", name] : []),
    ]).catch((error: unknown) => {
      if (gitFatalMessage(error).split(/\r?\n/u).includes(missingUrl)) return;
      throw error;
    });
    if (rawUrl === undefined) return name ? [] : undefined;
    // Explicit helper:: takes precedence over remote.<name>.vcs.
    const explicit = /^([a-z0-9][a-z0-9+.-]*)::/iu.exec(rawUrl);
    const helper = explicit?.[1] ?? settings.get(`remote.${rawName}.vcs`);
    const address = explicit ? rawUrl.slice(explicit[0].length) : rawUrl;
    if (helper === undefined && isLocalGitRemote(address)) return;
    const url = utf8(address);
    if (url === undefined) return [];
    const transport = /^([a-z0-9][a-z0-9+.-]*):\/\//iu.exec(url)?.[1] ?? "";
    const curl = curlScheme.test(transport.toLowerCase());
    // libcurl rejects raw ASCII control characters and spaces that URL() may discard.
    if (curl && /[\x00-\x20\x7f]/u.test(url)) return [];
    // A mixed-case scheme may invoke a custom Git helper. The native Trivy
    // report can still match the checkout by its exact transport spelling.
    if (
      curl &&
      helper === undefined &&
      transport !== transport.toLowerCase() &&
      literalTrivySources?.has(url)
    )
      return [url];
    // Git uses the scheme spelling in the implicit git-remote-<scheme> executable name.
    const recognized = curl
      ? await recognizedCurlHelper(
          helper ?? transport,
          repository,
          async () =>
            (
              await trustedGitCommand(
                repository,
                true,
                environment ?? process.env,
                protectedRoots,
                signal,
              )
            ).environment,
          async (args) => utf8(await readGit(args)),
        )
      : helper === undefined &&
        (!url.includes("://") ||
          /^(?:ssh|git\+ssh|ssh\+git|git)$/u.test(transport));
    if (!recognized) return [];
    if (isWindowsGitDrive(url) && !url.startsWith("-")) {
      // Git's Windows path validity rules decide between a drive and an SSH host.
      // Diagnostic mode opens no repository. gitOutput disables all transports before SSH setup.
      try {
        await readGit(["fetch-pack", "--diag-url", url]);
        return;
      } catch (error) {
        const reason = gitFatalMessage(error)
          .split(/\r?\n/u)
          .filter((line) => line.startsWith("fatal: "))
          .join("\n");
        if (reason !== "fatal: transport 'ssh' not allowed") throw error;
      }
    }
    return [
      literalTrivySources && helper !== undefined && curl
        ? transport.toLowerCase() + url.slice(transport.length)
        : url,
    ];
  }

  let remotes: string[] | undefined;
  const collectRemote = async (name: string) => {
    const urls = await inspectRemote(name);
    if (urls !== undefined) (remotes ??= []).push(...urls);
  };
  const fallbackNames: string[] = [];
  for (const name of listed) {
    // A nonempty last URL makes named resolution safe even on Git versions where an empty value resets earlier URLs.
    if (settings.get(`remote.${name}.url`)) await collectRemote(name);
    else fallbackNames.push(name);
  }
  const branch = unlistedDefaults.size
    ? await readGit(["symbolic-ref", "--quiet", "HEAD"]).catch(missingGitValue)
    : "";
  const additionalDefault = unlistedDefaults.has(branch);
  if (remotes?.length && !fallbackNames.length && !additionalDefault)
    return remotes;

  // An implicit fetch can open legacy descriptors. Inspect directory metadata only.
  const common = utf8(
    await readGit(["rev-parse", "--path-format=absolute", "--git-common-dir"]),
  );
  if (!(await abortable(() => emptyLegacyRemotes(common), signal))) {
    if (!remotes?.length)
      throw new Error(
        "Configure a named Git fetch URL (for example, git remote add scanner-origin <verified-url>) to import into this checkout with legacy or unreadable Git remote metadata.",
      );
    return remotes;
  }
  for (const name of fallbackNames) await collectRemote(name);
  if (additionalDefault || remotes === undefined) await collectRemote("");
  return remotes;
}
