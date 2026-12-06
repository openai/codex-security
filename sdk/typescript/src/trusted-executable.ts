import { AsyncLocalStorage } from "node:async_hooks";
import { constants } from "node:fs";
import { pathToFileURL } from "node:url";
import { access, open, realpath, stat } from "node:fs/promises";
import {
  basename,
  delimiter,
  dirname,
  extname,
  isAbsolute,
  join,
  parse,
  relative,
  resolve,
  sep,
} from "node:path";

export interface TrustedExecutable {
  executable: string;
  environment: Record<string, string | undefined>;
}

export interface InspectedExecutable {
  executable: string | null;
  gitTransport?: { launcher: string; target: string };
  environment: Record<string, string | undefined>;
}

interface ToolPathView {
  path: string;
  cleanup(): void;
  allows: (path: string) => boolean;
}

const campaignScope = new AsyncLocalStorage<{
  roots: readonly string[];
  views: Map<string, ToolPathView>;
  project: (
    path: string,
    cwd: string,
    roots: readonly string[],
    mode: "campaign",
  ) => ToolPathView;
}>();

function canonicalRoot(root: string): Promise<string> {
  return realpath(root).catch(() => resolve(root));
}

async function bundledToolHelpers() {
  const { bundledPluginRoot } = await import("./bundled-plugin.js");
  const path = join(await bundledPluginRoot(), "mcp/helpers.mjs");
  return (await import(pathToFileURL(path).href)).default;
}

export async function trustedHostPathResolver(
  cwd: string,
  roots: readonly string[],
): Promise<(path: string) => string | null> {
  const { protectedHostPathResolver } = await bundledToolHelpers();
  if (typeof protectedHostPathResolver !== "function")
    throw new Error("The bundled plugin is missing host path protection.");
  return protectedHostPathResolver(cwd, roots);
}

async function campaignPathHelper() {
  const { inventoryToolPath: project } = await bundledToolHelpers();
  if (typeof project !== "function")
    throw new Error("The bundled plugin is missing campaign tool lookup.");
  return project;
}

/** Include every selected source when a campaign launches tools from a new checkout. */
export async function withProtectedExecutableRoots<T>(
  roots: readonly string[],
  run: () => Promise<T>,
): Promise<T> {
  const canonical = await Promise.all(roots.map(canonicalRoot));
  const scope = {
    roots: [
      ...new Set([...(campaignScope.getStore()?.roots ?? []), ...canonical]),
    ],
    views: new Map<string, ToolPathView>(),
    project: await campaignPathHelper(),
  };
  try {
    return await campaignScope.run(scope, run);
  } finally {
    for (const view of scope.views.values()) view.cleanup();
  }
}

/** Bind an actual host launcher and its environment within this campaign. */
export function campaignExecutable(
  candidate: string,
  environment:
    Readonly<NodeJS.ProcessEnv> | (() => Readonly<NodeJS.ProcessEnv>),
): Promise<TrustedExecutable> | undefined {
  if (!campaignScope.getStore()) return;
  const env = typeof environment === "function" ? environment() : environment;
  return resolveTrustedExecutable(candidate, env, []).then(async (command) => {
    if (!command)
      throw new Error(
        `Campaign executable is unavailable on a trusted PATH: ${candidate}`,
      );
    // Windows launchers inherit the same filtered PATH as checkout.
    if (process.platform === "win32" && candidate !== "git")
      command.environment = (
        await inspectTrustedExecutable("git", command.environment, [])
      ).environment;
    return command;
  });
}

/** Host launchers and the workbench inherit the same Git search path as checkout. */
export function campaignCommandEnvironment(
  environment: Record<string, string | undefined>,
): Promise<Record<string, string | undefined>> | undefined {
  if (!campaignScope.getStore()) return undefined;
  return inspectTrustedExecutable("git", environment, []).then(
    (command) => command.environment,
  );
}

function searchPath(
  environment: Readonly<NodeJS.ProcessEnv>,
): string | undefined {
  return (
    environment["PATH"] ??
    Object.entries(environment).find(
      ([name, value]) => value !== undefined && name.toUpperCase() === "PATH",
    )?.[1]
  );
}

// Discovery runs before the worktree is known. Require the OS executable
// format so a shell cannot load checkout startup files on the first lookup.
async function nativeExecutable(path: string) {
  const file = await open(path, "r");
  try {
    const header = Buffer.alloc(4);
    await file.read(header, 0, header.length, 0);
    if (process.platform === "win32") return header.readUInt16BE() === 0x4d5a;
    if (process.platform === "darwin")
      return [0xfeedfacf, 0xcffaedfe, 0xcafebabe, 0xcafebabf].includes(
        header.readUInt32BE(),
      );
    return header.readUInt32BE() === 0x7f454c46;
  } finally {
    await file.close();
  }
}

type HostLookup =
  { hostDirectory: string; nativeOnly?: boolean } | { gitDiscovery: true };

// Target discovery in a patch shares its host commands' library checks and
// accumulated write grants. Other SDK discovery clears native loader overrides.
export const gitDiscoveryLoader = new AsyncLocalStorage<
  (environment: NodeJS.ProcessEnv, roots: readonly string[]) => Promise<void>
>();

// glibc can load a module while Git translates even a rev-parse diagnostic.
export function isGitLoaderOverride(name: string): boolean {
  return (
    (process.platform === "linux" && name === "GCONV_PATH") ||
    /^(?:LD|DYLD)_/u.test(name)
  );
}

export async function resolveTrustedExecutable(
  candidate: string,
  environment: Readonly<Record<string, string | undefined>>,
  protectedRoot: string | readonly string[],
  lookup?: HostLookup,
): Promise<TrustedExecutable | null> {
  const inspected = await inspectTrustedExecutable(
    candidate,
    environment,
    protectedRoot,
    lookup,
  );
  return inspected.executable === null
    ? null
    : { executable: inspected.executable, environment: inspected.environment };
}

export async function inspectTrustedExecutable(
  candidate: string,
  environment: Readonly<Record<string, string | undefined>>,
  protectedRoot: string | readonly string[],
  lookup?: { gitTransportDirectory: string } | HostLookup,
): Promise<InspectedExecutable> {
  const options =
    lookup && "gitTransportDirectory" in lookup ? lookup : undefined;
  const selectedRoots = await Promise.all(
    (typeof protectedRoot === "string" ? [protectedRoot] : protectedRoot).map(
      canonicalRoot,
    ),
  );
  const campaign = campaignScope.getStore();
  const extra = campaign
    ? selectedRoots.filter(
        (root) => !campaign.roots.some((base) => isWithin(base, root)),
      )
    : selectedRoots;
  const roots = campaign ? [...campaign.roots, ...extra] : selectedRoots;
  // Native mode checks the supplied filenames and their interpreters without
  // enumerating PATH directories or projecting a temporary tool directory.
  const host: ToolPathView | undefined =
    lookup && "hostDirectory" in lookup
      ? (await campaignPathHelper())("", lookup.hostDirectory, roots, "native")
      : undefined;
  const isProtected = (path: string) =>
    roots.some((root) => isWithin(root, path));
  const fromLauncherDirectory = (value: string) => {
    if (!options || isAbsolute(value)) return value;
    // Keep parent traversal through symlinks until realpath inspects it.
    return parse(value).root
      ? resolve(options.gitTransportDirectory, value)
      : `${options.gitTransportDirectory}${sep}${value}`;
  };
  const path =
    searchPath(environment) ??
    (campaign
      ? process.platform === "win32"
        ? searchPath(process.env)
        : "/usr/bin:/bin"
      : undefined);
  const entries: string[] = [];
  for (let entry of path?.split(delimiter) ?? []) {
    if (
      process.platform === "win32" &&
      entry.startsWith('"') &&
      entry.endsWith('"')
    ) {
      entry = entry.slice(1, -1);
    }
    if (entry.length === 0) continue;
    const launcherEntry = fromLauncherDirectory(entry);
    const canonical = await realpath(launcherEntry).catch(() => null);
    if (canonical === null || isProtected(canonical)) continue;
    if (host && launcherEntry !== canonical) {
      const path = isAbsolute(launcherEntry)
        ? launcherEntry
        : `${process.cwd()}${sep}${launcherEntry}`;
      if (!host.allows(path)) continue;
    }
    // A directory containing the separator can be on PATH through a safe alias.
    // Keep that absolute spelling so joining the entries cannot split its name.
    const directory = canonical.includes(delimiter)
      ? isAbsolute(launcherEntry)
        ? launcherEntry
        : `${process.cwd()}${sep}${launcherEntry}`
      : canonical;
    if (
      !directory.includes(delimiter) &&
      !isProtected(directory) &&
      !entries.includes(directory)
    )
      entries.push(directory);
  }

  let view: ToolPathView | undefined;
  if (campaign) {
    // Workers inherit this PATH across process boundaries. Keep the links until
    // every row, including its pending child processes, has settled.
    const path = entries.join(delimiter);
    const cwd = process.cwd();
    const key = JSON.stringify([cwd, extra, path]);
    view = campaign.views.get(key);
    if (!view) {
      view = campaign.project(path || "/dev/null", cwd, roots, "campaign");
      campaign.views.set(key, view);
    }
  }

  const pathLike =
    candidate.includes("/") ||
    candidate.includes("\\") ||
    Boolean(options && parse(candidate).root);
  if (pathLike) candidate = fromLauncherDirectory(candidate);
  // execFile cannot launch batch files, but their symlink targets still affect PATH trust.
  // CreateProcess appends .exe to an extensionless explicit path, so inspect the file that
  // will actually run instead of rejecting an otherwise valid Windows configuration.
  // Git for Windows can use an interpreter for explicit transport and askpass scripts.
  const allowScript = options !== undefined;
  const windows = process.platform === "win32";
  const suffixes =
    !windows || /\.(?:exe|com)$/iu.test(candidate)
      ? [""]
      : pathLike
        ? extname(candidate) === ""
          ? allowScript
            ? [".exe", ""]
            : [".exe"]
          : [""]
        : [".exe", ".com", ".bat", ".cmd", ""];
  const primary = suffixes.map((suffix) => candidate + suffix);
  // The Windows MCP launcher and inventory look up Node and ripgrep on this PATH.
  const names = [...primary];
  if (campaign && windows && candidate === "git")
    names.push("node.exe", "rg.exe", "rg.com");
  // Hosting clients look up Git again in the environment they inherit.
  const hostsGit = host && (candidate === "gh" || candidate === "glab");
  if (hostsGit) names.push(...suffixes.map((suffix) => "git" + suffix));
  // These PATHs are reused from another cwd, where a dangling link can resolve.
  const inherited = view ?? (hostsGit ? host : undefined);
  const candidates = (pathLike ? [null] : entries).flatMap((entry) => {
    // PATH lookup traverses links before "..". join() would collapse it first.
    const directory = entry ?? "";
    const prefix =
      directory && !directory.endsWith(sep) ? directory + sep : directory;
    return names.map((name) => ({
      entry,
      path: entry === null && windows ? resolve(name) : prefix + name,
      runnable:
        primary.includes(name) &&
        (!windows ||
          /\.(?:exe|com)$/iu.test(name) ||
          (allowScript && name === candidate)),
    }));
  });
  const unsafeEntries = new Set<string>();
  let executable: string | null = null;
  let gitTransport: InspectedExecutable["gitTransport"];
  for (const current of candidates) {
    const crossesSource =
      inherited !== undefined && !inherited.allows(current.path);
    if (!pathLike && crossesSource) {
      if (current.entry !== null) unsafeEntries.add(current.entry);
      continue;
    }
    const canonical = await realpath(current.path).catch(() => null);
    if (canonical === null) continue;
    if (
      isProtected(canonical) ||
      (host && !inherited && !host.allows(current.path)) ||
      (pathLike && view && crossesSource && !view.allows(canonical))
    ) {
      if (current.entry !== null) unsafeEntries.add(current.entry);
      continue;
    }
    if (
      !allowScript &&
      process.platform === "win32" &&
      /\.(?:bat|cmd)$/iu.test(canonical)
    ) {
      continue;
    }
    if (!current.runnable) continue;
    try {
      await access(
        canonical,
        process.platform === "win32" ? constants.F_OK : constants.X_OK,
      );
      if (!(await stat(canonical)).isFile()) continue;
      if (
        lookup &&
        "nativeOnly" in lookup &&
        lookup.nativeOnly &&
        !(await nativeExecutable(canonical))
      )
        continue;
      // Keep the launcher's name for virtualenvs and other argv[0]-sensitive tools.
      const launcher =
        pathLike || options
          ? join(await realpath(dirname(current.path)), basename(current.path))
          : current.path;
      let invocationPath = launcher;
      if (options && invocationPath !== canonical) {
        // Authentication can run after the patch replaces a link in the checkout.
        const resolveHostPath = await trustedHostPathResolver(
          options.gitTransportDirectory,
          roots,
        ).catch(() => undefined);
        if (resolveHostPath?.(invocationPath) !== canonical)
          invocationPath = canonical;
      }
      if (!executable && options)
        gitTransport = { launcher, target: canonical };
      executable ??=
        pathLike &&
        (crossesSource ||
          isProtected(current.path) ||
          isProtected(invocationPath))
          ? canonical
          : invocationPath;
    } catch {
      continue;
    }
  }

  const sanitizedEnvironment = { ...environment };
  for (const name of Object.keys(sanitizedEnvironment)) {
    if (name.toUpperCase() === "PATH") delete sanitizedEnvironment[name];
  }
  if (lookup && "gitDiscovery" in lookup && process.platform !== "win32") {
    const restrict = gitDiscoveryLoader.getStore();
    if (restrict) await restrict(sanitizedEnvironment, roots);
    else
      for (const name of Object.keys(sanitizedEnvironment))
        if (isGitLoaderOverride(name)) delete sanitizedEnvironment[name];
  }
  const filteredPath =
    (windows ? undefined : view?.path) ??
    entries.filter((entry) => !unsafeEntries.has(entry)).join(delimiter);
  // An empty POSIX PATH searches the current directory.
  sanitizedEnvironment["PATH"] =
    (campaign || host) && process.platform !== "win32" && !filteredPath
      ? "/dev/null"
      : filteredPath;
  return {
    executable,
    environment: sanitizedEnvironment,
    ...(gitTransport && { gitTransport }),
  };
}

/** @internal */
export function isWithin(root: string, candidate: string): boolean {
  const path = relative(root, candidate);
  return (
    path === "" ||
    (path !== ".." && !path.startsWith(`..${sep}`) && !isAbsolute(path))
  );
}
