import type { ContractHelpers } from "./contract-helpers.js";
import { AsyncLocalStorage } from "node:async_hooks";
import { realpath } from "node:fs/promises";
import { delimiter, resolve } from "node:path";

import {
  findExecutable,
  searchEntries,
  searchPath,
  trustedDirectories,
} from "./executable-path.ts";
import { isWithin } from "./windows-path.ts";
export { isWithin, relativeWithin } from "./windows-path.ts";
import { isHostCredential } from "./multi-pass/environment.ts";
export { isHostCredential };

export interface TrustedExecutable {
  executable: string;
  environment: Record<string, string | undefined>;
}

export interface InspectedExecutable {
  executable: string | null;
  environment: Record<string, string | undefined>;
}

type ToolPathView = ReturnType<ContractHelpers["inventoryToolPath"]>;

const campaignScope = new AsyncLocalStorage<{
  roots: readonly string[];
  views: Map<string, ToolPathView>;
  project: ContractHelpers["inventoryToolPath"];
}>();

function canonicalRoot(root: string): Promise<string> {
  return realpath(root).catch(() => resolve(root));
}

async function bundledToolHelpers() {
  const { contractHelper } = await import("./bundled-plugin.js");
  return contractHelper();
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

/** Include every selected source when a campaign launches tools from a new checkout. */
export async function withProtectedExecutableRoots<T>(
  roots: readonly (string | Buffer)[],
  run: () => Promise<T>,
): Promise<T> {
  const { inventoryToolPath: project, decodePosixBytes } =
    await bundledToolHelpers();
  if (typeof project !== "function")
    throw new Error("The bundled plugin is missing campaign tool lookup.");
  const canonical = await Promise.all(
    roots.map(async (root) => {
      if (process.platform === "win32") return canonicalRoot(root.toString());
      const bytes = await realpath(root, { encoding: "buffer" }).catch(() =>
        Buffer.isBuffer(root)
          ? Buffer.from(resolve(root.toString("latin1")), "latin1")
          : Buffer.from(resolve(root)),
      );
      return decodePosixBytes(bytes);
    }),
  );
  const scope = {
    roots: [
      ...new Set([...(campaignScope.getStore()?.roots ?? []), ...canonical]),
    ],
    views: new Map<string, ToolPathView>(),
    project,
  };
  try {
    return await campaignScope.run(scope, run);
  } finally {
    for (const view of scope.views.values()) view.cleanup();
  }
}

// The checked Standard patch grants arrive at thread/start. Keep one tool
// view until the invocation finishes, including verification and publication.
// A later finding may narrow its grants, but earlier writes persist.
interface PatchTools {
  roots?: readonly string[];
  view?: ToolPathView;
  git?: string | null;
}

const patchScope = new AsyncLocalStorage<PatchTools>();

export async function withPatchToolPath<T>(run: () => Promise<T>): Promise<T> {
  const scope: PatchTools = {};
  try {
    return await patchScope.run(scope, run);
  } finally {
    scope.view?.cleanup();
  }
}

export async function bindPatchToolPath(
  writable: readonly string[],
  needsGit: boolean,
) {
  const scope = patchScope.getStore();
  if (!scope) return;
  if (scope.view) throw new Error("Patch tool path has already been bound.");
  const { inventoryToolPath } = await bundledToolHelpers();
  // /proc/self links can resolve differently in Git or its children.
  const roots =
    process.platform === "linux" ? [...writable, "/proc"] : writable;
  const cwd = process.cwd();
  const windows = process.platform === "win32";
  const entries = searchEntries(searchPath(process.env));
  const view = inventoryToolPath(
    entries.join(delimiter) || (windows ? "" : "/dev/null"),
    cwd,
    roots,
    "patch",
  );
  scope.roots = roots;
  scope.view = view;

  const safe: string[] = [];
  for (const entry of view.path.split(delimiter)) {
    // SDK launchers use string paths. Windows inherits whole directories
    // instead of a projection that omits unsafe helper links.
    if (
      entry &&
      entry.isWellFormed() &&
      (!windows || (await view.safeHelpers(entry).catch(() => false)))
    )
      safe.push(entry);
  }
  view.path = safe.join(delimiter);
  const git = needsGit
    ? await resolveTrustedExecutable("git", process.env, roots)
    : null;
  scope.git = git?.executable ?? null;
  return { git, safeHelpers: view.safeHelpers };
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

export async function resolveTrustedExecutable(
  candidate: string,
  environment: Readonly<Record<string, string | undefined>>,
  protectedRoot: string | readonly string[],
): Promise<TrustedExecutable | null> {
  const inspected = await inspectTrustedExecutable(
    candidate,
    environment,
    protectedRoot,
  );
  return inspected.executable === null
    ? null
    : { executable: inspected.executable, environment: inspected.environment };
}

export async function inspectTrustedExecutable(
  candidate: string,
  environment: Readonly<Record<string, string | undefined>>,
  protectedRoot: string | readonly string[],
  launcher?: "local" | "hosted",
): Promise<InspectedExecutable> {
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
  const patch = ["git", "gh", "glab"].includes(candidate)
    ? patchScope.getStore()
    : undefined;
  const roots = [...(campaign?.roots ?? []), ...extra, ...(patch?.roots ?? [])];
  const isProtected = (path: string) =>
    roots.some((root) => isWithin(root, path));
  const path =
    patch?.view?.path ??
    searchPath(environment) ??
    (campaign
      ? process.platform === "win32"
        ? searchPath(process.env)
        : "/usr/bin:/bin"
      : undefined);
  let resolver: ((file: string) => string | null) | undefined;
  const resolveAlias = async (file: string) =>
    (resolver ??= await trustedHostPathResolver(process.cwd(), roots))(file);
  const entries = await trustedDirectories(path, isProtected, resolveAlias);

  let view: ToolPathView | undefined;
  if (campaign) {
    // Workers inherit this PATH across process boundaries. Keep the links until
    // every row, including its pending child processes, has settled.
    const path = [...entries.keys()].join(delimiter);
    const cwd = process.cwd();
    const key = JSON.stringify([cwd, extra, path]);
    view = campaign.views.get(key);
    if (!view) {
      view = campaign.project(path || "/dev/null", cwd, roots, "campaign");
      campaign.views.set(key, view);
    }
  }

  // The Windows MCP launcher and inventory also look up Node and ripgrep.
  const windows = process.platform === "win32";
  const selected = await findExecutable(
    candidate,
    entries,
    isProtected,
    resolveAlias,
    { allows: (view ?? patch?.view)?.allows, launcher, campaign: !!campaign },
  );
  let { executable } = selected;
  const sanitizedEnvironment = { ...environment };
  for (const name of Object.keys(sanitizedEnvironment)) {
    if (name.toUpperCase() === "PATH" || isHostCredential(name))
      delete sanitizedEnvironment[name];
  }
  const filteredPath = (windows ? undefined : view?.path) ?? selected.path;
  // An empty POSIX PATH searches the current directory.
  sanitizedEnvironment["PATH"] =
    !windows && !filteredPath ? "/dev/null" : filteredPath;
  // Only the Git whose installation we checked may run after the turn.
  if (
    candidate === "git" &&
    patch?.git !== undefined &&
    patch.git !== executable
  )
    executable = null;
  if (executable !== null) patch?.view?.verifyLinkedTools();
  return { executable, environment: sanitizedEnvironment };
}
