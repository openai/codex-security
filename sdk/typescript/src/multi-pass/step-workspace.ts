import { rename, rm } from "node:fs/promises";
import { basename, dirname, join } from "node:path";
import { z } from "zod";
import { sha256Text } from "../contract-values.js";
import { hostedExecutionSchema } from "../scan-executor.js";
import {
  checkout,
  type WorkspaceSource,
  type SubmoduleSnapshot,
} from "./workspace.js";

const fileId = z.string().regex(/^-?\d+$/u);
export const savedCheckout = z.object({
  location: z.string().regex(/^(?:solver|review|judge|patch-[a-f0-9]{4})$/u),
  dev: fileId,
  ino: fileId,
  tree: hostedExecutionSchema.shape.revision,
  patchDigest: z.string().optional(),
});
export type SavedCheckout = z.infer<typeof savedCheckout>;

export type StepSource = WorkspaceSource & { submodules: SubmoduleSnapshot };
type Prepared = Awaited<ReturnType<typeof checkout>>;
type StepWorkspaces = Pick<
  NonNullable<WorkspaceSource["dispatch"]>,
  "prepare" | "judgeDirectory" | "resume"
> & {
  retainSolver(slot: number): Promise<void>;
  cleanup(): Promise<void>;
};
const discard = (path: string) => rm(path, { recursive: true, force: true });

// Only a finished checkout is disposable. Resume a pending role in place,
// including its original index, scratch files and directory identity.
export function stepWorkspaces(
  source: StepSource,
  slots: Record<number, SavedCheckout>,
  resume: boolean,
): StepWorkspaces {
  const { root } = source;
  const judgeDirectory = join(root, "judge");
  const prepared = new Map<number, Promise<Prepared>>();
  const metadata = (slot: number) => join(root, "git-" + slot);

  function directory(slot: number, location: string) {
    if (location === "solver" || location === "review")
      return join(root, location + "-" + slot);
    return location === "judge"
      ? judgeDirectory
      : join(judgeDirectory, savedCheckout.shape.location.parse(location));
  }

  const open: StepWorkspaces["prepare"] = async (
    slot,
    patch,
    { solver = false, selectedSlot, judgePath },
  ) => {
    const location = judgePath
      ? basename(judgePath)
      : solver
        ? "solver"
        : "review";
    const path = directory(slot, location);
    const options = {
      solver,
      keep: solver,
      savedIndex: join(root, slot + ".index"),
    };
    if (resume) {
      const current = slots[slot];
      if (current?.location !== location)
        throw new Error("Missing pending patch workspace.");
      return checkout(source, path, patch, {
        ...options,
        resume: { ...current, submodules: source.submodules.fingerprint },
      });
    }

    // Reuse the selected proposal for refinement even if its initial slot
    // differed. A completed cache may be missing after interrupted dispatch.
    const patchDigest = patch && sha256Text(patch);
    const from = selectedSlot ?? slot;
    const saved = slots[from];
    let workspace: Prepared | undefined;
    if (saved) {
      const previous = {
        directory: directory(from, saved.location),
        metadata: saved.location === "solver" ? metadata(from) : undefined,
        submodules: source.submodules.fingerprint,
        identity: { dev: BigInt(saved.dev), ino: BigInt(saved.ino) },
        patch: saved.patchDigest === patchDigest ? patch : undefined,
      };
      try {
        if (path !== previous.directory) await discard(path);
        workspace = await checkout(source, path, patch, {
          ...options,
          previous,
        });
      } catch {
        source.signal.throwIfAborted();
        // Rebuild from the captured diff, never from a changed cache.
      }
      if (path !== previous.directory) await discard(previous.directory);
      delete slots[from];
    }
    if (!workspace) {
      await discard(path);
      workspace = await checkout(source, path, patch, options);
    }
    slots[slot] = {
      location,
      patchDigest,
      tree: workspace.tree,
      dev: String(workspace.identity.dev),
      ino: String(workspace.identity.ino),
    };
    return workspace;
  };

  // Parallel reviews share one read-only checkout. Only the first opens it.
  function prepare(...args: Parameters<typeof open>) {
    const [slot] = args;
    if (!prepared.has(slot)) prepared.set(slot, open(...args));
    return prepared.get(slot)!;
  }

  async function retainSolver(slot: number) {
    const { exported } = await prepared.get(slot)!;
    if (!exported?.metadata || !exported.patch)
      throw new Error("Missing exported candidate.");
    // Leave the solver in place until its receipt commits. The next invocation
    // can move the files and attach the separately captured Git metadata.
    await discard(metadata(slot));
    await rename(exported.metadata, metadata(slot));
    slots[slot]!.patchDigest = sha256Text(exported.patch);
  }

  async function cleanup() {
    for (const pending of prepared.values()) {
      const workspace = await pending.catch(() => undefined);
      if (workspace?.exported?.metadata)
        await discard(dirname(workspace.exported.metadata));
    }
  }

  return { prepare, judgeDirectory, resume, retainSolver, cleanup };
}
