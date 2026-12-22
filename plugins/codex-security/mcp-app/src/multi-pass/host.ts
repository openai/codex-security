import type { RunState } from "./contracts.js";

export type { JsonObject } from "../types.js";
export function nullIfMissingFile(error: NodeJS.ErrnoException) {
  if (error.code === "ENOENT") return null;
  throw error;
}

export function notify(callback: () => unknown) {
  try {
    void Promise.resolve(callback()).catch(() => {});
  } catch {}
}

// A proposal belongs to one invocation. An installed skill needs no SDK state directory.
export type Checkpoint = { controller?: RunState };
export async function openCheckpoint(checkpoint: Checkpoint) {
  return {
    saved: checkpoint.controller,
    persist(state: RunState) {
      checkpoint.controller = state;
    },
  };
}
