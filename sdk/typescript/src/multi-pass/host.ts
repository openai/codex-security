import { join } from "node:path";
import { readRegularInputFile } from "../prompt-files.js";
import { writeAtomicJson } from "../publication-state.js";
import { nullIfMissingFile } from "../targets.js";
import type { RunState } from "./contracts.js";

export type { JsonObject } from "../config.js";
/** @internal */
export { nullIfMissingFile } from "../targets.js";
/** @internal */
export { notify } from "../value.js";

// A short-lived coordinator persists its pending request and controller together.
export type Checkpoint = string | { controller?: RunState };

/** @internal */
export async function openCheckpoint(directory: Checkpoint) {
  if (typeof directory !== "string")
    return {
      saved: directory.controller,
      persist(state: RunState) {
        directory.controller = state;
      },
    };
  const path = join(directory, "state.json");
  return {
    saved: await readRegularInputFile(path, null).catch(nullIfMissingFile),
    persist: (state: RunState) => writeAtomicJson(path, state),
  };
}
