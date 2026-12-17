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

export type Checkpoint = string;

/** @internal */
export async function openCheckpoint(directory: Checkpoint) {
  const path = join(directory, "state.json");
  return {
    saved: await readRegularInputFile(path, null).catch(nullIfMissingFile),
    persist: (state: RunState) => writeAtomicJson(path, state),
  };
}
