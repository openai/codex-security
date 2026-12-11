import type { inspectPublicationStore } from "../../src/publication-store.js";
import { expect } from "bun:test";

export function cancelInspection(
  controller: AbortController,
  reason: Error,
): typeof inspectPublicationStore {
  return async (_publication, _environment, signal) => {
    expect(signal).toBe(controller.signal);
    controller.abort(reason);
    throw signal!.reason;
  };
}
