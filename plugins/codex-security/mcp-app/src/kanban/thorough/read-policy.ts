import { setImmediate } from "node:timers/promises";

type Check = (path: string) => void;
export function readPolicy(guard?: Check) {
  const allowed = new Set<string>(),
    denied = new Set<string>();
  return {
    check(path: string) {
      try {
        guard?.(path);
        allowed.add(path);
      } catch (e) {
        denied.add(path);
        throw e;
      }
    },
    // Keep both outcomes if a policy gave inconsistent decisions for one
    // path during inventory. A stable policy cannot match them both.
    async reauthorize(now: Check, signal?: AbortSignal) {
      let i = 0;
      for (const [paths, expected] of [
        [allowed, true],
        [denied, false],
      ] as const) {
        for (const p of paths) {
          if (++i % 256 === 0) await setImmediate();
          signal?.throwIfAborted();
          let ok = true;
          try {
            now(p);
          } catch {
            ok = false;
          }
          if (ok !== expected) return false;
        }
      }
      return true;
    },
  };
}
