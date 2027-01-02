import type { Readable, Writable } from "node:stream";

export function guardLateDestroyError(stream: Readable | Writable | undefined) {
  if (!stream?.destroyed) return;
  // A destroyed stream can deliver its final error after protocol cleanup.
  const protect = () => {};
  stream.once("error", protect);
  observeDestroyed(stream, (closed) => closed.off("error", protect));
}

// A silent destroy may become observable as Node's last referenced handle closes.
const idleChecks = new Set<WeakRef<() => void>>();
let idleTimer: NodeJS.Timeout | undefined;
const checkIdle = () => {
  for (const observer of idleChecks) {
    const check = observer.deref();
    if (check) check();
    else idleChecks.delete(observer);
  }
  if (!idleChecks.size) {
    clearInterval(idleTimer);
    idleTimer = undefined;
    process.off("beforeExit", checkIdle);
  }
};
export function observeDestroyed<T extends Readable | Writable>(
  input: T,
  settled: (stream: T) => void,
  onDestroy = false,
) {
  const stop = () => {
    input.off("close", close);
    const active = idleChecks.delete(observer);
    if (!idleChecks.size) checkIdle();
    return active;
  };
  // The stream holds the callback strongly. The shared idle timer does not.
  const close = () => check(true);
  const check = (closed = false) => {
    if (closed || input.closed || (onDestroy && input.destroyed)) {
      if (stop()) settled(input);
    }
  };
  const observer = new WeakRef(check);
  input.once("close", close);
  idleChecks.add(observer);
  if (!idleTimer) {
    idleTimer = setInterval(checkIdle, 1_000).unref();
    process.on("beforeExit", checkIdle);
  }
  setImmediate(checkIdle).unref();
  return stop;
}

/** Select the delimiter once. A legacy CR takes effect immediately, even if
 * its matching LF arrives later. In LF mode CR is ordinary JSON whitespace. */
export function hostFrames(
  lineFeedOnly: boolean,
  onLine: (line: string | undefined) => void,
) {
  const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
  let skipLF = false;
  let line = "";
  const append = (bytes?: Uint8Array, complete = false) => {
    try {
      line += decoder.decode(bytes, { stream: !complete });
    } catch {
      // Includes malformed UTF-8 and frames that exceed the runtime string limit.
      onLine(undefined);
      return false;
    }
    return true;
  };
  return {
    push(chunk: Buffer | string) {
      const bytes = typeof chunk === "string" ? Buffer.from(chunk) : chunk;
      // Deliver each record before decoding the next. A malformed suffix
      // must not discard an earlier receipt from the same read.
      let start = 0;
      for (let i = 0; i < bytes.length; i++) {
        const byte = bytes[i];
        if (skipLF && byte === 10) {
          start = i + 1;
          skipLF = false;
          continue;
        }
        skipLF = false;
        if (byte !== 10 && (lineFeedOnly || byte !== 13)) continue;
        if (!append(bytes.subarray(start, i), true)) return;
        skipLF = byte === 13;
        start = i + 1;
        const frame = line;
        line = "";
        onLine(frame);
      }
      append(bytes.subarray(start));
    },
    end() {
      if (append(undefined, true) && !lineFeedOnly && line) onLine(line);
    },
  };
}
