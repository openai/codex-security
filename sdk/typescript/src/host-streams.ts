import { constants as bufferLimits } from "node:buffer";
import { StringDecoder } from "node:string_decoder";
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
  const decoder = new StringDecoder("utf8");
  const delimiters = lineFeedOnly ? /\n/g : /\r\n|[\r\n]/g;
  let skipLF = false;
  let fragments: string[] = [];
  let length = 0;
  const append = (fragment: string) => {
    if (!fragment) return;
    length += fragment.length;
    if (length <= bufferLimits.MAX_STRING_LENGTH) fragments.push(fragment);
    else fragments = [];
  };
  const remaining = () =>
    length > bufferLimits.MAX_STRING_LENGTH ? undefined : fragments.join("");
  const emit = () => {
    const line = remaining();
    fragments = [];
    length = 0;
    onLine(line);
  };
  return {
    remaining,
    push(chunk: Buffer | string) {
      const text = typeof chunk === "string" ? chunk : decoder.write(chunk);
      if (!text) return;
      let start = skipLF && text.startsWith("\n") ? 1 : 0;
      skipLF = false;
      for (const { 0: delimiter, index } of text.matchAll(delimiters)) {
        if (index < start) continue;
        append(text.slice(start, index));
        start = index + delimiter.length;
        skipLF = delimiter === "\r" && start === text.length;
        emit();
      }
      append(text.slice(start));
    },
    end() {
      if (lineFeedOnly) return;
      append(decoder.end());
      if (length) emit();
    },
  };
}
