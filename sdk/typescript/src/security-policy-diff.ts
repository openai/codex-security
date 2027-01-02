import { setImmediate } from "node:timers/promises";

type Range = [aStart: number, aEnd: number, bStart: number, bEnd: number];
type Work<T> = Generator<void, T>;

function* lines(text: string): Work<string[]> {
  const result: string[] = [];
  let start = 0;
  while (start < text.length) {
    const end = text.indexOf("\n", start);
    if (end < 0) {
      result.push(text.slice(start));
      break;
    }
    result.push(text.slice(start, end + 1));
    start = end + 1;
    yield;
  }
  return result;
}

// Pair repeated lines by occurrence, then keep the longest ordered chain of
// matches. Each line contributes at most one pair, even in repetitive policies.
function* changedRanges(a: string[], b: string[]): Work<Range[]> {
  let start = 0;
  while (start < a.length && a[start] === b[start]) {
    start++;
    yield;
  }
  let oldEnd = a.length;
  let newEnd = b.length;
  while (oldEnd > start && newEnd > start && a[oldEnd - 1] === b[newEnd - 1]) {
    oldEnd--;
    newEnd--;
    yield;
  }

  const positions = new Map<string, number[]>();
  for (let j = newEnd - 1; j >= start; j--) {
    const line = b[j]!;
    const indices = positions.get(line);
    if (indices) indices.push(j);
    else positions.set(line, [j]);
    yield;
  }

  // tails[k] ends a chain of k + 1 matches as early as possible in b.
  type Match = { i: number; j: number; previous?: Match };
  const tails: Match[] = [];
  for (let i = start; i < oldEnd; i++) {
    yield;
    const j = positions.get(a[i]!)?.pop();
    if (j === undefined) continue;
    let lo = 0,
      hi = tails.length;
    while (lo < hi) {
      const mid = Math.floor((lo + hi) / 2);
      if (tails[mid]!.j < j) lo = mid + 1;
      else hi = mid;
    }
    tails[lo] = { i, j, previous: tails[lo - 1] };
  }

  const changes: Range[] = [];
  for (let match = tails.at(-1); match; match = match.previous) {
    const { i, j } = match;
    if (i + 1 < oldEnd || j + 1 < newEnd)
      changes.push([i + 1, oldEnd, j + 1, newEnd]);
    oldEnd = i;
    newEnd = j;
    yield;
  }
  if (start < oldEnd || start < newEnd)
    changes.push([start, oldEnd, start, newEnd]);
  return changes.reverse();
}

function formatRange(start: number, end: number): string {
  const length = end - start;
  return length === 1
    ? String(start + 1)
    : `${length ? start + 1 : start},${length}`;
}

function* unifiedDiff(
  before: string,
  after: string,
  fromfile: string,
  tofile: string,
): Work<string> {
  const a = yield* lines(before);
  const b = yield* lines(after);
  const changes = yield* changedRanges(a, b);
  if (!changes.length) return "";

  const output = [`--- ${fromfile}\n+++ ${tofile}\n`];
  function* emit(
    prefix: " " | "-" | "+",
    start: number,
    end: number,
  ): Work<void> {
    const source = prefix === "+" ? b : a;
    for (let i = start; i < end; i++) {
      const line = source[i]!;
      output.push(prefix + line);
      if (!line.endsWith("\n")) output.push("\n\\ No newline at end of file\n");
      yield;
    }
  }

  const context = 3;
  let next = 0;
  while (next < changes.length) {
    const first = changes[next]!;
    let end = next + 1;
    while (
      end < changes.length &&
      changes[end]![0] - changes[end - 1]![1] <= 2 * context
    ) {
      end++;
      yield;
    }
    const last = changes[end - 1]!;
    let line = Math.max(0, first[0] - context);
    const stop = Math.min(a.length, last[1] + context);
    const oldRange = formatRange(line, stop);
    const newRange = formatRange(
      Math.max(0, first[2] - context),
      Math.min(b.length, last[3] + context),
    );
    output.push(`@@ -${oldRange} +${newRange} @@\n`);
    while (next < end) {
      const [aStart, aEnd, bStart, bEnd] = changes[next++]!;
      yield* emit(" ", line, aStart);
      yield* emit("-", aStart, aEnd);
      yield* emit("+", bStart, bEnd);
      line = aEnd;
    }
    yield* emit(" ", line, stop);
  }
  return output.join("");
}

export async function securityPolicyUnifiedDiff(
  before: string,
  after: string,
  fromfile: string,
  tofile: string,
  signal?: AbortSignal,
): Promise<string> {
  const work = unifiedDiff(before, after, fromfile, tofile);
  for (;;) {
    signal?.throwIfAborted();
    // Let long previews yield to cancellation during matching and output.
    for (let operation = 0; operation < 4096; operation++) {
      const result = work.next();
      if (result.done) return result.value;
    }
    await setImmediate();
  }
}
