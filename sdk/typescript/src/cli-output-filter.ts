import { Cli, Filter, Errors } from "incur";
import { isRecord } from "./record.js";

/** Incur's slice parser accepts arbitrary numbers and treats [i] as [i,NaN].
 * Validate the expression before any operation and make indices single-item slices. */
export function parseOutputFilter(expression: string): Filter.FilterPath[] {
  const part = /[^.,\[\]\s]+(?:\[-?\d+(?:,-?\d+)?\])?/u.source;
  if (!new RegExp(`^${part}(?:[.,]${part})*$`, "u").test(expression))
    throw new Error(
      "--filter-output requires field names and integer indices [i] or slices [start,end].",
    );
  const paths = Filter.parse(expression);
  for (const segments of paths)
    for (const segment of segments) {
      if ("key" in segment) continue;
      if (
        !Number.isSafeInteger(segment.start) ||
        (!Number.isNaN(segment.end) && !Number.isSafeInteger(segment.end))
      )
        throw new Error("--filter-output indices must be safe integers.");
      if (Number.isNaN(segment.end))
        segment.end = segment.start === -1 ? Infinity : segment.start + 1;
    }
  return paths;
}

type Cursor = { path: Filter.FilterPath; at: number };

/** Project all columns for a row together, including overlapping slices. */
export function selectOutput(
  data: unknown,
  paths: Filter.FilterPath[],
  onMissing?: (message: string) => void,
  keepTotals = false,
): unknown {
  const matched = new Set<Filter.FilterPath>();
  function project(value: unknown, fields: Cursor[], root: boolean): unknown {
    const pending = fields.filter(({ path, at }) => {
      if (path.length !== at) return true;
      matched.add(path);
      return false;
    });
    if (pending.length !== fields.length) {
      if (pending.length) project(value, pending, root);
      return value;
    }
    if (Array.isArray(value)) {
      const index = (n: number) =>
        n < 0 ? Math.max(0, value.length + n) : Math.min(value.length, n);
      const ranges = fields.map(({ path, at }) => {
        const segment = path[at]!;
        const slice = "start" in segment;
        const start = slice ? index(segment.start) : 0;
        const end = slice ? index(segment.end) : value.length;
        if (end <= start) matched.add(path);
        return { start, end, field: { path, at: slice ? at + 1 : at } };
      });
      const rows: unknown[] = [];
      for (let i = 0; i < value.length; i++) {
        const active = ranges.filter((r) => r.start <= i && i < r.end);
        if (active.length)
          rows.push(
            project(
              value[i],
              active.map((r) => r.field),
              root,
            ),
          );
      }
      return rows;
    }
    if (!isRecord(value)) return {};
    const keys = new Map<string, Cursor[]>();
    for (const { path, at } of fields) {
      const segment = path[at]!;
      if (
        !("key" in segment) ||
        !Object.hasOwn(value, segment.key) ||
        value[segment.key] === undefined
      )
        continue;
      const selections = keys.get(segment.key) ?? [];
      selections.push({ path, at: at + 1 });
      keys.set(segment.key, selections);
    }
    const result: Record<string, unknown> = Object.create(null);
    for (const [key, selections] of keys) {
      const child = value[key];
      result[key] = project(child, selections, false);
      // Preserve the CLI's shorthand for a single top-level scalar.
      if (
        !keepTotals &&
        root &&
        paths.length === 1 &&
        paths[0]!.length === 1 &&
        (child === null || typeof child !== "object")
      )
        return child;
    }
    return result;
  }
  const result = project(
    data,
    paths.map((path) => ({ path, at: 0 })),
    true,
  );
  const missing = paths.find((path) => !matched.has(path));
  if (missing) {
    const message = `--filter-output did not match a result field: ${missing.map((s) => ("key" in s ? s.key : `[${s.start},${s.end}]`)).join(".")}`;
    if (!onMissing) throw new Errors.ParseError({ message });
    onMissing(message);
  }
  if (keepTotals && isRecord(data) && isRecord(result)) {
    for (const key of [
      "status",
      "code",
      "message",
      "error",
      "counts",
      "indeterminate",
    ])
      if (Object.hasOwn(data, key)) result[key] = data[key];
    for (const [key, value] of Object.entries(data))
      if (typeof value === "number") result[key] = value;
  }
  return result;
}

type Commands = NonNullable<ReturnType<typeof Cli.toCommands.get>>;

/** Apply selection before Incur renders envelopes or measures token windows.
 * Operational failures must retain their diagnostics and failure totals. */
export function filterCommands(
  commands: Commands,
  expression: string,
  failed: () => boolean,
  warn?: (message: string) => void,
  onSelect?: (value: unknown) => void,
) {
  const paths = parseOutputFilter(expression);
  const wrapped = new WeakSet<object>();
  function visit(commands: Commands) {
    for (const entry of commands.values()) {
      if ("_group" in entry) visit(entry.commands);
      const command = "_group" in entry ? entry.root : entry;
      if (!command || !("run" in command) || wrapped.has(command)) continue;
      wrapped.add(command);
      const run = command.run;
      command.run = async (context) => {
        let error = false;
        const value = await run({
          ...context,
          error(options) {
            error = true;
            return context.error(options);
          },
        });
        if (error) return value;
        const failure = failed();
        // Missing optional fields cannot undo a write or supersede its outcome.
        let missing = false;
        const selected = selectOutput(
          value,
          paths,
          failure || (command.destructive && warn)
            ? (message) => {
                missing = true;
                if (!failure) warn?.(message);
              }
            : undefined,
          failure,
        );
        if (missing && !failure && isRecord(value) && isRecord(selected)) {
          for (const key of ["status", "scanId", "uploadId", "counts"])
            if (Object.hasOwn(value, key)) selected[key] = value[key];
        }
        onSelect?.(selected);
        return selected;
      };
    }
  }
  visit(commands);
}
