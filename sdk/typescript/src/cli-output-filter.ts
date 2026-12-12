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
      if (Number.isNaN(segment.end))
        segment.end = segment.start === -1 ? Infinity : segment.start + 1;
      if (
        !Number.isSafeInteger(segment.start) ||
        (segment.end !== Infinity && !Number.isSafeInteger(segment.end))
      )
        throw new Error("--filter-output indices must be safe integers.");
    }
  return paths;
}

type Cursor = { path: Filter.FilterPath; at: number };

/** Project all columns for a row together, including overlapping slices. */
export function selectOutput(
  data: unknown,
  paths: Filter.FilterPath[],
): unknown {
  const matched = new Set<Filter.FilterPath>();
  function project(value: unknown, fields: Cursor[], root: boolean): unknown {
    if (fields.some(({ path, at }) => path.length === at)) {
      for (const field of fields) matched.add(field.path);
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
    const keys = new Map<string, Cursor[]>();
    for (const { path, at } of fields) {
      const segment = path[at]!;
      if (
        !("key" in segment) ||
        !isRecord(value) ||
        !Object.hasOwn(value, segment.key)
      )
        continue;
      const selections = keys.get(segment.key) ?? [];
      selections.push({ path, at: at + 1 });
      keys.set(segment.key, selections);
    }
    const result: Record<string, unknown> = Object.create(null);
    if (isRecord(value))
      for (const [key, selections] of keys) {
        const child = value[key];
        result[key] = project(child, selections, false);
        // Preserve the CLI's shorthand for a single top-level scalar.
        if (
          root &&
          paths.length === 1 &&
          paths[0]!.length === 1 &&
          child != null &&
          typeof child !== "object"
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
  if (missing)
    throw new Errors.ParseError({
      message: `--filter-output did not match a result field: ${missing.map((s) => ("key" in s ? s.key : `[${s.start},${s.end}]`)).join(".")}`,
    });
  return result;
}

type Commands = NonNullable<ReturnType<typeof Cli.toCommands.get>>;

/** Apply selection before Incur renders envelopes or measures token windows.
 * Operational failures must retain their diagnostics and failure totals. */
export function filterCommands(
  commands: Commands,
  expression: string,
  failed: () => boolean,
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
        if (error || failed()) return value;
        const selected = selectOutput(value, paths);
        onSelect?.(selected);
        return selected;
      };
    }
  }
  visit(commands);
}
