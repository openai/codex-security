import type { SQLInputValue, StatementSync } from "node:sqlite";

// Node 22.13's SQLite iterator does not retain its prepared statement.
// Keep it alive until the iterator is unreachable without loading all rows.
const statements = new WeakMap<object, StatementSync>();

export function iterateRows(
  statement: StatementSync,
  parameters: SQLInputValue[] | Record<string, SQLInputValue> = [],
) {
  const rows = Array.isArray(parameters)
    ? statement.iterate(...parameters)
    : statement.iterate(parameters);
  statements.set(rows, statement);
  return rows;
}

// Queries cast text to blobs to preserve embedded NULs on Node 22.
export function* decodedRows(
  statement: StatementSync,
  decoder: TextDecoder,
  parameters?: SQLInputValue[],
) {
  for (const row of iterateRows(statement, parameters)) {
    for (const [column, value] of Object.entries(row)) {
      if (value instanceof Uint8Array) row[column] = decoder.decode(value);
    }
    yield row;
  }
}
