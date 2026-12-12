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
