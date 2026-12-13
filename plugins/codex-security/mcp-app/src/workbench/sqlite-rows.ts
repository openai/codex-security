import type { DatabaseSync, SQLInputValue, StatementSync } from "node:sqlite";

// SQLite JSON preserves embedded NULs on Node 22. parseJson also preserves
// the full 64 bits of saved device and inode numbers.
export function selectRow(columns: string) {
  const args = columns
    .trim()
    .split(/\s+/u)
    .map((name) => `'${name}',${name}`);
  return `json_object(${args.join(",")}) AS data`;
}

export function tableColumns(database: DatabaseSync, table: string) {
  return new Set(
    database
      .prepare("SELECT name FROM pragma_table_info(?)")
      .all(table)
      .map((row) => row.name),
  );
}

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
