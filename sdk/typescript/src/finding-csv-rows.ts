/* Generated from plugin finding-csv-rows.ts. Run `pnpm generate:models`. */
// Match the producer's str.lstrip(), including its extra C0 separators.
const ESCAPED_CELL =
  /^(?:['\t\r\n]|[\p{White_Space}\u001c-\u001f]*[=+\-@＝＋－＠])/u;

export function csvCell(value: string): string {
  return ESCAPED_CELL.test(value) ? "'" + value : value;
}

export function decodeExportedCsvCell(value: string): string {
  return value.startsWith("'") && ESCAPED_CELL.test(value.slice(1))
    ? value.slice(1)
    : value;
}

export function row(fields: string[]): string {
  return (
    fields
      .map((value) =>
        /[,"\r\n]/u.test(value)
          ? '"' + value.replaceAll('"', '""') + '"'
          : value,
      )
      .join(",") + "\r\n"
  );
}

export function findingCsvColumns(deep: boolean) {
  return [
    "occurrence_id",
    "finding_id",
    ...(deep ? ["candidate_id"] : []),
    "title",
    "summary",
    "severity",
    "confidence",
    "status",
    "close_reason",
    "note",
    "remediation",
    "path",
    "start_line",
    "end_line",
  ];
}
