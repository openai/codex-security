import { z } from "zod";

/** Check CEF framing without interpreting or rewriting extension values. */
function isCefRecord(record: string): boolean {
  if (/[\r\n]/.test(record) || !record.isWellFormed()) return false;
  // Only the first marker can start the record. A quoted event in the
  // extension must not rescue an invalid header.
  const start = /(?:^|\s)CEF:/.exec(record);
  if (!start) return false;
  const offset = start.index + start[0].length;
  const fields: string[] = [];
  let field = "";
  for (let index = offset; index < record.length; index++) {
    const char = record[index]!;
    if (char === "\\") {
      const escaped = record[++index];
      if (escaped !== "\\" && escaped !== "|") return false;
      field += escaped;
    } else if (char === "|") {
      fields.push(field);
      field = "";
      if (fields.length === 7) {
        return (
          /^[01]$/.test(fields[0]!) &&
          fields.every((value) => value.trim().length > 0) &&
          /^(?:[0-9]|10|Unknown|Low|Medium|High|Very-High)$/i.test(fields[6]!)
        );
      }
    } else {
      field += char;
    }
  }
  return false;
}

/** A complete CEF 0 or 1 record, optionally prefixed by syslog, unchanged. */
export const cefEventSchema = z.string().refine(isCefRecord, {
  message:
    "Expected one CEF 0 or 1 record with seven header fields and a valid severity.",
});
